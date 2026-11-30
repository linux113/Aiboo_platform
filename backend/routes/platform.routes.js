import express from 'express';
import { protect, forgetUser } from '../middleware/auth.js';
import { requireSuperAdmin } from '../middleware/tenant.js';
import Organization from '../models/Organization.js';
import Plan from '../models/Plan.js';
import Subscription from '../models/Subscription.js';
import User from '../models/User.js';
import { generatePassword } from '../utils/passwords.js';
import { getSubscriptionAccess } from '../services/subscriptionAccess.service.js';
import logger from '../utils/logger.js';

const router = express.Router();
router.use(protect, requireSuperAdmin);
const FEATURE_KEYS = ['windowsAgent', 'linuxAgent', 'reports', 'playbooks', 'responseActions', 'customIntegrations'];
const slugBase = (value) => String(value || '').toLowerCase().normalize('NFKD')
  .replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'company';

async function uniqueSlug(name) {
  const root = slugBase(name);
  for (let i = 0; i < 8; i += 1) {
    const slug = `${root}-${Math.random().toString(36).slice(2, 8)}`.slice(0, 64);
    if (!(await Organization.exists({ slug }))) return slug;
  }
  throw Object.assign(new Error('Could not create a unique company workspace slug.'), { statusCode: 503 });
}

// Super Admin company directory; account secrets are never included.
router.get('/organizations', async (_req, res, next) => {
  try {
    const organizations = await Organization.find({ isLegacy: { $ne: true } })
      .select('name slug billingEmail ownerUser status currentSubscription subscriptionExpiresAt createdAt')
      .populate('ownerUser', 'name email active')
      .populate({ path: 'currentSubscription', select: 'status plan planCode billingCycle currentPeriodEnd', populate: { path: 'plan', select: 'name code' } })
      .sort({ createdAt: -1 }).limit(500).lean();
    const organizationIds = organizations.map((organization) => organization._id);
    const pending = organizationIds.length ? await Subscription.find({ organization: { $in: organizationIds }, status: 'pending_payment' })
      .select('organization plan planCode billingCycle status metadata createdAt').populate('plan', 'name code').sort({ createdAt: -1 }).lean() : [];
    const pendingByOrganization = new Map();
    for (const subscription of pending) {
      const key = String(subscription.organization);
      if (!pendingByOrganization.has(key)) pendingByOrganization.set(key, subscription);
    }
    const now = new Date();
    res.json({ organizations: organizations.map((organization) => {
      const current = organization.currentSubscription;
      const pendingSubscription = pendingByOrganization.get(String(organization._id));
      const access = getSubscriptionAccess(organization, now);
      const displaySubscription = current || pendingSubscription;
      return {
        id: String(organization._id), name: organization.name, slug: organization.slug,
        billingEmail: organization.billingEmail,
        ownerName: organization.ownerUser?.name || '', ownerEmail: organization.ownerUser?.email || '',
        ownerActive: organization.ownerUser?.active !== false,
        status: organization.status === 'active' && access.state === 'expired' ? 'expired' : organization.status,
        accessState: access.state, graceUntil: access.state === 'grace' ? access.graceUntil : null,
        registeredAt: organization.createdAt,
        planName: displaySubscription?.plan?.name || '',
        planCode: displaySubscription?.plan?.code || displaySubscription?.planCode || '',
        billingCycle: displaySubscription?.billingCycle || '',
        subscriptionStatus: current ? (current.status === 'active' && access.state === 'expired' ? 'expired' : current.status) : pendingSubscription?.status || '',
        paidThrough: current?.currentPeriodEnd || organization.subscriptionExpiresAt || null,
        pendingAmountPaise: pendingSubscription?.metadata?.expectedAmountPaise ?? null,
      };
    }) });
  } catch (err) { next(err); }
});

// Create a pending workspace and its company admin. A generated one-time
// password is returned only in this response and must be handed over securely.
router.post('/organizations', async (req, res, next) => {
  let organization;
  let user;
  try {
    const companyName = String(req.body?.companyName || '').trim();
    const ownerName = String(req.body?.ownerName || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const planCode = String(req.body?.planCode || '').trim().toLowerCase();
    const billingCycle = String(req.body?.billingCycle || 'monthly').trim().toLowerCase();
    if (companyName.length < 2 || companyName.length > 160 || ownerName.length < 2 || ownerName.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: 'Enter a valid company name, owner name, and email.' });
    }
    if (!['monthly', 'yearly'].includes(billingCycle)) return res.status(400).json({ message: 'Billing cycle must be monthly or yearly.' });
    if (await User.exists({ email })) return res.status(409).json({ message: 'That email already has an account.' });
    const plan = planCode ? await Plan.findOne({ code: planCode, enabled: true }) : null;
    if (planCode && !plan) return res.status(404).json({ message: 'Plan not found or disabled.' });

    organization = await Organization.create({ name: companyName, slug: await uniqueSlug(companyName), billingEmail: email, status: 'pending_payment', createdBy: req.user.id });
    const temporaryPassword = generatePassword();
    user = await User.create({ name: ownerName, email, password: temporaryPassword, role: 'admin', organization: organization._id, mustChangePassword: true });
    organization.ownerUser = user._id;
    await organization.save();
    if (plan) {
      const subscription = await Subscription.create({ organization: organization._id, plan: plan._id, planCode: plan.code, billingCycle, status: 'pending_payment', metadata: { platformCreated: true } });
      organization.currentSubscription = subscription._id;
      await organization.save();
    }
    logger.info(`Super Admin ${req.user.email || req.user.id} created pending organization ${organization._id}`);
    res.set('Cache-Control', 'no-store').status(201).json({
      ok: true,
      organization: { id: String(organization._id), name: organization.name, billingEmail: organization.billingEmail, status: organization.status },
      owner: { name: user.name, email: user.email },
      temporaryPassword,
      mustChangePassword: true,
      warning: 'Copy this temporary password now and deliver it securely. It is not shown again; the owner must change it after sign-in.',
    });
  } catch (err) {
    if (organization?._id) {
      if (user?._id) await User.deleteOne({ _id: user._id }).catch(() => {});
      await Subscription.deleteMany({ organization: organization._id }).catch(() => {});
      await Organization.deleteOne({ _id: organization._id }).catch(() => {});
    }
    next(err);
  }
});

// Suspend/resume is an explicit platform operation; it never changes payment dates.
router.patch('/organizations/:id/status', async (req, res, next) => {
  try {
    const organization = await Organization.findOne({ _id: req.params.id, isLegacy: { $ne: true } });
    if (!organization) return res.status(404).json({ message: 'Company not found.' });
    const status = String(req.body?.status || '');
    if (status === 'suspended') {
      organization.status = 'suspended';
    } else if (status === 'active') {
      const subscription = organization.currentSubscription
        ? await Subscription.findOne({ _id: organization.currentSubscription, organization: organization._id, status: 'active' })
        : null;
      const hasPaidOrGrace = subscription && getSubscriptionAccess({ ...organization.toObject(), status: 'active', subscriptionExpiresAt: subscription.currentPeriodEnd }).active;
      organization.status = hasPaidOrGrace ? 'active' : (subscription ? 'expired' : 'pending_payment');
    } else {
      return res.status(400).json({ message: 'Status must be suspended or active.' });
    }
    await organization.save();
    logger.warn(`Super Admin ${req.user.email || req.user.id} set organization ${organization._id} status to ${organization.status}`);
    res.json({ ok: true, id: String(organization._id), status: organization.status });
  } catch (err) { next(err); }
});

// Assign a plan without collecting payment. This is an explicit platform
// override, preserves the existing paid-through date, and is logged.
router.patch('/organizations/:id/plan', async (req, res, next) => {
  try {
    const organization = await Organization.findOne({ _id: req.params.id, isLegacy: { $ne: true } });
    if (!organization) return res.status(404).json({ message: 'Company not found.' });
    const plan = await Plan.findOne({ code: String(req.body?.planCode || '').toLowerCase(), enabled: true });
    if (!plan) return res.status(404).json({ message: 'Enabled plan not found.' });
    let subscription = organization.currentSubscription
      ? await Subscription.findOne({ _id: organization.currentSubscription, organization: organization._id })
      : null;
    if (!subscription) subscription = await Subscription.findOne({ organization: organization._id, status: 'pending_payment' }).sort({ createdAt: -1 });
    if (!subscription) {
      const cycle = ['monthly', 'yearly'].includes(req.body?.billingCycle) ? req.body.billingCycle : 'monthly';
      subscription = await Subscription.create({ organization: organization._id, plan: plan._id, planCode: plan.code, billingCycle: cycle, status: 'pending_payment', metadata: { platformAssigned: true } });
      organization.currentSubscription = subscription._id;
    } else {
      subscription.plan = plan._id;
      subscription.planCode = plan.code;
      subscription.metadata = { ...(subscription.metadata || {}), platformPlanOverride: { by: String(req.user.id), at: new Date().toISOString() } };
      await subscription.save();
    }
    await organization.save();
    logger.warn(`Super Admin ${req.user.email || req.user.id} assigned plan ${plan.code} to organization ${organization._id}; no payment was collected`);
    res.json({ ok: true, plan: { code: plan.code, name: plan.name }, paidThrough: subscription.currentPeriodEnd || null, noPaymentCollected: true });
  } catch (err) { next(err); }
});

// Enable/disable only the company owner account; prevent disabling the last active admin.
router.patch('/organizations/:id/admin-status', async (req, res, next) => {
  try {
    const organization = await Organization.findOne({ _id: req.params.id, isLegacy: { $ne: true } }).select('ownerUser');
    if (!organization?.ownerUser) return res.status(404).json({ message: 'Company owner admin not found.' });
    if (typeof req.body?.active !== 'boolean') return res.status(400).json({ message: 'active must be a boolean.' });
    const user = await User.findOne({ _id: organization.ownerUser, organization: organization._id, role: 'admin' });
    if (!user) return res.status(404).json({ message: 'Company owner admin not found.' });
    if (!req.body.active) {
      const activeAdmins = await User.countDocuments({ organization: organization._id, role: 'admin', active: { $ne: false }, _id: { $ne: user._id } });
      if (activeAdmins === 0) return res.status(409).json({ message: 'Cannot disable the last active company admin. Add another admin first.' });
    }
    user.active = req.body.active;
    await user.save();
    forgetUser(user._id);
    logger.warn(`Super Admin ${req.user.email || req.user.id} ${req.body.active ? 'enabled' : 'disabled'} company admin ${user._id} in organization ${organization._id}`);
    res.json({ ok: true, owner: { id: String(user._id), email: user.email, active: user.active } });
  } catch (err) { next(err); }
});

// Reset only the company's owner admin password; the generated secret is shown once.
router.post('/organizations/:id/admin-password-reset', async (req, res, next) => {
  try {
    const organization = await Organization.findOne({ _id: req.params.id, isLegacy: { $ne: true } }).select('ownerUser name');
    if (!organization?.ownerUser) return res.status(404).json({ message: 'Company owner admin not found.' });
    const user = await User.findOne({ _id: organization.ownerUser, organization: organization._id, role: 'admin' });
    if (!user) return res.status(404).json({ message: 'Company owner admin not found.' });
    const temporaryPassword = generatePassword();
    user.password = temporaryPassword;
    user.mustChangePassword = true;
    await user.save();
    forgetUser(user._id);
    logger.warn(`Super Admin ${req.user.email || req.user.id} reset owner credentials for organization ${organization._id}`);
    res.set('Cache-Control', 'no-store').json({ ok: true, owner: { name: user.name, email: user.email }, temporaryPassword, mustChangePassword: true, warning: 'Copy this temporary password now and deliver it securely. It is not shown again.' });
  } catch (err) { next(err); }
});

router.get('/plans', async (_req, res, next) => {
  try {
    const plans = await Plan.find({}).sort({ code: 1 }).lean();
    res.json({ plans });
  } catch (err) { next(err); }
});

router.put('/plans/:code/pricing', async (req, res, next) => {
  try {
    const patch = {};
    for (const cycle of ['monthly', 'yearly']) {
      if (!(cycle in (req.body || {}))) continue;
      const value = req.body[cycle];
      if (value !== null && (!Number.isSafeInteger(value) || value < 100 || value > 10000000000)) {
        return res.status(400).json({ message: `${cycle} must be null or a whole-number amount in paise from 100 to 10000000000.` });
      }
      patch[`${cycle}AmountPaise`] = value;
    }
    if (!Object.keys(patch).length) return res.status(400).json({ message: 'Set monthly and/or yearly pricing.' });
    const plan = await Plan.findOneAndUpdate({ code: req.params.code }, { $set: patch }, { new: true, runValidators: true }).lean();
    if (!plan) return res.status(404).json({ message: 'Plan not found.' });
    res.json({ plan });
  } catch (err) { next(err); }
});

router.put('/plans/:code/configuration', async (req, res, next) => {
  try {
    const body = req.body || {};
    const patch = {};
    if (Object.hasOwn(body, 'description')) {
      if (typeof body.description !== 'string' || body.description.length > 500) return res.status(400).json({ message: 'Description must be 500 characters or fewer.' });
      patch.description = body.description.trim();
    }
    for (const limit of ['endpoints', 'users']) {
      if (!Object.hasOwn(body, limit)) continue;
      const value = body[limit];
      if (value !== null && (!Number.isSafeInteger(value) || value < 1 || value > 1000000)) return res.status(400).json({ message: `${limit} must be null or a positive whole number.` });
      patch[`limits.${limit}`] = value;
    }
    if (Object.hasOwn(body, 'features')) {
      if (!body.features || typeof body.features !== 'object' || Array.isArray(body.features)) return res.status(400).json({ message: 'Features must be an object of boolean flags.' });
      for (const [key, value] of Object.entries(body.features)) {
        if (!FEATURE_KEYS.includes(key) || typeof value !== 'boolean') return res.status(400).json({ message: `Invalid feature flag: ${key}` });
        patch[`features.${key}`] = value;
      }
    }
    for (const flag of ['enabled', 'publicSignup']) {
      if (!Object.hasOwn(body, flag)) continue;
      if (typeof body[flag] !== 'boolean') return res.status(400).json({ message: `${flag} must be a boolean.` });
      patch[flag] = body[flag];
    }
    if (!Object.keys(patch).length) return res.status(400).json({ message: 'No plan configuration fields were provided.' });
    const plan = await Plan.findOneAndUpdate({ code: req.params.code }, { $set: patch }, { new: true, runValidators: true }).lean();
    if (!plan) return res.status(404).json({ message: 'Plan not found.' });
    logger.warn(`Super Admin ${req.user.email || req.user.id} updated configuration for plan ${plan.code}`);
    res.json({ plan });
  } catch (err) { next(err); }
});

export default router;
