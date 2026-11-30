import express from 'express';
import { protect } from '../middleware/auth.js';
import { requireSuperAdmin } from '../middleware/tenant.js';
import Organization from '../models/Organization.js';
import Plan from '../models/Plan.js';
import Subscription from '../models/Subscription.js';

const router = express.Router();
router.use(protect, requireSuperAdmin);

// Read-only company overview for platform support and subscription monitoring.
router.get('/organizations', async (_req, res, next) => {
  try {
    const organizations = await Organization.find({ isLegacy: { $ne: true } })
      .select('name slug billingEmail ownerUser status currentSubscription subscriptionExpiresAt createdAt')
      .populate('ownerUser', 'name email')
      .populate({
        path: 'currentSubscription',
        select: 'status plan planCode billingCycle currentPeriodEnd',
        populate: { path: 'plan', select: 'name code' },
      })
      .sort({ createdAt: -1 })
      .limit(500)
      .lean();

    const organizationIds = organizations.map((organization) => organization._id);
    const pendingSubscriptions = organizationIds.length
      ? await Subscription.find({ organization: { $in: organizationIds }, status: 'pending_payment' })
        .select('organization plan planCode billingCycle status metadata createdAt')
        .populate('plan', 'name code')
        .sort({ createdAt: -1 })
        .lean()
      : [];
    const pendingByOrganization = new Map();
    for (const subscription of pendingSubscriptions) {
      const key = String(subscription.organization);
      if (!pendingByOrganization.has(key)) pendingByOrganization.set(key, subscription);
    }

    const now = Date.now();
    res.json({ organizations: organizations.map((organization) => {
      const current = organization.currentSubscription;
      const pending = pendingByOrganization.get(String(organization._id));
      const subscriptionIsActive = current?.status === 'active'
        && current.currentPeriodEnd instanceof Date
        && current.currentPeriodEnd.getTime() > now;
      const currentIsActive = subscriptionIsActive
        && organization.status === 'active'
        && organization.subscriptionExpiresAt instanceof Date
        && organization.subscriptionExpiresAt.getTime() > now;
      const status = organization.status === 'active' && !currentIsActive ? 'expired' : organization.status;
      const subscriptionStatus = current
        ? (subscriptionIsActive ? 'active' : current.status === 'active' ? 'expired' : current.status)
        : pending?.status || '';
      const displaySubscription = current || pending;
      return {
        id: String(organization._id),
        name: organization.name,
        slug: organization.slug,
        billingEmail: organization.billingEmail,
        ownerName: organization.ownerUser?.name || '',
        ownerEmail: organization.ownerUser?.email || '',
        status,
        registeredAt: organization.createdAt,
        planName: displaySubscription?.plan?.name || '',
        planCode: displaySubscription?.plan?.code || displaySubscription?.planCode || '',
        billingCycle: displaySubscription?.billingCycle || '',
        subscriptionStatus,
        paidThrough: current?.currentPeriodEnd || organization.subscriptionExpiresAt || null,
        pendingAmountPaise: pending?.metadata?.expectedAmountPaise ?? null,
      };
    }) });
  } catch (err) { next(err); }
});

router.get('/plans', async (_req, res, next) => {
  try {
    const plans = await Plan.find({}).sort({ code: 1 }).lean();
    res.json({ plans });
  } catch (err) { next(err); }
});

// Prices are stored in paise (₹1 = 100 paise). Tier limits/features remain
// fixed to the agreed package definitions; only a Super Admin can set prices.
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
    const plan = await Plan.findOneAndUpdate(
      { code: req.params.code },
      { $set: patch },
      { new: true, runValidators: true },
    ).lean();
    if (!plan) return res.status(404).json({ message: 'Plan not found.' });
    res.json({ plan });
  } catch (err) { next(err); }
});

export default router;
