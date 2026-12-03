import express from 'express';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import Detection from '../models/Detection.js';
import Organization from '../models/Organization.js';
import Subscription from '../models/Subscription.js';
import Plan from '../models/Plan.js';
import { getSubscriptionAccess } from '../services/subscriptionAccess.service.js';
import { getIO } from '../config/socket.js';
import logger from '../utils/logger.js';

const router = express.Router();
const sameSecret = (a, b) => {
  const left = Buffer.from(String(a || ''), 'utf8');
  const right = Buffer.from(String(b || ''), 'utf8');
  return left.length > 0 && left.length === right.length && crypto.timingSafeEqual(left, right);
};

function requireVigilService(req, res, next) {
  const expected = process.env.VIGIL_INTERNAL_API_KEY;
  if (!expected || Buffer.byteLength(expected, 'utf8') < 32) {
    return res.status(503).json({ message: 'VIGIL internal integration is not securely configured.' });
  }
  if (!sameSecret(req.get('x-api-key'), expected)) return res.status(401).json({ message: 'Unauthorized service request.' });
  next();
}

router.use(requireVigilService);

async function resolveVigilEntitlement(organization) {
  const subscription = organization.currentSubscription
    ? await Subscription.findOne({ _id: organization.currentSubscription, organization: organization._id })
        .select('status currentPeriodEnd plan')
    : null;
  const plan = subscription?.plan ? await Plan.findById(subscription.plan).select('enabled') : null;
  const paidThrough = subscription?.currentPeriodEnd || organization.subscriptionExpiresAt || null;
  const access = getSubscriptionAccess({
    status: organization.status,
    isLegacy: organization.isLegacy,
    subscriptionExpiresAt: paidThrough,
  });
  const subscriptionUsable = organization.isLegacy
    || (subscription?.status === 'active' && plan && plan.enabled !== false && access.active);
  return { access, paidThrough, active: Boolean(subscriptionUsable && access.active) };
}

// Machine-to-machine entitlement lookup used by camera workers. Returns only
// the minimum tenant entitlement state, never user, billing or payment secrets.
router.get('/organizations/:organizationId/access', async (req, res, next) => {
  try {
    const { organizationId } = req.params;
    if (!mongoose.Types.ObjectId.isValid(organizationId)) return res.status(400).json({ message: 'Invalid organization ID.' });
    const organization = await Organization.findById(organizationId)
      .select('status subscriptionExpiresAt isLegacy currentSubscription');
    if (!organization) return res.status(404).json({ message: 'Workspace not found.' });
    const { access, paidThrough, active } = await resolveVigilEntitlement(organization);
    res.set('Cache-Control', 'no-store').json({
      organizationId: String(organization._id),
      access: active,
      state: active ? access.state : (access.state === 'suspended' ? 'suspended' : 'expired'),
      readOnly: active ? access.readOnly : true,
      monitoringEnabled: active,
      expiresAt: paidThrough,
      graceUntil: access.graceUntil,
    });
  } catch (error) { next(error); }
});

const EVENT_TYPES = new Set(['restricted_zone_entry']);
const OBJECT_CLASSES = new Set(['person', 'car', 'motorcycle', 'truck', 'bus']);
const safeText = (value, maxLength) => typeof value === 'string'
  && value.trim().length > 0 && value.length <= maxLength && !/[\u0000-\u001f\u007f]/.test(value);
const safeRelativeEvidence = (value) => typeof value === 'string'
  && value.length <= 512 && !value.startsWith('/') && !value.startsWith('\\')
  && !value.includes('\\') && !/[\u0000-\u001f]/.test(value)
  && !/^https?:\/\//i.test(value)
  && !value.split('/').includes('..');

// Idempotent VIGIL event ingress. Events continue to arrive during grace for
// detection/reporting, while actual AiBoO response actions remain disabled.
router.post('/events', async (req, res, next) => {
  try {
    const event = req.body || {};
    if (Buffer.byteLength(JSON.stringify(event), 'utf8') > 64 * 1024) {
      return res.status(413).json({ message: 'VIGIL event exceeds the allowed size.' });
    }
    const { event_id: eventId, tenant_id: organizationId, site_id: siteId,
      camera_id: cameraId, zone_id: zoneId, rule_id: ruleId, event_type: eventType,
      occurred_at: occurredAt, object: detectedObject = {}, reason } = event;
    if (event.schema !== 'xenthives.security_event' || event.schema_version !== '1.0'
      || event.producer !== 'vigil'
      || !mongoose.Types.ObjectId.isValid(organizationId)
      || typeof eventId !== 'string' || !/^[a-f0-9-]{36}$/i.test(eventId)
      || ![siteId, cameraId, zoneId, ruleId, reason].every((value) => safeText(value, 500))
      || typeof occurredAt !== 'string'
      || !EVENT_TYPES.has(eventType)
      || !detectedObject || typeof detectedObject !== 'object' || Array.isArray(detectedObject)
      || !OBJECT_CLASSES.has(detectedObject.class)
      || !safeText(detectedObject.temporary_track_id, 128)
      || typeof detectedObject.confidence !== 'number' || !Number.isFinite(detectedObject.confidence)
      || detectedObject.confidence < 0 || detectedObject.confidence > 1
      || !Number.isFinite(Date.parse(occurredAt))
      || event.privacy?.identity_features_used !== false || event.privacy?.cross_camera_tracking !== false) {
      return res.status(400).json({ message: 'Invalid VIGIL event envelope.' });
    }
    const rawEvidence = event.evidence && typeof event.evidence === 'object' ? event.evidence : {};
    if (['snapshot_key', 'clip_key'].some((key) => rawEvidence[key] != null && !safeRelativeEvidence(rawEvidence[key]))) {
      return res.status(400).json({ message: 'Evidence references must be safe relative storage keys.' });
    }
    const evidence = Object.fromEntries(['snapshot_key', 'clip_key']
      .filter((key) => rawEvidence[key] != null).map((key) => [key, rawEvidence[key]]));
    const organization = await Organization.findById(organizationId)
      .select('status subscriptionExpiresAt isLegacy currentSubscription');
    if (!organization) return res.status(404).json({ message: 'Workspace not found.' });
    const { active } = await resolveVigilEntitlement(organization);
    if (!active) {
      return res.status(402).json({ message: 'Workspace is not entitled to VIGIL monitoring.' });
    }

    const mappedType = detectedObject.class === 'person' ? 'person' : 'vehicle';
    const confidence = Math.round(Number(detectedObject.confidence) * 100);
    const timestamp = new Date(occurredAt);
    const result = await Detection.updateOne(
      { vigilEventId: eventId },
      { $setOnInsert: {
        vigilEventId: eventId,
        organization: organization._id,
        cameraId,
        cameraName: String(cameraId).slice(0, 160),
        location: String(siteId).slice(0, 160),
        type: mappedType,
        severity: 'high',
        confidence,
        label: `Restricted-zone entry: ${detectedObject.class}`,
        timestamp,
        metadata: {
          producer: 'vigil', eventId, siteId, zoneId, ruleId,
          temporaryTrackId: String(detectedObject.temporary_track_id).slice(0, 128),
          reason: String(reason).slice(0, 500), evidence,
          privacy: { identityFeaturesUsed: false, crossCameraTracking: false },
        },
      } },
      { upsert: true, runValidators: true },
    );
    const detection = await Detection.findOne({ vigilEventId: eventId });
    if (!detection) return res.status(500).json({ message: 'VIGIL event could not be persisted.' });
    if (result.upsertedCount) {
      try { getIO().to(`org:${organizationId}`).emit('detection:new', detection); } catch { /* polling remains available */ }
      logger.info(`VIGIL zone event accepted organization=${organizationId} event=${String(eventId).slice(0, 64)}`);
    }
    res.status(result.upsertedCount ? 201 : 200).json({ accepted: true, duplicate: !result.upsertedCount, eventId });
  } catch (error) { next(error); }
});

export default router;
