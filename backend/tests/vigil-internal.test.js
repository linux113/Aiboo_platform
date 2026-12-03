import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { once } from 'node:events';
import Organization from '../models/Organization.js';
import Subscription from '../models/Subscription.js';
import Plan from '../models/Plan.js';
import Detection from '../models/Detection.js';
import router from '../routes/vigilInternal.routes.js';

const ORG_ID = '650000000000000000000001';
const EVENT_ID = '550e8400-e29b-41d4-a716-446655440000';
const KEY = 'unit-test-key-that-is-not-a-production-secret';
const event = () => ({
  schema: 'xenthives.security_event', schema_version: '1.0', event_id: EVENT_ID,
  event_type: 'restricted_zone_entry', producer: 'vigil', occurred_at: '2026-01-02T03:04:05Z',
  camera_time: null, tenant_id: ORG_ID, site_id: 'site-1', camera_id: 'camera-1',
  zone_id: 'zone-1', rule_id: 'rule-1',
  object: { class: 'person', temporary_track_id: 'track-7', confidence: 0.91 },
  severity: 'high', reason: 'Person entered restricted area', evidence: { snapshot_key: 'tenant/camera/event.jpg' },
  privacy: { identity_features_used: false, cross_camera_tracking: false },
});

async function withServer(run, apiKey = KEY) {
  process.env.VIGIL_INTERNAL_API_KEY = apiKey;
  const app = express();
  app.use(express.json({ limit: '64kb' }));
  app.use('/api/internal/vigil', router);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try { await run(`http://127.0.0.1:${server.address().port}/api/internal/vigil`); }
  finally { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
}

function stubActiveWorkspace() {
  Organization.findById = () => ({ select: async () => ({
    _id: ORG_ID, status: 'active', isLegacy: false,
    subscriptionExpiresAt: new Date(Date.now() + 86400000), currentSubscription: 'sub-1',
  }) });
  Subscription.findOne = () => ({ select: async () => ({
    status: 'active', currentPeriodEnd: new Date(Date.now() + 86400000), plan: 'plan-1',
  }) });
  Plan.findById = () => ({ select: async () => ({ enabled: true }) });
}

test('VIGIL internal routes reject requests without the private service key', async () => {
  await withServer(async (base) => {
    const response = await fetch(`${base}/organizations/${ORG_ID}/access`);
    assert.equal(response.status, 401);
  });
});

test('VIGIL internal routes fail closed on an undersized configured key', async () => {
  await withServer(async (base) => {
    const response = await fetch(`${base}/organizations/${ORG_ID}/access`, { headers: { 'x-api-key': 'short' } });
    assert.equal(response.status, 503);
  }, 'short');
});

test('event ingress validates the envelope, writes tenant-scoped detection, and is idempotent', async () => {
  stubActiveWorkspace();
  let inserted;
  let alreadyExists = false;
  Detection.updateOne = async (_filter, update) => {
    if (alreadyExists) return { upsertedCount: 0 };
    inserted = update.$setOnInsert;
    alreadyExists = true;
    return { upsertedCount: 1 };
  };
  Detection.findOne = async () => inserted;

  await withServer(async (base) => {
    const bad = event();
    bad.privacy.cross_camera_tracking = true;
    const rejected = await fetch(`${base}/events`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': KEY }, body: JSON.stringify(bad),
    });
    assert.equal(rejected.status, 400);
    const malformedConfidence = event();
    malformedConfidence.object.confidence = "0.91";
    const invalid = await fetch(`${base}/events`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': KEY }, body: JSON.stringify(malformedConfidence),
    });
    assert.equal(invalid.status, 400);

    const response = await fetch(`${base}/events`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': KEY }, body: JSON.stringify(event()),
    });
    assert.equal(response.status, 201);
    assert.equal(inserted.organization, ORG_ID);
    assert.equal(inserted.vigilEventId, EVENT_ID);
    assert.equal(inserted.type, 'person');
    assert.equal(inserted.confidence, 91);
    assert.equal(inserted.metadata.evidence.snapshot_key, 'tenant/camera/event.jpg');

    const duplicate = await fetch(`${base}/events`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': KEY }, body: JSON.stringify(event()),
    });
    assert.equal(duplicate.status, 200);
    assert.equal((await duplicate.json()).duplicate, true);
  });
});

test('entitlement endpoint suspends monitoring after the three-day grace window', async () => {
  const expiredAt = new Date(Date.now() - 4 * 86400000);
  Organization.findById = () => ({ select: async () => ({
    _id: ORG_ID, status: 'active', isLegacy: false,
    subscriptionExpiresAt: expiredAt, currentSubscription: 'sub-1',
  }) });
  Subscription.findOne = () => ({ select: async () => ({
    status: 'active', currentPeriodEnd: expiredAt, plan: 'plan-1',
  }) });
  Plan.findById = () => ({ select: async () => ({ enabled: true }) });

  await withServer(async (base) => {
    const response = await fetch(`${base}/organizations/${ORG_ID}/access`, { headers: { 'x-api-key': KEY } });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.access, false);
    assert.equal(body.state, 'expired');
    assert.equal(body.monitoringEnabled, false);
  });
});

test('entitlement endpoint allows monitoring in the configured grace window', async () => {
  Organization.findById = () => ({ select: async () => ({
    _id: ORG_ID, status: 'active', isLegacy: false,
    subscriptionExpiresAt: new Date(Date.now() - 60_000), currentSubscription: 'sub-1',
  }) });
  Subscription.findOne = () => ({ select: async () => ({
    status: 'active', currentPeriodEnd: new Date(Date.now() - 60_000), plan: 'plan-1',
  }) });
  Plan.findById = () => ({ select: async () => ({ enabled: true }) });

  await withServer(async (base) => {
    const response = await fetch(`${base}/organizations/${ORG_ID}/access`, { headers: { 'x-api-key': KEY } });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.access, true);
    assert.equal(body.state, 'grace');
    assert.equal(body.readOnly, true);
    assert.equal(body.monitoringEnabled, true);
  });
});
