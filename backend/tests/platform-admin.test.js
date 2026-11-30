import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import jwt from 'jsonwebtoken';

process.env.JWT_SECRET = 'platform-admin-route-test-secret';
const mongoose = (await import('mongoose')).default;
const User = (await import('../models/User.js')).default;
const Organization = (await import('../models/Organization.js')).default;
const Subscription = (await import('../models/Subscription.js')).default;
const Plan = (await import('../models/Plan.js')).default;
const { default: platformRoutes } = await import('../routes/platform.routes.js');

const query = (value) => ({ select() { return this; }, sort() { return this; }, lean() { return Promise.resolve(value); }, then(resolve, reject) { return Promise.resolve(value).then(resolve, reject); } });
Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true, writable: true });
User.findById = () => query({ _id: 'super-admin-id', role: 'super_admin', organization: null, active: true, mustChangePassword: false });

let server;
let base;
const token = jwt.sign({ id: 'super-admin-id', role: 'super_admin', email: 'platform@test' }, process.env.JWT_SECRET);
const call = (method, path, body) => new Promise((resolve, reject) => {
  const data = body === undefined ? null : JSON.stringify(body);
  const request = http.request(`${base}${path}`, { method, headers: { Authorization: `Bearer ${token}`, ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}) } }, (response) => {
    let text = '';
    response.on('data', (chunk) => { text += chunk; });
    response.on('end', () => resolve({ status: response.statusCode, json: text ? JSON.parse(text) : null }));
  });
  request.on('error', reject);
  if (data) request.write(data);
  request.end();
});

before(async () => {
  const app = express(); app.use(express.json()); app.use('/api/platform', platformRoutes);
  server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((resolve) => server.close(resolve)));

test('Super Admin can edit bounded plan features and limits; invalid values are rejected', async () => {
  const originalUpdate = Plan.findOneAndUpdate;
  const changes = [];
  Plan.findOneAndUpdate = (filter, update) => {
    changes.push({ filter, update });
    return { lean: async () => ({ code: filter.code, ...update.$set }) };
  };
  try {
    const saved = await call('PUT', '/api/platform/plans/business/configuration', {
      limits: undefined,
      endpoints: 75,
      users: 12,
      features: { responseActions: false, playbooks: true },
      enabled: true,
      publicSignup: false,
      description: 'Business package',
    });
    assert.equal(saved.status, 200);
    assert.equal(changes[0].update.$set['limits.endpoints'], 75);
    assert.equal(changes[0].update.$set['features.responseActions'], false);
    assert.equal(changes[0].update.$set['features.playbooks'], true);
    assert.equal(changes[0].update.$set.publicSignup, false);

    const invalid = await call('PUT', '/api/platform/plans/business/configuration', { users: 0 });
    assert.equal(invalid.status, 400);
    assert.match(invalid.json.message, /positive whole number/);
  } finally { Plan.findOneAndUpdate = originalUpdate; }
});

test('Super Admin can suspend, reactivate conservatively, manage owner access, and reset credentials', async () => {
  const originals = { organizationFindOne: Organization.findOne, userFindOne: User.findOne, userCount: User.countDocuments, planFindOne: Plan.findOne, subscriptionFindOne: Subscription.findOne, subscriptionCreate: Subscription.create };
  const organization = { _id: '650000000000000000000601', name: 'Managed Tenant', ownerUser: '650000000000000000000602', currentSubscription: null, isLegacy: false, status: 'active', async save() {} };
  const owner = { _id: organization.ownerUser, organization: organization._id, role: 'admin', name: 'Owner', email: 'managed@test.invalid', active: true, async save() {} };
  Organization.findOne = () => query(organization);
  User.findOne = async () => owner;
  User.countDocuments = async () => 1;
  Plan.findOne = async () => ({ _id: 'business-plan', code: 'business', name: 'Business' });
  Subscription.findOne = () => query(null);
  Subscription.create = async (fields) => ({ _id: 'pending-subscription-id', ...fields, currentPeriodEnd: null, async save() {} });
  try {
    const planAssigned = await call('PATCH', `/api/platform/organizations/${organization._id}/plan`, { planCode: 'business', billingCycle: 'monthly' });
    assert.equal(planAssigned.status, 200);
    assert.equal(planAssigned.json.noPaymentCollected, true);
    assert.equal(organization.currentSubscription, 'pending-subscription-id');
    const suspended = await call('PATCH', `/api/platform/organizations/${organization._id}/status`, { status: 'suspended' });
    assert.equal(suspended.status, 200);
    assert.equal(organization.status, 'suspended');
    const reactivated = await call('PATCH', `/api/platform/organizations/${organization._id}/status`, { status: 'active' });
    assert.equal(reactivated.status, 200);
    assert.equal(organization.status, 'pending_payment', 'reactivation without paid subscription does not grant access');
    const disabled = await call('PATCH', `/api/platform/organizations/${organization._id}/admin-status`, { active: false });
    assert.equal(disabled.status, 200);
    assert.equal(owner.active, false);
    const reset = await call('POST', `/api/platform/organizations/${organization._id}/admin-password-reset`);
    assert.equal(reset.status, 200);
    assert.equal(owner.mustChangePassword, true);
    assert.match(reset.json.temporaryPassword, /[A-Za-z0-9]/);
  } finally {
    Organization.findOne = originals.organizationFindOne;
    User.findOne = originals.userFindOne;
    User.countDocuments = originals.userCount;
    Plan.findOne = originals.planFindOne;
    Subscription.findOne = originals.subscriptionFindOne;
    Subscription.create = originals.subscriptionCreate;
  }
});

test('Super Admin company creation creates a pending company and one-time forced-change admin password', async () => {
  const originals = { organizationExists: Organization.exists, organizationCreate: Organization.create, userExists: User.exists, userCreate: User.create };
  let createdOrg;
  let createdUser;
  Organization.exists = async () => false;
  Organization.create = async (fields) => {
    createdOrg = { _id: '650000000000000000000501', ...fields, async save() {} };
    return createdOrg;
  };
  User.exists = async () => false;
  User.create = async (fields) => { createdUser = { _id: '650000000000000000000502', ...fields }; return createdUser; };
  try {
    const result = await call('POST', '/api/platform/organizations', { companyName: 'Test Tenant Ltd', ownerName: 'Tenant Owner', email: 'owner@test.invalid' });
    assert.equal(result.status, 201);
    assert.equal(result.json.organization.status, 'pending_payment');
    assert.equal(result.json.mustChangePassword, true);
    assert.match(result.json.temporaryPassword, /[A-Za-z]/);
    assert.match(result.json.temporaryPassword, /[0-9]/);
    assert.equal(createdUser.mustChangePassword, true);
    assert.equal(createdUser.role, 'admin');
  } finally {
    Organization.exists = originals.organizationExists;
    Organization.create = originals.organizationCreate;
    User.exists = originals.userExists;
    User.create = originals.userCreate;
  }
});
