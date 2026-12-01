import 'dotenv/config';
import crypto from 'node:crypto';
import mongoose from 'mongoose';
import AgentCredential from './models/AgentCredential.js';
import Organization from './models/Organization.js';
import Plan from './models/Plan.js';
import Subscription from './models/Subscription.js';
import User from './models/User.js';
import { issueAgentCredential } from './services/agentCredential.service.js';
import { generatePassword } from './utils/passwords.js';
import { getSubscriptionAccess } from './services/subscriptionAccess.service.js';

const PREFIX = 'expiry-test-';
const usage = `Usage (LOCAL disposable MongoDB only):
  node expiry-test-fixture.js create [windows|linux] [endpointId]
  node expiry-test-fixture.js status <organizationId>
  node expiry-test-fixture.js grace <organizationId>
  node expiry-test-fixture.js expired <organizationId>
  node expiry-test-fixture.js restore <organizationId>
  node expiry-test-fixture.js cleanup <organizationId>

Required safety opt-in:
  AIBOO_EXPIRY_TEST_MODE=I_UNDERSTAND_TEST_DATABASE_ONLY
  MONGO_URI=mongodb://127.0.0.1:27017/aiboo_expiry_test
`;

function assertTestDatabase() {
  if (process.env.AIBOO_EXPIRY_TEST_MODE !== 'I_UNDERSTAND_TEST_DATABASE_ONLY') {
    throw new Error('Refusing to run: explicitly set AIBOO_EXPIRY_TEST_MODE=I_UNDERSTAND_TEST_DATABASE_ONLY.');
  }
  const raw = String(process.env.MONGO_URI || '');
  let uri;
  try { uri = new URL(raw); } catch { throw new Error('MONGO_URI must point to a local disposable MongoDB database.'); }
  const localHosts = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
  const databaseName = decodeURIComponent(uri.pathname.replace(/^\//, ''));
  if (!['mongodb:', 'mongodb+srv:'].includes(uri.protocol)
      || !localHosts.has(uri.hostname.toLowerCase())
      || !databaseName.endsWith('_expiry_test')) {
    throw new Error('Refusing to run: fixture requires a LOCAL MongoDB host and a database name ending in _expiry_test. No records were changed.');
  }
  return raw;
}

function organizationIdArg(value) {
  if (!mongoose.Types.ObjectId.isValid(value)) throw new Error('Provide the test organization ID printed by the create command.');
  return new mongoose.Types.ObjectId(value);
}

async function findTestRecords(value) {
  const organization = await Organization.findById(organizationIdArg(value));
  if (!organization || !String(organization.slug || '').startsWith(PREFIX)) {
    throw new Error('No fixture-owned test company found for that ID. No records were changed.');
  }
  const subscription = organization.currentSubscription
    ? await Subscription.findOne({ _id: organization.currentSubscription, organization: organization._id })
    : null;
  return { organization, subscription };
}

async function createFixture(platform = 'windows', requestedEndpointId = '') {
  const os = String(platform || 'windows').toLowerCase();
  if (!['windows', 'linux'].includes(os)) throw new Error('Agent platform must be windows or linux.');
  const plan = await Plan.findOne({ code: 'business', enabled: true });
  if (!plan) throw new Error('Business plan not found. In the disposable DB only, run `npm run plans:seed` first.');

  const suffix = crypto.randomBytes(5).toString('hex');
  const now = new Date();
  const endpointId = String(requestedEndpointId || `expiry-test-${suffix}`).trim();
  if (!/^[a-zA-Z0-9_.:@-]{1,160}$/.test(endpointId)) throw new Error('Endpoint ID must use letters, numbers, dot, underscore, colon, at-sign, or hyphen (max 160 characters).');
  const organization = await Organization.create({
    name: `AiBoO Expiry Test ${suffix}`,
    slug: `${PREFIX}${suffix}`,
    billingEmail: `owner-${suffix}@example.invalid`,
    status: 'active',
    subscriptionExpiresAt: new Date(now.getTime() + 30 * 86400000),
  });
  let owner;
  let subscription;
  let credential;
  const temporaryPassword = generatePassword();
  try {
    owner = await User.create({
      name: `Expiry Test Owner ${suffix}`,
      email: `owner-${suffix}@example.invalid`,
      password: temporaryPassword,
      role: 'admin',
      organization: organization._id,
      mustChangePassword: true,
    });
    organization.ownerUser = owner._id;
    subscription = await Subscription.create({
      organization: organization._id,
      plan: plan._id,
      planCode: plan.code,
      billingCycle: 'monthly',
      status: 'active',
      currentPeriodStart: now,
      currentPeriodEnd: organization.subscriptionExpiresAt,
      activatedAt: now,
      metadata: { localExpiryTestFixture: true },
    });
    organization.currentSubscription = subscription._id;
    await organization.save();
    credential = await issueAgentCredential({
      organizationId: organization._id,
      endpointId,
      label: 'Disposable expiry-test endpoint',
      platform: os,
      createdBy: owner._id,
    });
  } catch (error) {
    if (credential?.id) await AgentCredential.deleteOne({ _id: credential.id }).catch(() => {});
    if (subscription?._id) await Subscription.deleteOne({ _id: subscription._id }).catch(() => {});
    if (owner?._id) await User.deleteOne({ _id: owner._id }).catch(() => {});
    await Organization.deleteOne({ _id: organization._id }).catch(() => {});
    throw error;
  }
  return {
    warning: 'TEST ONLY: no payment was taken. Use only this local disposable company and endpoint.',
    organizationId: String(organization._id),
    organizationName: organization.name,
    slug: organization.slug,
    ownerEmail: owner.email,
    temporaryPassword,
    endpointId,
    agentPlatform: os,
    agentCredential: credential.token,
    paidThrough: organization.subscriptionExpiresAt.toISOString(),
    database: mongoose.connection.name,
  };
}

async function setStage(value, stage) {
  const { organization, subscription } = await findTestRecords(value);
  if (!subscription || subscription.status !== 'active') throw new Error('Fixture subscription is missing or not active.');
  const now = Date.now();
  if (stage === 'grace') subscription.currentPeriodEnd = new Date(now - 60_000);
  else if (stage === 'expired') subscription.currentPeriodEnd = new Date(now - 3 * 86400000 - 60_000);
  else if (stage === 'restore') subscription.currentPeriodEnd = new Date(now + 30 * 86400000);
  else throw new Error('Unknown fixture stage.');
  await subscription.save();
  organization.subscriptionExpiresAt = subscription.currentPeriodEnd;
  organization.status = 'active';
  await organization.save();
  return {
    organizationId: String(organization._id),
    stage,
    access: getSubscriptionAccess(organization),
    database: mongoose.connection.name,
    warning: 'Only the fixture-owned expiry-test company was changed. This does not simulate or collect a payment.',
  };
}

async function showStatus(value) {
  const { organization, subscription } = await findTestRecords(value);
  return {
    organizationId: String(organization._id),
    name: organization.name,
    status: organization.status,
    subscriptionStatus: subscription?.status || null,
    paidThrough: subscription?.currentPeriodEnd || null,
    access: getSubscriptionAccess(organization),
    database: mongoose.connection.name,
  };
}

async function cleanup(value) {
  const { organization } = await findTestRecords(value);
  const [credentials, subscriptions, users] = await Promise.all([
    AgentCredential.deleteMany({ organization: organization._id }),
    Subscription.deleteMany({ organization: organization._id }),
    User.deleteMany({ organization: organization._id }),
  ]);
  await Organization.deleteOne({ _id: organization._id, slug: new RegExp(`^${PREFIX}`) });
  return {
    removed: { credentials: credentials.deletedCount, subscriptions: subscriptions.deletedCount, users: users.deletedCount, organizations: 1 },
    database: mongoose.connection.name,
    warning: 'Only the fixture-owned expiry-test company and its tenant-bound records were removed.',
  };
}

async function main() {
  const [command, argument, endpointId] = process.argv.slice(2);
  if (!command || command === '--help' || command === '-h') {
    console.log(usage);
    return;
  }
  const uri = assertTestDatabase();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 5000 });
  let result;
  if (command === 'create') result = await createFixture(argument || 'windows', endpointId || '');
  else if (command === 'status') result = await showStatus(argument);
  else if (command === 'grace' || command === 'expired' || command === 'restore') result = await setStage(argument, command);
  else if (command === 'cleanup') result = await cleanup(argument);
  else throw new Error(usage);
  console.log(JSON.stringify(result, null, 2));
}

main()
  .catch((error) => {
    console.error(`[expiry-test-fixture] ${error.message}`);
    process.exitCode = 1;
  })
  .finally(async () => { await mongoose.disconnect().catch(() => {}); });
