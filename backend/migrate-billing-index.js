import 'dotenv/config';
import mongoose from 'mongoose';

const LEGACY_INDEX_NAME = 'provider_1_providerSubscriptionId_1';
const LEGACY_INDEX_KEY = { provider: 1, providerSubscriptionId: 1 };

async function main() {
  if (!process.env.MONGO_URI) throw new Error('MONGO_URI is required.');
  await mongoose.connect(process.env.MONGO_URI);

  const collection = mongoose.connection.collection('subscriptions');
  const indexes = await collection.indexes();
  const legacy = indexes.find((index) => index.name === LEGACY_INDEX_NAME);
  if (!legacy) {
    console.log('Legacy Razorpay subscription index is not present; no change needed.');
    return;
  }

  const isExpectedIndex = legacy.unique === true
    && legacy.key?.provider === LEGACY_INDEX_KEY.provider
    && legacy.key?.providerSubscriptionId === LEGACY_INDEX_KEY.providerSubscriptionId
    && Object.keys(legacy.key).length === 2;
  if (!isExpectedIndex) {
    throw new Error(`Index ${LEGACY_INDEX_NAME} exists with an unexpected definition; no index was dropped.`);
  }

  // The app currently uses Razorpay Orders, so this recurring-subscription
  // index is unused. Its sparse compound form still indexed every row because
  // provider is always present, causing duplicate-key errors for blank IDs.
  await collection.dropIndex(LEGACY_INDEX_NAME);
  console.log(`Dropped obsolete ${LEGACY_INDEX_NAME}; no subscription records were changed.`);
}

main()
  .catch((error) => {
    console.error(`Billing index migration failed: ${error.message}`);
    process.exitCode = 1;
  })
  .finally(async () => {
    await mongoose.disconnect().catch(() => {});
  });
