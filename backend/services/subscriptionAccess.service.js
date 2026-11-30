export const SUBSCRIPTION_GRACE_DAYS = 3;
export const SUBSCRIPTION_GRACE_MS = SUBSCRIPTION_GRACE_DAYS * 24 * 60 * 60 * 1000;

/** Resolve workspace access from the stored paid-through date without mutating it. */
export function getSubscriptionAccess(organization, now = new Date()) {
  if (organization?.isLegacy && organization.status === 'legacy') {
    return { state: 'legacy', active: true, readOnly: false, expiresAt: null, graceUntil: null };
  }
  const paidThrough = organization?.subscriptionExpiresAt instanceof Date
    ? organization.subscriptionExpiresAt
    : null;
  if (organization?.status === 'active' && paidThrough && paidThrough.getTime() > now.getTime()) {
    return { state: 'active', active: true, readOnly: false, expiresAt: paidThrough, graceUntil: new Date(paidThrough.getTime() + SUBSCRIPTION_GRACE_MS) };
  }
  const graceUntil = paidThrough ? new Date(paidThrough.getTime() + SUBSCRIPTION_GRACE_MS) : null;
  if (organization?.status === 'active' && paidThrough && now.getTime() < graceUntil.getTime()) {
    return { state: 'grace', active: true, readOnly: true, expiresAt: paidThrough, graceUntil };
  }
  return { state: organization?.status === 'suspended' ? 'suspended' : 'expired', active: false, readOnly: true, expiresAt: paidThrough, graceUntil };
}
