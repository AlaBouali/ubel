'use strict';
export const rule = (r) => r;
export const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const bySeverity = (a, b) => (SEV_ORDER[a.severity || 'info'] ?? 9) - (SEV_ORDER[b.severity || 'info'] ?? 9);
export const list = (items, n = 8) => { const a = items.map(String); return a.slice(0, n).join(', ') + (a.length > n ? `, … ${a.length - n} more` : ''); };
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
export const ageDays = (d, now) => (d ? (now.getTime() - d.getTime()) / 86400000 : null);
export const scopeOf = (inv) => (inv.d.organization ? inv.d.organization.id : (inv.d.tenantId || ''));
/**
 * Per-check cap of the checks that report ONE FINDING PER USER / GUEST over a whole tenant (stale, no MFA registered …): a large tenant has
 * thousands of them. The worst come first, and the run notes how many were left out.
 */
export const BULK_CAP = 500;
export const tenantRes = (inv) => `tenant/${inv.d.organization ? inv.d.organization.name : (inv.d.tenantId || 'unknown')}`;

/** Role template ids of the roles Microsoft documents as the most powerful. */
export const ROLE = {
  GLOBAL_ADMIN: '62e90394-69f5-4237-9190-012177145e10',
  PRIVILEGED_ROLE_ADMIN: 'e8611ab8-c189-46e8-94e1-60213ab1f814',
  PRIVILEGED_AUTH_ADMIN: '7be44c8a-adaf-4e2a-84d6-ab2649e08a13',
  APPLICATION_ADMIN: '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3',
  CLOUD_APPLICATION_ADMIN: '158c047a-c907-4556-b7ef-446551a6b5f7',
};
export const HIGH_IMPACT_ROLES = new Set(Object.values(ROLE));
