'use strict';
import { UAC } from '../lib/sd.js';

export const rule = (r) => r;
export const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** "a, b, c, … 12 more" */
export const list = (items, n = 8) => {
  const a = items.map(String);
  return a.slice(0, n).join(', ') + (a.length > n ? `, … ${a.length - n} more` : '');
};
export const ageDays = (date, now) => (date ? (now.getTime() - date.getTime()) / 86400000 : null);
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
export const scopeOf = (inv) => inv.d.domainDns || '';

/** Worst findings first, so the per-check cap never hides the serious ones. */
export const bySeverity = (a, b) => (SEV_ORDER[a.severity || 'info'] ?? 9) - (SEV_ORDER[b.severity || 'info'] ?? 9);

/** Distinguished names (lower case) of members of the AdminSDHolder-protected groups; throws Unavailable if the groups could not be read. */
export function privilegedSet(inv) { inv.get('privGroups'); return inv.d.privilegedDns; }
export function tier0Set(inv) { inv.get('privGroups'); return inv.d.tier0Dns; }
export const isPriv = (inv, account) => privilegedSet(inv).has(account.dn.toLowerCase());
export const group = (inv, key) => inv.get('privGroups').find((g) => g.key === key);

export const userRes = (u) => `user/${u.sam}`;
export const computerRes = (c) => `computer/${c.sam}`;
export const domainRes = (inv) => `domain/${inv.d.domainDns}`;
/** The resource of a group member: a user, a computer or a principal from another domain (a foreign security principal). */
export const memberRes = (m) => (m.type === 'computer' ? `computer/${m.sam}` : m.type === 'foreign' ? `principal/${m.sam}` : `user/${m.sam}`);

/**
 * Per-check cap of the checks that report ONE FINDING PER ACCOUNT / COMPUTER over a whole directory (stale, old password, no LAPS …): a
 * large domain has thousands of them. The worst come first (bySeverity), and the run notes how many were left out.
 */
export const BULK_CAP = 500;
export { UAC };
