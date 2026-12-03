'use strict';
import { rule, scopeOf, tenantRes } from './util.js';
import { na, unassessed } from '../../vm/lib/engine.js';

const enabled = (p) => p.state === 'enabled';
const allUsers = (p) => (p.users.includeUsers || []).includes('All');
const allApps = (p) => (p.apps.includeApplications || []).includes('All');
/** Does the grant control actually force MFA (not "MFA or a compliant device")? */
const forcesMfa = (p) => !!p.grant && (p.grant.strength || (p.grant.controls.includes('mfa') && (p.grant.operator === 'AND' || p.grant.controls.length === 1)));
const blocks = (p) => !!p.grant && p.grant.controls.includes('block');

function mfaAllUsersPolicies(cas) { return cas.filter((p) => enabled(p) && allUsers(p) && allApps(p) && forcesMfa(p)); }

/** Security Defaults / Conditional Access: returns { sd, ca, why } where each may be null when it could not be read. */
function posture(inv) {
  let sd = null, ca = null;
  try { sd = inv.get('securityDefaults'); } catch { /* optional */ }
  try { ca = inv.get('caPolicies'); } catch { /* optional */ }
  return { sd, ca };
}
const needCa = (inv) => {
  const { sd, ca } = posture(inv);
  if (sd && sd.enabled) return { na: 'Security Defaults are enabled; they enforce MFA and block legacy authentication for every user' };
  if (!ca) return { unassessed: `Conditional Access policies could not be read (${(inv.status.get('caPolicies') || {}).reason || 'not collected'})` };
  return { ca };
};

export default [
  rule({
    id: 'eid-baseline-no-mfa-enforcement', area: 'conditional-access', severity: 'high', title: 'MFA is not enforced for the tenant (no Security Defaults and no all-users MFA policy)',
    description: 'If neither Security Defaults nor a Conditional Access policy requires multi-factor authentication for everyone, a single phished or sprayed password is enough to sign in to the tenant.',
    remediation: 'Enable Security Defaults (free tenants) or create a Conditional Access policy that requires MFA (preferably phishing-resistant authentication strength) for all users and all cloud apps, with only emergency-access accounts excluded.',
    evaluate(inv) {
      const { sd, ca } = posture(inv);
      if (sd && sd.enabled) return [];
      if (ca && mfaAllUsersPolicies(ca).length) return [];
      if (!ca) return unassessed(`Conditional Access policies could not be read (${(inv.status.get('caPolicies') || {}).reason || 'not collected'})`);
      return [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: `Security Defaults are ${sd ? 'disabled' : 'not readable'} and no enabled Conditional Access policy requires MFA for all users and all cloud apps (${ca.length} policies reviewed).` }];
    },
  }),
  rule({
    id: 'eid-ca-mfa-all-users', area: 'conditional-access', severity: 'high', title: 'No Conditional Access policy requires MFA for all users',
    description: 'Without a policy that requires MFA for every user on every app, accounts outside the policies you wrote (new users, new apps, contractors) sign in with a password only.',
    remediation: 'Create a policy targeting All users and All cloud apps that grants access only with MFA or an authentication strength, and exclude only your emergency-access accounts.',
    evaluate(inv) {
      const n = needCa(inv);
      if (n.na) return na(n.na);
      if (n.unassessed) return unassessed(n.unassessed);
      return mfaAllUsersPolicies(n.ca).length ? [] : [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: `None of ${n.ca.length} Conditional Access policies is an enabled policy for All users / All cloud apps that forces MFA.` }];
    },
  }),
  rule({
    id: 'eid-ca-mfa-admins', area: 'conditional-access', severity: 'high', title: 'Administrator roles in use are not covered by an MFA policy',
    description: 'Administrator accounts are the highest-value targets. Every directory role that has assignments must be covered by a Conditional Access policy that forces MFA (or the tenant needs an all-users MFA policy).',
    remediation: 'Create (or extend) a Conditional Access policy that includes all directory roles and requires phishing-resistant MFA, and exclude only emergency-access accounts.',
    evaluate(inv) {
      const n = needCa(inv);
      if (n.na) return na(n.na);
      if (n.unassessed) return unassessed(n.unassessed);
      if (mfaAllUsersPolicies(n.ca).length) return [];
      const holders = inv.get('privilegedHolders').filter((h) => h.type === 'user');
      const covered = new Set();
      for (const p of n.ca.filter((x) => enabled(x) && forcesMfa(x) && allApps(x))) for (const r of p.users.includeRoles || []) covered.add(r);
      const inUse = new Map();
      for (const h of holders) for (const [id, name] of h.roles) inUse.set(id, name);
      const uncovered = [...inUse].filter(([id]) => !covered.has(id));
      // one finding per directory role that has users and no MFA policy
      return uncovered.map(([, roleName]) => ({ resource: `role/${roleName}`, scope: scopeOf(inv), detail: `The directory role ${roleName} has assigned users and no enabled Conditional Access policy that requires MFA for it.` }));
    },
  }),
  rule({
    id: 'eid-ca-block-legacy-auth', area: 'conditional-access', severity: 'high', title: 'Legacy authentication is not blocked',
    description: 'Legacy protocols (IMAP, POP, SMTP AUTH, older Office clients, ActiveSync) cannot do MFA, so they are the preferred path for password spraying and credential stuffing against cloud accounts.',
    remediation: 'Create a Conditional Access policy for All users and All cloud apps with client apps "Exchange ActiveSync clients" and "Other clients" and the grant control "Block access" (report-only first to find dependencies).',
    evaluate(inv) {
      const n = needCa(inv);
      if (n.na) return na(n.na);
      if (n.unassessed) return unassessed(n.unassessed);
      const ok = n.ca.some((p) => enabled(p) && allUsers(p) && allApps(p) && blocks(p) && p.clientAppTypes.includes('exchangeActiveSync') && p.clientAppTypes.includes('other'));
      return ok ? [] : [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'No enabled policy blocks the "Exchange ActiveSync" and "Other" client app types for all users and all cloud apps.' }];
    },
  }),
  rule({
    id: 'eid-ca-report-only', area: 'conditional-access', severity: 'low', title: 'Conditional Access policy is only in report-only mode',
    description: 'A policy in report-only mode logs what it would do but does not enforce anything. Policies left in that state for months give a false sense of protection.',
    remediation: 'Review the report-only results in the sign-in logs and switch the policy to "On", or delete it.',
    evaluate(inv) {
      const ca = inv.get('caPolicies');
      return ca.filter((p) => p.state === 'enabledForReportingButNotEnforced').map((p) => ({ resource: `policy/${p.name}`, scope: scopeOf(inv), detail: `"${p.name}" is in report-only mode.` }));
    },
  }),
  rule({
    id: 'eid-ca-excluded-users', area: 'conditional-access', severity: 'medium', title: 'MFA / block policy excludes many individual users or groups',
    description: 'Every excluded user or group is a hole in the policy. More than two individually excluded users (emergency-access accounts) or any excluded group usually means a forgotten exception.',
    remediation: 'Keep exclusions to two emergency-access accounts, protect those with alerting and a strong credential, and replace other exclusions with a narrower policy or a documented, reviewed exception group.',
    evaluate(inv) {
      const ca = inv.get('caPolicies');
      const out = [];
      for (const p of ca.filter((x) => enabled(x) && allUsers(x) && (forcesMfa(x) || blocks(x)))) {
        const eu = (p.users.excludeUsers || []).length, eg = (p.users.excludeGroups || []).length;
        if (eu > 2 || eg > 0) out.push({ resource: `policy/${p.name}`, scope: scopeOf(inv), detail: `"${p.name}" excludes ${eu} user(s) and ${eg} group(s).` });
      }
      return out;
    },
  }),
];
