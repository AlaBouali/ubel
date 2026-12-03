'use strict';
import { rule, scopeOf, ROLE, BULK_CAP } from './util.js';

export default [
  rule({
    id: 'eid-authmethod-weak-methods', area: 'authentication', severity: 'low', title: 'SMS or voice call is enabled as an authentication method',
    description: 'SMS and voice calls can be intercepted (SIM swap, SS7, social engineering of carriers) and are open to MFA-fatigue style abuse. They are the weakest second factors Entra supports.',
    remediation: 'Disable SMS and Voice in the Authentication methods policy (or scope them to a small group that cannot use anything else) and move users to Microsoft Authenticator with number matching, FIDO2 security keys or passkeys.',
    evaluate(inv) {
      return inv.get('authMethods').filter((m) => ['Sms', 'Voice'].includes(m.id) && m.state === 'enabled').map((m) => ({ resource: `authmethod/${m.id}`, scope: scopeOf(inv), detail: `The ${m.id} authentication method is enabled.` }));
    },
  }),
  rule({
    id: 'eid-authmethod-tap-reusable', area: 'authentication', severity: 'low', title: 'Temporary Access Pass can be used more than once',
    description: 'A Temporary Access Pass that is not one-time stays valid for its whole lifetime, which turns a bootstrap credential into a reusable one.',
    remediation: 'Set "One-time use" to Yes in the Temporary Access Pass method settings and keep the lifetime short.',
    evaluate(inv) {
      const t = inv.get('authMethods').find((m) => m.id === 'TemporaryAccessPass');
      return t && t.state === 'enabled' && t.isUsableOnce === false ? [{ resource: 'authmethod/TemporaryAccessPass', scope: scopeOf(inv), detail: `Temporary Access Pass is reusable (default lifetime ${t.defaultLifetimeInMinutes ?? 'unknown'} minutes).` }] : [];
    },
  }),
  rule({
    id: 'eid-mfa-admins-not-registered', area: 'authentication', severity: 'high', title: 'Administrators have not registered for MFA',
    description: 'An administrator who has no MFA method registered can sign in with the password alone (or can be tricked into registering the attacker\'s method on first use).',
    remediation: 'Have the administrators register a phishing-resistant method now and enforce it with a Conditional Access policy (see eid-ca-mfa-admins).',
    evaluate(inv) {
      const reg = inv.get('mfaRegistration');
      let holders = [];
      try { holders = inv.get('privilegedHolders'); } catch { /* severity falls back to high */ }
      const ga = new Set(holders.filter((h) => h.roles.has(ROLE.GLOBAL_ADMIN)).map((h) => h.id));
      return reg.filter((r) => r.isAdmin && !r.mfaRegistered).map((r) => ({ resource: `user/${r.upn}`, scope: scopeOf(inv), severity: ga.has(r.id) ? 'critical' : 'high', detail: `${r.upn} is an administrator and has no MFA method registered${ga.has(r.id) ? ' (Global Administrator)' : ''}.` }));
    },
  }),
  rule({
    id: 'eid-mfa-users-not-registered', area: 'authentication', severity: 'medium', title: 'Users have not registered for MFA',
    description: 'Users without a registered MFA method cannot satisfy an MFA requirement, so either they are exempt or they get locked out; they are also the accounts an attacker can register their own method on.',
    remediation: 'Run a registration campaign (Authentication methods → Registration campaign), require registration with a Conditional Access policy, and follow up on accounts that never register.',
    cap: BULK_CAP,
    evaluate(inv) {
      const reg = inv.get('mfaRegistration').filter((r) => !r.isAdmin && String(r.userType).toLowerCase() !== 'guest');
      const missing = reg.filter((r) => !r.mfaRegistered);
      if (!missing.length) return [];
      const pct = (missing.length / reg.length) * 100;
      // one finding per user; every one is rated by how widespread the gap is (5% of the members or more: medium)
      return missing.map((r) => ({ resource: `user/${r.upn}`, scope: scopeOf(inv), severity: pct >= 5 ? 'medium' : 'low', detail: `${r.upn} has not registered an MFA method (${missing.length} of ${reg.length} member users, ${pct.toFixed(1)}%, have not).` }));
    },
  }),
  rule({
    id: 'eid-password-protection', area: 'authentication', severity: 'medium', title: 'Password protection is weakened (banned-password check off or lockout too lenient)',
    description: 'Microsoft Entra Password Protection blocks commonly used and known-breached passwords and slows down guessing with smart lockout. Disabling the banned-password check or setting a very high lockout threshold weakens both.',
    remediation: 'Re-enable the banned-password check (Entra admin center → Protection → Authentication methods → Password protection), keep the lockout threshold at 10 or lower and add organisation-specific terms to the custom list.',
    evaluate(inv) {
      const s = inv.get('passwordRules');
      if (!s) return [];
      const out = [];
      if (!s.bannedCheck) out.push({ resource: 'setting/BannedPasswordCheck', scope: scopeOf(inv), severity: 'medium', detail: 'The banned-password check is disabled in the Password Rule Settings.' });
      if (s.lockoutThreshold !== null && s.lockoutThreshold > 10) out.push({ resource: 'setting/LockoutThreshold', scope: scopeOf(inv), severity: 'low', detail: `The smart-lockout threshold is ${s.lockoutThreshold} failed attempts.` });
      return out;
    },
  }),
];
