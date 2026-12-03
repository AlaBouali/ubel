'use strict';
import { rule, scopeOf } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const COMPLEXITY = 0x1, REVERSIBLE = 0x10;

/** The default domain policy plus every fine-grained password policy, in one shape. */
function policies(inv) {
  const d = inv.get('domain').policy;
  let psos = [];
  try { psos = inv.get('psos'); } catch { /* optional */ }
  const out = [];
  if (d.minLength !== undefined) out.push({ name: 'Default domain policy', resource: `policy/Default domain policy`, minLength: d.minLength, complexity: !!(d.properties & COMPLEXITY), reversible: !!(d.properties & REVERSIBLE), lockout: d.lockoutThreshold, history: d.history });
  for (const p of psos) out.push({ name: p.name, resource: `policy/${p.name}`, minLength: p.minLength, complexity: p.complexity, reversible: p.reversible, lockout: p.lockoutThreshold, history: p.history, pso: true, appliesTo: p.appliesTo });
  return out;
}
const needPolicy = (inv) => { const p = policies(inv); return p.length ? p : null; };

export default [
  rule({
    id: 'ad-pwd-min-length', area: 'password', severity: 'medium', title: 'Minimum password length is too short',
    description: 'Short passwords fall quickly to password spraying and offline cracking of captured hashes (NTLM, Kerberos tickets). Current guidance (NIST SP 800-63B, CIS) asks for at least 8 characters with screening and recommends 14 for the domain policy.',
    remediation: 'Raise the minimum length to at least 12 (14 recommended) in the Default Domain Policy and fine-grained policies, and combine it with a banned-password list (Microsoft Entra Password Protection on-premises).',
    evaluate(inv) {
      const ps = needPolicy(inv);
      if (!ps) return unassessed('the password policy attributes were not readable');
      return ps.filter((p) => p.minLength !== undefined && p.minLength < 12).map((p) => ({ resource: p.resource, scope: scopeOf(inv), severity: p.minLength < 8 ? 'high' : 'medium', detail: `${p.name}: minimum length ${p.minLength}.` }));
    },
  }),
  rule({
    id: 'ad-pwd-complexity', area: 'password', severity: 'medium', title: 'Password complexity is not enforced',
    description: 'Without complexity rules (or an equivalent banned-password list) users choose trivially guessable passwords.',
    remediation: 'Enable "Password must meet complexity requirements", or deploy a banned-password list and longer minimum length.',
    evaluate(inv) { const ps = needPolicy(inv); if (!ps) return unassessed('the password policy attributes were not readable'); return ps.filter((p) => !p.complexity).map((p) => ({ resource: p.resource, scope: scopeOf(inv), detail: `${p.name}: complexity is disabled.` })); },
  }),
  rule({
    id: 'ad-pwd-reversible-encryption', area: 'password', severity: 'high', title: 'Passwords are stored with reversible encryption',
    description: 'Reversible encryption stores passwords in a form that can be decrypted, which is equivalent to storing them in clear text for anyone who obtains the directory database.',
    remediation: 'Disable "Store passwords using reversible encryption" in the policy, then have affected users change their passwords.',
    evaluate(inv) { const ps = needPolicy(inv); if (!ps) return unassessed('the password policy attributes were not readable'); return ps.filter((p) => p.reversible).map((p) => ({ resource: p.resource, scope: scopeOf(inv), detail: `${p.name}: reversible encryption is enabled.` })); },
  }),
  rule({
    id: 'ad-pwd-lockout', area: 'password', severity: 'high', title: 'Account lockout is disabled or too permissive',
    description: 'With no lockout threshold an attacker can guess passwords against the domain without limit; a very high threshold gives almost the same freedom.',
    remediation: 'Set an account lockout threshold (for example 5–10 invalid attempts) with a lockout duration and observation window of 15 minutes or more.',
    evaluate(inv) {
      const ps = needPolicy(inv);
      if (!ps) return unassessed('the password policy attributes were not readable');
      return ps.filter((p) => p.lockout !== undefined && (p.lockout === 0 || p.lockout > 10)).map((p) => ({ resource: p.resource, scope: scopeOf(inv), severity: p.lockout === 0 ? 'high' : 'low', detail: p.lockout === 0 ? `${p.name}: no lockout threshold (0).` : `${p.name}: lockout threshold is ${p.lockout}.` }));
    },
  }),
  rule({
    id: 'ad-pwd-history', area: 'password', severity: 'low', title: 'Password history is short',
    description: 'A short password history lets users cycle back to a previous (possibly leaked) password quickly.',
    remediation: 'Remember at least 24 passwords (CIS benchmark value).',
    evaluate(inv) { const ps = needPolicy(inv); if (!ps) return unassessed('the password policy attributes were not readable'); return ps.filter((p) => p.history !== undefined && p.history < 24).map((p) => ({ resource: p.resource, scope: scopeOf(inv), detail: `${p.name}: remembers ${p.history} passwords.` })); },
  }),
];
