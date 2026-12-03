'use strict';
import { rule, scopeOf, bySeverity, isPriv, userRes, computerRes, UAC } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const AES = 0x18;   // msDS-SupportedEncryptionTypes: AES128 (0x8) | AES256 (0x10)

/** Host part of a delegation target SPN ("ldap/dc01.corp.local/corp.local", "cifs/dc01:445"). */
const targetHost = (spn) => { const p = String(spn).split('/'); return (p[1] || '').split(':')[0].toLowerCase(); };

function dcNames(inv) {
  const s = new Set();
  for (const c of inv.get('computers').filter((x) => x.isDc)) { if (c.dns) { s.add(c.dns.toLowerCase()); s.add(c.dns.split('.')[0].toLowerCase()); } s.add(c.sam.replace(/\$$/, '').toLowerCase()); }
  return s;
}

export default [
  rule({
    id: 'ad-kerberos-asrep-roastable', area: 'kerberos', severity: 'high', title: 'Account does not require Kerberos pre-authentication (AS-REP roasting)',
    description: 'Anyone who can reach a domain controller can request an encrypted blob for such an account without knowing its password and crack it offline. Weak passwords fall within minutes.',
    remediation: 'Clear "Do not require Kerberos preauthentication" (0x400000). If an application truly needs it, give the account a long random password (25+ characters).',
    cap: 200,
    evaluate(inv) {
      return inv.get('users').filter((u) => u.enabled && (u.uac & UAC.DONT_REQ_PREAUTH)).map((u) => { const p = isPriv(inv, u); return { resource: userRes(u), scope: scopeOf(inv), severity: p ? 'critical' : 'high', detail: `${u.sam} can be AS-REP roasted${p ? ' and is a privileged account' : ''}.` }; }).sort(bySeverity);
    },
  }),
  rule({
    id: 'ad-kerberos-kerberoastable', area: 'kerberos', severity: 'medium', title: 'User account with a Service Principal Name (Kerberoasting)',
    description: 'Any domain user can request a service ticket for an account that has an SPN and crack it offline to recover the account password. The risk grows with the account\'s privileges, a weak or old password and RC4-only encryption.',
    remediation: 'Replace user-based service accounts with group Managed Service Accounts, or give them 25+ character random passwords and AES-only encryption (msDS-SupportedEncryptionTypes = 24). Remove SPNs from privileged accounts.',
    cap: 200,
    evaluate(inv) {
      return inv.get('users').filter((u) => u.enabled && u.spns.length && u.rid !== 502).map((u) => {
        const p = isPriv(inv, u);
        const rc4 = u.encTypes === null || (u.encTypes & AES) === 0;
        return { resource: userRes(u), scope: scopeOf(inv), severity: p ? 'high' : 'medium', detail: `${u.sam} has ${u.spns.length} SPN(s) (${u.spns.slice(0, 2).join(', ')}${u.spns.length > 2 ? ', …' : ''})${p ? ', is a privileged account' : ''}${rc4 ? ' and allows RC4 tickets' : ''}.` };
      }).sort(bySeverity);
    },
  }),
  rule({
    id: 'ad-delegation-unconstrained', area: 'kerberos', severity: 'high', title: 'Unconstrained Kerberos delegation',
    description: 'An account trusted for unconstrained delegation receives the full ticket-granting ticket of every user that authenticates to it. Compromising it (or coercing a domain controller to authenticate to it) yields those users\' identities, up to domain administrator.',
    remediation: 'Remove "Trust this computer / user for delegation to any service". Use constrained delegation or resource-based constrained delegation, and mark privileged accounts "Account is sensitive and cannot be delegated".',
    evaluate(inv) {
      const out = [];
      for (const u of inv.get('users')) if (u.enabled && (u.uac & UAC.TRUSTED_FOR_DELEGATION) && u.rid !== 502) out.push({ resource: userRes(u), scope: scopeOf(inv), detail: `User ${u.sam} is trusted for unconstrained delegation.` });
      for (const c of inv.get('computers')) if (c.enabled && !c.isDc && (c.uac & UAC.TRUSTED_FOR_DELEGATION)) out.push({ resource: computerRes(c), scope: scopeOf(inv), detail: `Computer ${c.sam} (${c.os || 'unknown OS'}) is trusted for unconstrained delegation.` });
      return out;
    },
  }),
  rule({
    id: 'ad-delegation-constrained', area: 'kerberos', severity: 'medium', title: 'Risky constrained Kerberos delegation',
    description: 'Constrained delegation to a service on a domain controller (ldap/, cifs/, host/) lets whoever controls the delegating account impersonate any user, including administrators, on that DC, which is equivalent to domain compromise. Delegation with protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION) lets the account impersonate users who never authenticated to it with Kerberos.',
    remediation: 'Remove delegation to domain controllers. Avoid protocol transition unless required, restrict the target SPNs to the minimum and protect sensitive accounts with "Account is sensitive and cannot be delegated" or Protected Users.',
    evaluate(inv) {
      const dcs = dcNames(inv);
      const out = [];
      const check = (a, res) => {
        if (!a.allowedToDelegateTo.length) return;
        const toDc = a.allowedToDelegateTo.filter((s) => dcs.has(targetHost(s)));
        const pt = !!(a.uac & UAC.TRUSTED_TO_AUTH_FOR_DELEGATION);
        if (toDc.length) out.push({ resource: res, scope: scopeOf(inv), severity: 'high', detail: `${a.sam} may delegate to ${toDc.slice(0, 3).join(', ')} on a domain controller${pt ? ' (with protocol transition)' : ''}.` });
        else if (pt) out.push({ resource: res, scope: scopeOf(inv), severity: 'medium', detail: `${a.sam} may delegate with protocol transition to ${a.allowedToDelegateTo.slice(0, 3).join(', ')}.` });
      };
      for (const u of inv.get('users')) if (u.enabled) check(u, userRes(u));
      for (const c of inv.get('computers')) if (c.enabled && !c.isDc) check(c, computerRes(c));
      return out.sort(bySeverity);
    },
  }),
  rule({
    id: 'ad-delegation-rbcd-dc', area: 'kerberos', severity: 'high', title: 'Resource-based constrained delegation is configured on a domain controller',
    description: 'msDS-AllowedToActOnBehalfOfOtherIdentity on a domain controller lets the listed accounts impersonate any user to it. Attackers who can write this attribute (for example via MachineAccountQuota) use it to take over the DC; a legitimate need is extremely rare.',
    remediation: 'Clear msDS-AllowedToActOnBehalfOfOtherIdentity on domain controllers and review who can write it (see ad-acl-* findings).',
    evaluate(inv) { return inv.get('computers').filter((c) => c.isDc && c.hasRbcd).map((c) => ({ resource: computerRes(c), scope: scopeOf(inv), detail: `${c.sam} has msDS-AllowedToActOnBehalfOfOtherIdentity set.` })); },
  }),
];
