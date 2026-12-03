'use strict';
import { rule, ageDays, list, scopeOf, domainRes } from './util.js';
import { na, unassessed } from '../../vm/lib/engine.js';
import { windowsSupport } from '../lib/eol.js';

const LEVELS = { 0: 'Windows 2000', 1: 'Windows Server 2003 interim', 2: 'Windows Server 2003', 3: 'Windows Server 2008', 4: 'Windows Server 2008 R2', 5: 'Windows Server 2012', 6: 'Windows Server 2012 R2', 7: 'Windows Server 2016', 10: 'Windows Server 2025' };
const levelName = (n) => LEVELS[n] || `level ${n}`;
const fmtDate = (d) => d.toISOString().slice(0, 10);

export default [
  rule({
    id: 'ad-domain-functional-level', area: 'domain', severity: 'medium', title: 'Domain or forest functional level is outdated',
    description: 'The functional level decides which security features the directory can use: Protected Users, authentication policies and silos need Windows Server 2012 R2; newer Kerberos and credential protections need 2016 or later. A low level also means legacy domain controllers may still exist.',
    remediation: 'Retire domain controllers running old Windows Server versions, then raise the domain and forest functional levels (after testing; raising is not reversible without a forest recovery).',
    evaluate(inv) {
      const d = inv.d.rootDse;
      if (d.domainFunctionality === undefined && d.forestFunctionality === undefined) return unassessed('the RootDSE does not publish the functional levels');
      const out = [];
      for (const [label, lvl] of [['Domain', d.domainFunctionality], ['Forest', d.forestFunctionality]]) {
        if (lvl === undefined || lvl >= 7) continue;
        out.push({ resource: `${label.toLowerCase()}/${label === 'Domain' ? inv.d.domainDns : inv.d.forestDns}`, scope: scopeOf(inv), severity: lvl < 3 ? 'high' : (lvl < 6 ? 'medium' : 'low'), detail: `${label} functional level is ${levelName(lvl)}.` });
      }
      return out;
    },
  }),
  rule({
    id: 'ad-domain-machine-account-quota', area: 'domain', severity: 'medium', title: 'Any authenticated user can add computers to the domain (MachineAccountQuota > 0)',
    description: 'ms-DS-MachineAccountQuota lets every authenticated user create computer accounts. Attackers use that to obtain a principal with an SPN and a password they control, a building block of resource-based constrained delegation and relay attacks.',
    remediation: 'Set ms-DS-MachineAccountQuota to 0 on the domain object and delegate "create computer objects" on a specific OU to the team that joins machines.',
    evaluate(inv) {
      const q = inv.get('domain').machineAccountQuota;
      if (q === null) return unassessed('ms-DS-MachineAccountQuota was not returned (the account may not be allowed to read it)');
      return q > 0 ? [{ resource: domainRes(inv), scope: scopeOf(inv), detail: `ms-DS-MachineAccountQuota is ${q}.` }] : [];
    },
  }),
  rule({
    id: 'ad-domain-recycle-bin', area: 'domain', severity: 'low', title: 'AD Recycle Bin is not enabled',
    description: 'Without the Recycle Bin a deleted user, group or OU loses most of its attributes and group memberships, so an accidental or malicious deletion is much harder to undo.',
    remediation: 'Enable the Recycle Bin optional feature (Enable-ADOptionalFeature "Recycle Bin Feature"); it needs a forest functional level of Windows Server 2008 R2 or higher and cannot be disabled afterwards.',
    evaluate(inv) { return inv.get('recycleBin').enabled ? [] : [{ resource: `forest/${inv.d.forestDns}`, scope: scopeOf(inv) }]; },
  }),
  rule({
    id: 'ad-domain-dc-unsupported-os', area: 'domain', severity: 'high', title: 'Domain controller runs an operating system that is out of (or nearly out of) support',
    description: 'A domain controller holds every credential in the domain. One that no longer receives security updates is a standing route to full domain compromise. Paid Extended Security Updates cannot be detected from the directory.',
    remediation: 'Promote replacement domain controllers on a supported Windows Server version, move the FSMO roles, then demote and remove the old ones.',
    evaluate(inv) {
      const out = [];
      inv.get('computers');
      for (const dc of inv.d.domainControllers) {
        const s = windowsSupport(dc.os, inv.now);
        if (!s) continue;
        if (s.ended) out.push({ resource: `computer/${dc.sam}`, scope: scopeOf(inv), severity: 'high', detail: `${dc.os} (${s.family}) reached end of support on ${fmtDate(s.eol)}.` });
        else if (s.daysLeft <= 365) out.push({ resource: `computer/${dc.sam}`, scope: scopeOf(inv), severity: 'medium', detail: `${dc.os} reaches end of support on ${fmtDate(s.eol)} (${s.daysLeft} days).` });
      }
      return out;
    },
  }),

  // ── LDAP / DC configuration ──
  rule({
    id: 'ad-ldap-anonymous-access', area: 'ldap', severity: 'high', title: 'Anonymous LDAP access to directory data is allowed',
    description: 'An unauthenticated client can read directory objects. That hands an attacker with network access a free list of accounts, groups and computers to target.',
    remediation: 'Remove anonymous access: set the 7th character of dSHeuristics back to 0 (or clear dSHeuristics) and remove ANONYMOUS LOGON / Everyone read entries from the domain and configuration objects.',
    evaluate(inv) {
      const out = [];
      const p = inv.probes.anonymous;
      let heur = null;
      try { heur = inv.get('dsHeuristics'); } catch { /* optional evidence */ }
      if (p && p.status === 'open') out.push({ resource: `domain/${inv.d.domainDns}`, scope: scopeOf(inv), detail: `Probe result: ${p.detail}.` });
      if (heur && heur[6] === '2') out.push({ resource: `forest/${inv.d.forestDns}`, scope: scopeOf(inv), detail: 'dSHeuristics has the anonymous-LDAP-operations bit set (7th character is "2").' });
      if (out.length) return out;
      if (!p && heur === null) return na('the anonymous-access probe was skipped (--no-probes) and dSHeuristics could not be read');
      if (p && p.status === 'unknown' && heur === null) return unassessed(`the anonymous-access probe was inconclusive: ${p.detail}`);
      return [];
    },
  }),
  rule({
    id: 'ad-ldap-signing', area: 'ldap', severity: 'high', title: 'Domain controller does not require LDAP signing',
    description: 'A DC that accepts simple binds over an unprotected channel also accepts unsigned LDAP traffic that can be intercepted or relayed (NTLM relay to LDAP is a common path to domain compromise: resource-based delegation, shadow credentials, adding DCSync rights).',
    remediation: 'Set "Domain controller: LDAP server signing requirements" to "Require signing" (and "LDAP server channel binding token requirements" to "Always" once clients support it) in the Default Domain Controllers Policy, after auditing with event IDs 2886 / 2887 / 2889.',
    evaluate(inv) {
      const p = inv.probes.unsigned;
      if (!p) return na('the signing probe was skipped (--no-probes, or the scan itself uses cleartext LDAP)');
      if (p.status === 'not_required') return [{ resource: `dc/${p.host}`, scope: scopeOf(inv), detail: `${p.detail}.` }];
      if (p.status === 'unreachable') return na(p.detail + '; LDAP signing could not be probed (LDAPS-only)');
      if (p.status === 'unknown') return unassessed(`the signing probe was inconclusive: ${p.detail}`);
      return [];
    },
  }),
  rule({
    id: 'ad-ldap-certificate', area: 'ldap', severity: 'medium', title: 'The domain controller\'s LDAPS certificate has a problem',
    description: 'Clients that use LDAPS or StartTLS rely on the DC\'s certificate. An expired, expiring, self-signed or weak certificate makes clients disable validation (so traffic can be intercepted) or fail.',
    remediation: 'Enrol the domain controller in a Domain Controller Authentication / Kerberos Authentication certificate from your enterprise CA (RSA 2048+ or ECDSA P-256+) and renew it before it expires.',
    evaluate(inv) {
      const t = inv.probes.tls;
      if (!t) return na('the scan used cleartext LDAP, so there is no TLS certificate to inspect');
      const c = t.certificate;
      if (!c) return unassessed('the TLS certificate details could not be read');
      const out = [];
      const res = (what) => `dc/${t.host}/certificate-${what}`;
      const left = (new Date(c.valid_to).getTime() - inv.now.getTime()) / 86400000;
      if (left < 0) out.push({ resource: res('expiry'), scope: scopeOf(inv), severity: 'high', detail: `The certificate expired on ${c.valid_to.slice(0, 10)}.` });
      else if (left < 30) out.push({ resource: res('expiry'), scope: scopeOf(inv), severity: 'medium', detail: `The certificate expires on ${c.valid_to.slice(0, 10)} (${Math.floor(left)} days).` });
      if (c.key_type === 'rsa' && c.key_bits && c.key_bits < 2048) out.push({ resource: res('key'), scope: scopeOf(inv), severity: 'medium', detail: `The certificate uses a ${c.key_bits}-bit RSA key.` });
      if (c.self_signed) out.push({ resource: res('trust'), scope: scopeOf(inv), severity: 'low', detail: 'The certificate is self-signed, so clients cannot validate it against your enterprise CA.' });
      return out;
    },
  }),
  rule({
    id: 'ad-krbtgt-password-age', area: 'kerberos', severity: 'medium', title: 'The krbtgt password has not been changed for a long time',
    description: 'The krbtgt key signs every Kerberos ticket. An attacker who stole it (for example through DCSync) can forge tickets (Golden Ticket) that stay valid until the password is rotated twice.',
    remediation: 'Reset the krbtgt password twice, with a replication cycle (at least the maximum ticket lifetime, 10 hours by default) in between, and repeat at least every 180 days or after any suspected domain compromise.',
    evaluate(inv) {
      const k = inv.get('users').find((u) => u.rid === 502);
      if (!k) return unassessed('the krbtgt account was not found in the user list');
      const age = ageDays(k.pwdLastSet, inv.now);
      if (age === null) return unassessed('krbtgt has no pwdLastSet value');
      if (age <= 180) return [];
      return [{ resource: `user/${k.sam}`, scope: scopeOf(inv), severity: age > 365 ? 'high' : 'medium', detail: `The password was last set ${Math.floor(age)} days ago (${k.pwdLastSet.toISOString().slice(0, 10)}).` }];
    },
  }),
];
