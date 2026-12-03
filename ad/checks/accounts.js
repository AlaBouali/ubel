'use strict';
import { rule, ageDays, scopeOf, bySeverity, isPriv, userRes, computerRes, domainRes, BULK_CAP, UAC } from './util.js';
import { na, unassessed } from '../../vm/lib/engine.js';
import { windowsSupport } from '../lib/eol.js';

const enabledUsers = (inv) => inv.get('users').filter((u) => u.enabled);
const fmtDate = (d) => d.toISOString().slice(0, 10);
const PRIVILEGED_SID_HISTORY_RIDS = new Set([500, 512, 518, 519]);

/** Is the last-logon date older than the threshold (or never set on an account that is itself older than the threshold)? */
function isStale(a, inv) {
  const limit = inv.options.staleDays;
  if (a.lastLogon) return ageDays(a.lastLogon, inv.now) > limit;
  return a.created ? ageDays(a.created, inv.now) > limit : false;
}
/** "last logged on 214 days ago (2026-05-02)" / "has never logged on (created 2025-01-10)". */
const lastUse = (a, inv) => (a.lastLogon ? `last logged on ${Math.floor(ageDays(a.lastLogon, inv.now))} days ago (${fmtDate(a.lastLogon)})` : `has never logged on${a.created ? ` (created ${fmtDate(a.created)})` : ''}`);
/** Oldest first, so the per-check cap keeps the accounts that have been idle the longest. */
const idleLongest = (inv) => (a, b) => (ageDays(b.lastLogon || b.created, inv.now) ?? 0) - (ageDays(a.lastLogon || a.created, inv.now) ?? 0);

export default [
  rule({
    id: 'ad-user-passwd-notreqd', area: 'accounts', severity: 'high', title: 'Account does not require a password (PASSWD_NOTREQD)',
    description: 'An enabled account with the PASSWD_NOTREQD flag may have an empty password, which lets anyone who can reach a logon prompt or network service sign in as that account.',
    remediation: 'Clear the "Password not required" flag (userAccountControl 0x20), set a strong password and, where possible, replace shared service accounts with group Managed Service Accounts.',
    cap: 200,
    evaluate(inv) { return enabledUsers(inv).filter((u) => u.uac & UAC.PASSWD_NOTREQD).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} has the PASSWD_NOTREQD flag.` })); },
  }),
  rule({
    id: 'ad-user-pwd-never-expires', area: 'accounts', severity: 'medium', title: 'Password is set never to expire',
    description: 'A password that never changes stays valid for as long as it is known. For service accounts and privileged accounts this widens the window in which a stolen or cracked credential can be used.',
    remediation: 'Remove "Password never expires" from interactive and privileged accounts; move service accounts to group Managed Service Accounts (gMSA) whose passwords rotate automatically, or enforce a rotation process.',
    cap: 200,
    evaluate(inv) {
      return enabledUsers(inv).filter((u) => u.uac & UAC.DONT_EXPIRE_PASSWORD).map((u) => {
        const p = isPriv(inv, u);
        return { resource: userRes(u), scope: scopeOf(inv), severity: p ? 'high' : 'medium', detail: `${u.sam} never has to change its password${p ? ' and is a privileged account' : ''}.` };
      }).sort(bySeverity);
    },
  }),
  rule({
    id: 'ad-user-reversible-encryption', area: 'accounts', severity: 'high', title: 'Account stores its password with reversible encryption',
    description: 'The password of an account with this flag can be recovered in clear text from the directory.',
    remediation: 'Clear the "Store password using reversible encryption" flag (0x80) and reset the password.',
    evaluate(inv) { return inv.get('users').filter((u) => u.uac & UAC.ENCRYPTED_TEXT_PWD_ALLOWED).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} stores its password reversibly.` })); },
  }),
  rule({
    id: 'ad-user-des-only', area: 'accounts', severity: 'high', title: 'Account is restricted to DES Kerberos encryption',
    description: 'DES is trivially breakable. An account with USE_DES_KEY_ONLY exposes keys that can be recovered in seconds from a captured ticket.',
    remediation: 'Clear "Use only Kerberos DES encryption types for this account" (0x200000) and reset the password so AES keys are generated.',
    evaluate(inv) { return enabledUsers(inv).filter((u) => u.uac & UAC.USE_DES_KEY_ONLY).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} is DES-only.` })); },
  }),
  rule({
    id: 'ad-user-cleartext-password-attribute', area: 'accounts', severity: 'critical', title: 'A password-like attribute (userPassword / unixUserPassword / msSFU30Password) is readable',
    description: 'These attributes are meant for UNIX integration and often hold a password or a weak hash in a form anyone with read access can copy. They are readable by the scanning account, so they are readable by every account with the same access.',
    remediation: 'Clear the attribute on every object, stop writing it from provisioning scripts or identity-management tools, and rotate the affected passwords.',
    evaluate(inv) { return inv.get('users').filter((u) => u.clearTextAttrs.length).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} has readable ${u.clearTextAttrs.join(', ')} (the value is not stored in this report).` })); },
  }),
  rule({
    id: 'ad-user-password-in-description', area: 'accounts', severity: 'high', title: 'The description or notes of an account appear to contain a password',
    description: 'The description and info attributes are readable by every authenticated user. A password written there is a credential given to the whole organisation.',
    remediation: 'Remove the text, change the password immediately and look at how the account\'s credentials are communicated.',
    cap: 200,
    evaluate(inv) { return inv.get('users').filter((u) => u.passwordHint).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), severity: isPriv(inv, u) ? 'critical' : 'high', detail: `The ${u.passwordHint} attribute of ${u.sam} matches a password pattern (the text is not stored in this report).` })).sort(bySeverity); },
  }),
  rule({
    id: 'ad-user-stale', area: 'accounts', severity: 'low', title: 'Enabled user accounts have not signed in for a long time',
    description: 'Dormant enabled accounts are rarely watched. They are a favourite way to persist or to move unnoticed because nobody notices unusual activity on them.',
    remediation: 'Disable accounts that have not been used within your policy window, move them to a quarantine OU, and delete them after a retention period. Automate this with a leaver / inactivity process.',
    cap: BULK_CAP,
    evaluate(inv) {
      // one finding per account (lastLogonTimestamp is replicated with a delay of up to 14 days)
      return enabledUsers(inv).filter((u) => u.rid !== 502 && isStale(u, inv)).sort(idleLongest(inv))
        .map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} ${lastUse(u, inv)}; the threshold is ${inv.options.staleDays} days.` }));
    },
  }),
  rule({
    id: 'ad-user-old-password', area: 'accounts', severity: 'low', title: 'Enabled accounts have an old password',
    description: 'A password that has not been changed for a long time has had a long time to leak, be reused elsewhere or be cracked offline. This matters most for privileged accounts.',
    remediation: 'Rotate the passwords (privileged accounts first), enforce long unique passwords or passphrases, and use gMSA / LAPS where possible.',
    cap: BULK_CAP,
    evaluate(inv) {
      const limit = inv.options.passwordAgeDays;
      // one finding per account; a privileged account is rated one level higher, and the oldest passwords come first
      return enabledUsers(inv).filter((u) => u.rid !== 502 && u.pwdLastSet && ageDays(u.pwdLastSet, inv.now) > limit)
        .sort((a, b) => a.pwdLastSet - b.pwdLastSet)
        .map((u) => { const p = isPriv(inv, u); return { resource: userRes(u), scope: scopeOf(inv), severity: p ? 'medium' : 'low', detail: `The password of ${p ? 'this privileged account' : u.sam} is ${Math.floor(ageDays(u.pwdLastSet, inv.now))} days old (last set ${fmtDate(u.pwdLastSet)}; the threshold is ${limit} days).` }; })
        .sort(bySeverity);
    },
  }),
  rule({
    id: 'ad-guest-account-enabled', area: 'accounts', severity: 'medium', title: 'The built-in Guest account is enabled',
    description: 'The Guest account allows logon without credentials in some configurations and is a classic foothold.',
    remediation: 'Disable the Guest account (RID 501).',
    evaluate(inv) { return inv.get('users').filter((u) => u.rid === 501 && u.enabled).map((u) => ({ resource: userRes(u), scope: scopeOf(inv), detail: `${u.sam} is enabled.` })); },
  }),
  rule({
    id: 'ad-sid-history', area: 'accounts', severity: 'medium', title: 'Account carries SID history',
    description: 'SID history adds the SIDs of old accounts to a user\'s access token. After a migration it is meant to be removed; left in place (or injected by an attacker) it silently grants the access of the old SIDs. History that contains a privileged SID is a privilege-escalation backdoor.',
    remediation: 'Finish the migration and clear sIDHistory (and make sure SID filtering is enforced on trusts). Investigate any account whose history holds a privileged SID.',
    cap: 200,
    evaluate(inv) {
      return inv.get('users').filter((u) => u.sidHistory.length).map((u) => {
        const priv = u.sidHistory.filter((s) => PRIVILEGED_SID_HISTORY_RIDS.has(Number(s.split('-').pop())) || s === 'S-1-5-32-544');
        return { resource: userRes(u), scope: scopeOf(inv), severity: priv.length ? 'critical' : 'medium', detail: priv.length ? `${u.sam} has privileged SIDs in its history (${priv.join(', ')}).` : `${u.sam} has ${u.sidHistory.length} SID(s) in its history.` };
      }).sort(bySeverity);
    },
  }),

  // ── computers ──
  rule({
    id: 'ad-computer-stale', area: 'accounts', severity: 'low', title: 'Enabled computer accounts have not been used for a long time',
    description: 'Abandoned computer accounts keep a password (and sometimes privileges and delegation rights) that nobody maintains.',
    remediation: 'Disable computer accounts that have not authenticated within your policy window and delete them after a retention period.',
    cap: BULK_CAP,
    evaluate(inv) {
      return inv.get('computers').filter((c) => c.enabled && !c.isDc && isStale(c, inv)).sort(idleLongest(inv))
        .map((c) => ({ resource: computerRes(c), scope: scopeOf(inv), detail: `${c.sam} ${lastUse(c, inv)}; the threshold is ${inv.options.staleDays} days.` }));
    },
  }),
  rule({
    id: 'ad-computer-unsupported-os', area: 'accounts', severity: 'high', title: 'Computers run an operating system that is out of support',
    description: 'Systems that no longer receive security updates are the easiest foothold in a domain and often cannot use modern protections (SMB signing, LAPS, credential isolation). Paid Extended Security Updates cannot be detected from the directory.',
    remediation: 'Upgrade or retire the systems, or isolate them in a restricted network segment until they are. If you hold Extended Security Updates, record that as an accepted risk.',
    cap: BULK_CAP,
    evaluate(inv) {
      const out = [];   // one finding per computer; the longest out of support first
      for (const c of inv.get('computers')) {
        if (!c.enabled || c.isDc) continue;
        const s = windowsSupport(c.os, inv.now);
        if (!s || !s.ended) continue;
        out.push({ eol: s.eol, v: { resource: computerRes(c), scope: scopeOf(inv), detail: `${c.sam} runs ${c.os || s.family} (${s.family}), which reached end of support on ${fmtDate(s.eol)}.` } });
      }
      return out.sort((a, b) => a.eol - b.eol).map((x) => x.v);
    },
  }),
  rule({
    id: 'ad-computer-pre2k', area: 'accounts', severity: 'medium', title: 'Computer accounts have never had a password set (pre-Windows 2000 style)',
    description: 'A computer account that was pre-created with "assign this computer account as a pre-Windows 2000 computer" has a password equal to its lower-case name until a machine joins. Anyone who guesses the name can authenticate as that computer.',
    remediation: 'Join the machine to the domain (which sets a random password) or delete / disable the unused account; do not leave pre-created accounts enabled.',
    cap: 200,
    evaluate(inv) { return inv.get('computers').filter((c) => c.enabled && !c.isDc && c.pwdNeverSet && (c.uac & UAC.WORKSTATION_TRUST)).map((c) => ({ resource: computerRes(c), scope: scopeOf(inv), detail: `${c.sam} is enabled and its password has never been set.` })); },
  }),
  rule({
    id: 'ad-laps-not-deployed', area: 'accounts', severity: 'high', title: 'LAPS is not deployed (no LAPS schema extension)',
    description: 'Without Windows LAPS or legacy Microsoft LAPS every machine usually shares the same local administrator password, so one compromised workstation lets an attacker move to all the others (pass-the-hash).',
    remediation: 'Deploy Windows LAPS (built in to current Windows updates): extend the schema (Update-LapsADSchema), grant the computers rights to write their own password, and configure the policy.',
    evaluate(inv) {
      const s = inv.get('lapsSchema');
      return s.legacy || s.windows ? [] : [{ resource: domainRes(inv), scope: scopeOf(inv), detail: 'Neither ms-Mcs-AdmPwd (legacy LAPS) nor msLAPS-Password (Windows LAPS) exists in the schema.' }];
    },
  }),
  rule({
    id: 'ad-computer-no-laps', area: 'accounts', severity: 'medium', title: 'Computers are not managed by LAPS',
    description: 'Machines without a LAPS-managed local administrator password typically share one password with other machines, enabling lateral movement with a single captured hash.',
    remediation: 'Apply the LAPS policy to the missing machines (check the GPO scope / Intune policy and that the computer account may write its LAPS attributes).',
    cap: BULK_CAP,
    evaluate(inv) {
      const s = inv.get('lapsSchema');
      if (!s.legacy && !s.windows) return na('LAPS is not deployed at all (see ad-laps-not-deployed)');
      const pcs = inv.get('computers').filter((c) => c.enabled && !c.isDc && !isStale(c, inv));
      const managed = pcs.filter((c) => c.lapsLegacy || c.lapsWindows);
      if (!pcs.length) return [];
      if (!managed.length) return unassessed('no computer returned a LAPS expiration attribute, so "LAPS not rolled out" cannot be told apart from "the scanning account may not read those attributes"');
      const missing = pcs.filter((c) => !(c.lapsLegacy || c.lapsWindows));
      return missing.map((c) => ({ resource: computerRes(c), scope: scopeOf(inv), detail: `${c.sam} has no LAPS expiration attribute (${managed.length} of ${pcs.length} active computers do).` }));
    },
  }),
];
