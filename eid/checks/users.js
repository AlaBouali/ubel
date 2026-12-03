'use strict';
import { rule, scopeOf, ageDays, bySeverity, BULK_CAP } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const fmt = (d) => d.toISOString().slice(0, 10);

function needSignIn(inv) {
  inv.get('users');
  if (!inv.d.signInActivityAvailable) return inv.d.signInActivityReason || 'sign-in activity is not available';
  return null;
}

export default [
  rule({
    id: 'eid-user-stale', area: 'users', severity: 'low', title: 'Enabled member accounts have not signed in for a long time',
    description: 'Dormant enabled accounts are rarely watched and are a favourite hiding place for attackers; they also cost licences.',
    remediation: 'Block sign-in for accounts inactive beyond your policy window and delete them after a retention period; automate it with Entra lifecycle workflows or an access review.',
    cap: BULK_CAP,
    evaluate(inv) {
      const why = needSignIn(inv);
      if (why) return unassessed(why);
      const stale = inv.d.users.filter((u) => !u.guest && u.enabled && (u.lastSignIn ? ageDays(u.lastSignIn, inv.now) > inv.options.staleDays : (u.created && ageDays(u.created, inv.now) > inv.options.staleDays)));
      // one finding per account, the longest idle first
      return stale.sort((a, b) => (a.lastSignIn || a.created) - (b.lastSignIn || b.created))
        .map((u) => ({ resource: `user/${u.upn}`, scope: scopeOf(inv), detail: `${u.upn} ${u.lastSignIn ? `last signed in ${Math.floor(ageDays(u.lastSignIn, inv.now))} days ago (${fmt(u.lastSignIn)})` : 'has never signed in'}; the threshold is ${inv.options.staleDays} days.` }));
    },
  }),
  rule({
    id: 'eid-user-strong-password-disabled', area: 'users', severity: 'medium', title: 'Accounts are exempt from strong-password requirements (DisableStrongPassword)',
    description: 'A user with the DisableStrongPassword policy can set a weak password, which makes password spraying and guessing against that account practical.',
    remediation: 'Remove DisableStrongPassword from the account\'s password policies (Update-MgUser -PasswordPolicies "None").',
    cap: 150,
    evaluate(inv) { return inv.get('users').filter((u) => /DisableStrongPassword/i.test(u.passwordPolicies)).map((u) => ({ resource: `user/${u.upn}`, scope: scopeOf(inv), detail: `${u.upn} has DisableStrongPassword.` })); },
  }),
  rule({
    id: 'eid-guest-stale', area: 'users', severity: 'low', title: 'Guest accounts are pending, never used or inactive',
    description: 'Guests that never accepted their invitation or have not signed in for months keep access to whatever they were shared (groups, Teams, SharePoint) without anyone reviewing it.',
    remediation: 'Remove guests with invitations pending for more than 90 days and run recurring access reviews on guests (Entra ID Governance) or a lifecycle workflow that removes inactive ones.',
    cap: BULK_CAP,
    evaluate(inv) {
      const users = inv.get('users');
      const guests = users.filter((u) => u.guest);
      const out = [];   // one finding per guest
      const pending = guests.filter((u) => u.inviteState === 'PendingAcceptance' && ageDays(u.inviteStateChanged || u.created, inv.now) > 90);
      for (const u of pending) out.push({ resource: `user/${u.upn}`, scope: scopeOf(inv), detail: `${u.upn} has had an invitation pending for ${Math.floor(ageDays(u.inviteStateChanged || u.created, inv.now))} days without accepting it.` });
      if (inv.d.signInActivityAvailable) {
        const idle = guests.filter((u) => u.inviteState !== 'PendingAcceptance' && (u.lastSignIn ? ageDays(u.lastSignIn, inv.now) > inv.options.guestStaleDays : (u.created && ageDays(u.created, inv.now) > inv.options.guestStaleDays)));
        for (const u of idle) out.push({ resource: `user/${u.upn}`, scope: scopeOf(inv), detail: `${u.upn} ${u.lastSignIn ? `last signed in ${Math.floor(ageDays(u.lastSignIn, inv.now))} days ago (${fmt(u.lastSignIn)})` : 'has never signed in'}; the threshold for guests is ${inv.options.guestStaleDays} days.` });
      } else if (!out.length) return unassessed(`pending invitations were checked, but inactivity could not be: ${inv.d.signInActivityReason}`);
      return out;
    },
  }),
  rule({
    id: 'eid-risky-users', area: 'users', severity: 'high', title: 'Users are flagged as at risk or compromised by Identity Protection',
    description: 'Microsoft Entra ID Protection marks a user at risk when it detects signals such as leaked credentials, impossible travel or anomalous tokens. An unremediated high-risk user is a probable account takeover.',
    remediation: 'Investigate each user, force a password reset and revoke sessions, and enable user-risk and sign-in-risk Conditional Access policies so that remediation is automatic.',
    cap: 100,
    evaluate(inv) {
      const risky = inv.get('riskyUsers').filter((r) => r.state === 'atRisk' || r.state === 'confirmedCompromised');
      const out = [];
      for (const r of risky.filter((x) => x.state === 'confirmedCompromised' || x.level === 'high')) out.push({ resource: `user/${r.upn}`, scope: scopeOf(inv), severity: r.state === 'confirmedCompromised' ? 'critical' : 'high', detail: `${r.upn} is ${r.state === 'confirmedCompromised' ? 'confirmed compromised' : 'at high risk'}${r.detail ? ` (${r.detail})` : ''}.` });
      for (const r of risky.filter((x) => !(x.state === 'confirmedCompromised' || x.level === 'high'))) out.push({ resource: `user/${r.upn}`, scope: scopeOf(inv), severity: 'medium', detail: `${r.upn} is at ${r.level || 'unknown'} risk${r.detail ? ` (${r.detail})` : ''}.` });
      return out.sort(bySeverity);
    },
  }),
];
