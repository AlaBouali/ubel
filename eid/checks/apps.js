'use strict';
import { rule, scopeOf, list, plural, bySeverity } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const DAY = 86400000;
const fmt = (d) => d.toISOString().slice(0, 10);

/** Application permissions on Microsoft Graph that allow a takeover of the tenant (or of any application) by whoever holds the app. */
const CRITICAL_APP_PERMS = new Set(['RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All']);
/** Application permissions that read or change data of every user / mailbox / file in the tenant, or the security configuration. */
const HIGH_APP_PERMS = new Set([
  'Directory.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Domain.ReadWrite.All', 'Organization.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess',
  'Policy.ReadWrite.AuthenticationMethod', 'UserAuthenticationMethod.ReadWrite.All', 'PrivilegedAccess.ReadWrite.AzureADGroup', 'Mail.ReadWrite', 'Mail.Send', 'Mail.Read', 'MailboxSettings.ReadWrite',
  'Files.ReadWrite.All', 'Files.Read.All', 'Sites.FullControl.All', 'Sites.ReadWrite.All', 'Sites.Read.All', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementManagedDevices.ReadWrite.All', 'Calendars.ReadWrite',
]);
/** Delegated scopes that, consented for the whole tenant, let an app act on every user's mail, files or directory. */
const RISKY_DELEGATED = new Set([
  'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All', 'Sites.ReadWrite.All', 'Directory.AccessAsUser.All', 'Directory.ReadWrite.All',
  'User.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'Application.ReadWrite.All', 'Mail.Read.Shared', 'Mail.ReadWrite.Shared', 'MailboxSettings.ReadWrite', 'full_access_as_user',
]);

const isLocal = (u) => /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(u);

export default [
  rule({
    id: 'eid-app-credentials-expired', area: 'apps', severity: 'low', title: 'Application credentials are expired or about to expire',
    description: 'Expired secrets and certificates left on an application are clutter that hides the credentials that matter; credentials that expire soon cause outages that teams "fix" by creating long-lived secrets.',
    remediation: 'Delete expired credentials, rotate those expiring soon, and prefer certificates or managed identities with automated rotation.',
    cap: 150,
    evaluate(inv) {
      const soon = inv.options.credentialExpiryDays;
      const out = [];
      for (const a of inv.get('applications')) {
        const exp = [], near = [];
        for (const c of [...a.secrets.map((x) => ({ ...x, kind: 'secret' })), ...a.certs.map((x) => ({ ...x, kind: 'certificate' }))]) {
          if (!c.end) continue;
          const left = (c.end.getTime() - inv.now.getTime()) / DAY;
          if (left < 0) exp.push(`${c.kind} expired ${fmt(c.end)}`); else if (left <= soon) near.push(`${c.kind} expires ${fmt(c.end)}`);
        }
        if (exp.length || near.length) out.push({ resource: `app/${a.name}`, scope: scopeOf(inv), detail: `${a.name}: ${[...exp, ...near].join('; ')}.` });
      }
      return out;
    },
  }),
  rule({
    id: 'eid-app-long-lived-secret', area: 'apps', severity: 'low', title: 'Application client secret has a very long lifetime',
    description: 'A secret valid for years stays usable long after it has leaked or after the person who created it has left. Microsoft recommends lifetimes of 12 months or less, and certificates or federated credentials instead of secrets.',
    remediation: 'Replace the secret with a certificate or workload identity federation; where a secret is unavoidable keep it to 6–12 months and rotate it on a schedule.',
    cap: 150,
    evaluate(inv) {
      const out = [];
      for (const a of inv.get('applications')) {
        const long = a.secrets.filter((s) => s.start && s.end && (s.end.getTime() - s.start.getTime()) / DAY > 730 && s.end.getTime() > inv.now.getTime());
        if (long.length) out.push({ resource: `app/${a.name}`, scope: scopeOf(inv), detail: `${a.name} has ${plural(long.length, 'active secret', 'active secrets')} valid for more than 2 years (longest ${Math.round(Math.max(...long.map((s) => (s.end - s.start) / DAY)) / 365 * 10) / 10} years).` });
      }
      return out;
    },
  }),
  rule({
    id: 'eid-app-dangerous-permissions', area: 'apps', severity: 'high', title: 'Applications hold dangerous Microsoft Graph application permissions',
    description: 'Application permissions work without a signed-in user and apply to the whole tenant. Some (RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All, Application.ReadWrite.All …) let the app make itself Global Administrator; others read every mailbox or file or change directory objects and security policy. Whoever controls the app\'s secret or owners controls that power.',
    remediation: 'Remove permissions the application does not need, replace tenant-wide permissions with resource-specific consent (RSC) or application access policies, and protect the credentials and owners of such applications like administrator accounts.',
    cap: 150,
    evaluate(inv) {
      const sps = inv.get('servicePrincipals');
      const by = new Map();
      for (const g of inv.get('graphGrants')) {
        const sp = sps.get(g.principalId);
        if (sp && sp.firstParty) continue;
        const sev = CRITICAL_APP_PERMS.has(g.permission) ? 'critical' : (HIGH_APP_PERMS.has(g.permission) ? 'high' : null);
        if (!sev) continue;
        if (!by.has(g.principalId)) by.set(g.principalId, { name: g.name, perms: [], sev: 'high' });
        const e = by.get(g.principalId);
        e.perms.push(g.permission);
        if (sev === 'critical') e.sev = 'critical';
      }
      return [...by.values()].map((e) => ({ resource: `app/${e.name}`, scope: scopeOf(inv), severity: e.sev, detail: `${e.name} holds: ${list(e.perms, 10)}.` })).sort(bySeverity);
    },
  }),
  rule({
    id: 'eid-app-tenant-wide-consent', area: 'apps', severity: 'medium', title: 'Tenant-wide consent was granted for sensitive delegated permissions',
    description: 'An administrator consent on behalf of the organisation gives the application these permissions for every user. Consent given to an application from an unverified publisher is how illicit consent-grant (consent phishing) attacks persist.',
    remediation: 'Review each application, revoke consent that is not needed (Enterprise applications → Permissions), and restrict user and admin consent to verified publishers with an admin consent workflow.',
    cap: 150,
    evaluate(inv) {
      const sps = inv.get('servicePrincipals');
      const by = new Map();                                      // one finding per client application, however many APIs it was consented for
      for (const g of inv.get('consents')) {
        if (g.consentType !== 'AllPrincipals') continue;
        const sp = sps.get(g.clientId);
        if (sp && sp.firstParty) continue;
        const risky = g.scopes.filter((s) => RISKY_DELEGATED.has(s));
        if (!risky.length) continue;
        if (!by.has(g.clientId)) by.set(g.clientId, { sp, scopes: new Set() });
        for (const s of risky) by.get(g.clientId).scopes.add(s);
      }
      const out = [];
      for (const [clientId, { sp, scopes }] of by) {
        const external = sp && !sp.verified && sp.ownerOrg && sp.ownerOrg !== (inv.d.organization && inv.d.organization.id);
        out.push({ resource: `app/${sp ? sp.name : clientId}`, scope: scopeOf(inv), severity: external ? 'high' : 'medium', detail: `Tenant-wide consent for ${list([...scopes], 8)}${external ? '; the application belongs to another tenant and has no verified publisher' : ''}.` });
      }
      return out.sort(bySeverity);
    },
  }),
  rule({
    id: 'eid-app-insecure-redirect', area: 'apps', severity: 'medium', title: 'Application has insecure or wildcard redirect URIs',
    description: 'Redirect URIs that use plain http (other than localhost) or wildcards let an attacker who controls or intercepts that address receive authorization codes and tokens.',
    remediation: 'Use exact https redirect URIs only; remove wildcards and http:// entries (localhost excepted for development).',
    cap: 150,
    evaluate(inv) {
      const out = [];
      for (const a of inv.get('applications')) {
        const bad = a.redirectUris.filter((u) => u.includes('*') || (/^http:\/\//i.test(u) && !isLocal(u)));
        if (bad.length) out.push({ resource: `app/${a.name}`, scope: scopeOf(inv), detail: `${a.name}: ${list(bad, 4)}.` });
      }
      return out;
    },
  }),
  rule({
    id: 'eid-app-implicit-flow', area: 'apps', severity: 'low', title: 'Application enables the implicit grant flow',
    description: 'The implicit flow returns tokens in the URL fragment, where they leak through history, referrers and logs. Authorization code flow with PKCE replaces it for every modern client.',
    remediation: 'Switch the client to authorization code flow with PKCE and untick "Access tokens" / "ID tokens" under the application\'s implicit grant settings.',
    cap: 150,
    evaluate(inv) {
      return inv.get('applications').filter((a) => a.implicitAccessToken || a.implicitIdToken).map((a) => ({ resource: `app/${a.name}`, scope: scopeOf(inv), severity: a.implicitAccessToken ? 'low' : 'info', detail: `${a.name} issues ${[a.implicitAccessToken && 'access tokens', a.implicitIdToken && 'ID tokens'].filter(Boolean).join(' and ')} through the implicit flow.` }));
    },
  }),
];
