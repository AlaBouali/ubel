'use strict';
import { rule, scopeOf, tenantRes, ageDays } from './util.js';
import { unassessed } from '../../vm/lib/engine.js';

const GUEST_SAME_AS_MEMBER = 'a0b1b346-4d3e-4e8b-98f8-753987be4970';
const GUEST_LIMITED = '10dae51f-b6af-4016-8d66-8c2a99b929b3';
const GUEST_RESTRICTED = '2af84b1e-32c8-42b7-82bc-daa82404023b';

export default [
  rule({
    id: 'eid-authz-user-consent', area: 'tenant', severity: 'high', title: 'Users may consent to any application (legacy user consent setting)',
    description: 'When every user can grant any application access to their data, a single phishing email with a consent link gives an attacker persistent API access to mail and files without ever needing the password or MFA (illicit consent grant).',
    remediation: 'Set user consent to "Do not allow user consent" or to "Allow user consent for apps from verified publishers, for selected (low-impact) permissions", and enable the admin consent workflow.',
    evaluate(inv) {
      const a = inv.get('authz');
      return a.grants.some((g) => /microsoft-user-default-legacy$/i.test(g)) ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'permissionGrantPoliciesAssigned contains ManagePermissionGrantsForSelf.microsoft-user-default-legacy (users can consent to all apps).' }] : [];
    },
  }),
  rule({
    id: 'eid-authz-guest-access', area: 'tenant', severity: 'medium', title: 'Guest users have the same directory access as members',
    description: 'With the most inclusive guest access setting, an external guest can enumerate users, groups and applications in your directory, which is valuable reconnaissance for phishing and privilege escalation.',
    remediation: 'Set guest user access to "Guest users have limited access to properties and memberships of directory objects" (or the most restrictive level).',
    evaluate(inv) {
      const a = inv.get('authz');
      if (!a.guestUserRoleId) return unassessed('the authorization policy did not return guestUserRoleId');
      return a.guestUserRoleId.toLowerCase() === GUEST_SAME_AS_MEMBER ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'guestUserRoleId equals the member role: guests have the same directory access as members.' }] : [];
    },
  }),
  rule({
    id: 'eid-authz-guest-invite', area: 'tenant', severity: 'low', title: 'Anyone, including guests and outsiders, can invite external users',
    description: 'If anyone can invite guests, the tenant\'s external-collaboration boundary is whatever each user decides, and guests can invite further guests.',
    remediation: 'Restrict invitations to "Member users and users assigned to specific admin roles" or to guest inviters.',
    evaluate(inv) { return inv.get('authz').allowInvitesFrom === 'everyone' ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'allowInvitesFrom is "everyone".' }] : []; },
  }),
  rule({
    id: 'eid-authz-user-create-apps', area: 'tenant', severity: 'low', title: 'Users can register applications',
    description: 'Any user can create app registrations (and so create credentials and request consent). A compromised user becomes a persistence platform.',
    remediation: 'Turn off "Users can register applications" and grant the Application Developer role to the people who need it.',
    evaluate(inv) { return inv.get('authz').allowedToCreateApps === true ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'allowedToCreateApps is true.' }] : []; },
  }),
  rule({
    id: 'eid-authz-email-join', area: 'tenant', severity: 'medium', title: 'Email-verified users can join the tenant on their own',
    description: 'With "allowEmailVerifiedUsersToJoinOrganization" anyone who can verify an email address in one of your domains can create an account in the tenant without an invitation.',
    remediation: 'Set AllowEmailVerifiedUsersToJoinOrganization to false (Update-MgPolicyAuthorizationPolicy).',
    evaluate(inv) { return inv.get('authz').allowEmailVerifiedUsersToJoinOrganization === true ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'allowEmailVerifiedUsersToJoinOrganization is true.' }] : []; },
  }),
  rule({
    id: 'eid-authz-msol-powershell', area: 'tenant', severity: 'low', title: 'The legacy MSOnline PowerShell module is not blocked',
    description: 'The retired MSOnline module uses the legacy Azure AD Graph and bypasses some modern controls; attackers keep using it for reconnaissance.',
    remediation: 'Set BlockMsolPowerShell to true for the tenant (after migrating scripts to Microsoft Graph PowerShell).',
    evaluate(inv) { return inv.get('authz').blockMsolPowerShell === false ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: 'blockMsolPowerShell is false.' }] : []; },
  }),
  rule({
    id: 'eid-domain-federated', area: 'tenant', severity: 'info', title: 'Domain uses federated authentication (AD FS or third-party IdP)',
    description: 'In a federated domain the tenant trusts a token-signing certificate held by another system. Whoever steals that key (Golden SAML) can sign in as any user, including Global Administrators, without MFA being evaluated by Entra. Treat the federation servers as tier-0 assets.',
    remediation: 'Prefer cloud authentication (password hash sync with seamless SSO, or passthrough authentication); if federation is required, protect and monitor the token-signing keys and the federation servers like domain controllers.',
    evaluate(inv) { return inv.get('domains').filter((d) => d.type === 'Federated').map((d) => ({ resource: `domain/${d.id}`, scope: scopeOf(inv), detail: `${d.id} is federated.` })); },
  }),
  rule({
    id: 'eid-sync-stale', area: 'tenant', severity: 'medium', title: 'Directory synchronisation from on-premises has stopped',
    description: 'Microsoft Entra Connect / Cloud Sync normally syncs every 30 minutes. A sync that has not run for a day means changes (disabled leavers, removed administrators, password changes) are not reaching the cloud.',
    remediation: 'Check the synchronisation service and its health in Entra Connect Health, and restore the sync (or disable it if it is no longer used).',
    evaluate(inv) {
      const o = inv.get('organization');
      if (!o.syncEnabled) return [];
      const age = o.lastSync ? ageDays(o.lastSync, inv.now) : null;
      return age === null || age > 1 ? [{ resource: tenantRes(inv), scope: scopeOf(inv), detail: age === null ? 'Synchronisation is enabled but no last-sync time is reported.' : `The last synchronisation was ${age.toFixed(1)} days ago (${o.lastSync.toISOString()}).` }] : [];
    },
  }),
];
