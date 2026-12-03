'use strict';
// inventory.js — everything the ubel-eid rules read, collected once through read-only Microsoft Graph (v1.0) GET calls.
//
// Each dataset has a status. inv.get(key) returns the data or throws Unavailable when it could not be read (missing
// permission, missing licence, throttling gave up …), so the rules that need it are reported as "not assessed" with the
// reason — never as a pass. Only v1.0 endpoints are used (the beta API can change without notice).

import { GraphError } from './graph.js';

class Unavailable extends Error {}

const MS_SERVICES_TENANT = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';   // appOwnerOrganizationId of Microsoft's own first-party apps
const GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000';
const GLOBAL_ADMIN = '62e90394-69f5-4237-9190-012177145e10';

/** Turns a Graph failure into the sentence a person needs: what was refused and what to grant. */
function explain(e, needs) {
  if (!(e instanceof GraphError)) return e.message;
  if (e.status === 401) return `${e.message} — the access token was rejected (expired or wrong audience)`;
  if (e.status === 403 || /Authorization_RequestDenied|Forbidden/i.test(e.code)) {
    const lic = /Premium|P1|P2|license|licence/i.test(e.message) ? ' This API needs a Microsoft Entra ID P1/P2 licence in the tenant.' : '';
    return `${e.message}${needs ? ` — grant ${needs} (application permission with admin consent, or a role that includes it, e.g. Global Reader)` : ''}.${lic}`;
  }
  return e.message;
}

const asDate = (s) => { const d = s ? new Date(s) : null; return d && !Number.isNaN(d.getTime()) ? d : null; };

class Inventory {
  constructor(options = {}) {
    this.now = options.now || new Date();
    this.options = { staleDays: 90, guestStaleDays: 180, credentialExpiryDays: 30, ...options };
    this.d = {};
    this.status = new Map();
    this.notes = [];
  }

  get(key) {
    const st = this.status.get(key);
    if (st && !st.ok) throw new Unavailable(`${st.label}: ${st.reason}`);
    if (!(key in this.d)) throw new Unavailable(`${key} was not collected`);
    return this.d[key];
  }

  /** Display name for any directory object id seen so far. */
  nameOf(id) { return (this.names && this.names.get(id)) || id; }

  async step(key, label, needs, fn, log = () => {}) {
    try { this.d[key] = await fn(); this.status.set(key, { ok: true, label }); log(`  ${label}: ok`); }
    catch (e) {
      const reason = e instanceof Unavailable ? e.message : explain(e, needs);
      this.status.set(key, { ok: false, label, reason });
      log(`  ${label}: ${reason}`);
    }
  }
}

/** A list that must be complete: a truncated list could hide the one object a check is looking for. */
async function full(graph, path, opts) {
  const r = await graph.list(path, opts);
  if (r.truncated) throw new Unavailable(`the result of ${path} exceeded the item limit and was cut short`);
  return r.items;
}

const GUEST = (u) => u.userType === 'Guest' || /#EXT#/i.test(u.userPrincipalName || '');

/**
 * @param {import('./graph.js').GraphClient} graph
 * @param {Inventory} inv
 * @param {{log?:Function}} [opts]
 */
async function collect(graph, inv, opts = {}) {
  const log = opts.log || (() => {});
  inv.names = new Map();
  const V = '/v1.0';

  await inv.step('organization', 'Organization', 'Organization.Read.All or Directory.Read.All', async () => {
    const items = await full(graph, `${V}/organization`);
    const o = items[0];
    if (!o) throw new Unavailable('no organization object was returned');
    return { id: o.id, name: o.displayName || o.id, syncEnabled: !!o.onPremisesSyncEnabled, lastSync: asDate(o.onPremisesLastSyncDateTime), verifiedDomains: (o.verifiedDomains || []).map((d) => d.name) };
  }, log);

  await inv.step('domains', 'Domains', 'Domain.Read.All or Directory.Read.All', async () => (await full(graph, `${V}/domains`)).map((d) => ({ id: d.id, type: d.authenticationType, verified: !!d.isVerified, isDefault: !!d.isDefault })), log);

  await inv.step('securityDefaults', 'Security Defaults', 'Policy.Read.All', async () => {
    const p = await graph.get(`${V}/policies/identitySecurityDefaultsEnforcementPolicy`);
    return { enabled: !!p.isEnabled };
  }, log);

  await inv.step('caPolicies', 'Conditional Access policies', 'Policy.Read.All', async () => (await full(graph, `${V}/identity/conditionalAccess/policies`)).map((p) => ({
    id: p.id, name: p.displayName || p.id, state: p.state,
    users: p.conditions && p.conditions.users || {}, apps: p.conditions && p.conditions.applications || {}, clientAppTypes: (p.conditions && p.conditions.clientAppTypes) || [],
    grant: p.grantControls ? { controls: p.grantControls.builtInControls || [], operator: p.grantControls.operator || 'OR', strength: !!p.grantControls.authenticationStrength } : null,
  })), log);

  await inv.step('authz', 'Authorization policy', 'Policy.Read.All', async () => {
    const items = await full(graph, `${V}/policies/authorizationPolicy`);
    const p = items[0];
    if (!p) throw new Unavailable('no authorization policy was returned');
    const d = p.defaultUserRolePermissions || {};
    return {
      guestUserRoleId: p.guestUserRoleId, allowInvitesFrom: p.allowInvitesFrom, allowEmailVerifiedUsersToJoinOrganization: p.allowEmailVerifiedUsersToJoinOrganization,
      blockMsolPowerShell: p.blockMsolPowerShell, allowedToCreateApps: d.allowedToCreateApps, grants: d.permissionGrantPoliciesAssigned || [],
    };
  }, log);

  await inv.step('authMethods', 'Authentication methods policy', 'Policy.Read.All', async () => {
    const p = await graph.get(`${V}/policies/authenticationMethodsPolicy`);
    return (p.authenticationMethodConfigurations || []).map((c) => ({ id: c.id, state: c.state, isUsableOnce: c.isUsableOnce, defaultLifetimeInMinutes: c.defaultLifetimeInMinutes }));
  }, log);

  await inv.step('passwordRules', 'Password protection settings', 'Directory.Read.All', async () => {
    const items = await full(graph, `${V}/settings`);
    const s = items.find((x) => x.displayName === 'Password Rule Settings' || x.templateId === '5cf42378-d67d-4f36-ba46-e8b74005fc3b');
    if (!s) return null;                         // no custom settings: Microsoft defaults apply
    const v = Object.fromEntries((s.values || []).map((x) => [x.name, x.value]));
    return { bannedCheck: String(v.EnableBannedPasswordCheck || '').toLowerCase() !== 'false', lockoutThreshold: v.LockoutThreshold !== undefined ? Number(v.LockoutThreshold) : null };
  }, log);

  // ── roles ──
  await inv.step('roleDefinitions', 'Directory role definitions', 'RoleManagement.Read.Directory', async () => {
    const defs = await full(graph, `${V}/roleManagement/directory/roleDefinitions`, { query: { $select: 'id,displayName,isPrivileged,templateId' } });
    return new Map(defs.map((r) => [r.id, { id: r.id, templateId: r.templateId || r.id, name: r.displayName, privileged: !!r.isPrivileged }]));
  }, log);

  await inv.step('roleAssignments', 'Directory role assignments', 'RoleManagement.Read.Directory', async () => {
    const items = await full(graph, `${V}/roleManagement/directory/roleAssignments`, { query: { $expand: 'principal' } });
    return items.map((a) => {
      const p = a.principal || {};
      const type = String(p['@odata.type'] || '').replace('#microsoft.graph.', '') || 'unknown';
      const name = p.userPrincipalName || p.displayName || a.principalId;
      inv.names.set(a.principalId, name);
      return { roleId: a.roleDefinitionId, principalId: a.principalId, scope: a.directoryScopeId || '/', type, name, displayName: p.displayName || null, userType: p.userType || null, accountEnabled: p.accountEnabled, synced: !!p.onPremisesSyncEnabled, appOwnerOrg: p.appOwnerOrganizationId || null };
    });
  }, log);

  await inv.step('roleSchedule', 'Role assignment schedules (PIM)', 'RoleAssignmentSchedule.Read.Directory or RoleManagement.Read.Directory', async () => (await full(graph, `${V}/roleManagement/directory/roleAssignmentScheduleInstances`)).map((s) => ({
    principalId: s.principalId, roleId: s.roleDefinitionId, type: s.assignmentType, memberType: s.memberType, end: asDate(s.endDateTime), scope: s.directoryScopeId || '/',
  })), log);

  // groups that hold a privileged role: their members are privileged too
  await inv.step('roleGroupMembers', 'Members of role-assigned groups', 'Directory.Read.All', async () => {
    const out = new Map();
    const assigns = inv.get('roleAssignments');
    const defs = inv.get('roleDefinitions');
    const groups = [...new Set(assigns.filter((a) => a.type === 'group' && a.scope === '/' && defs.get(a.roleId) && defs.get(a.roleId).privileged).map((a) => a.principalId))].slice(0, 50);
    for (const g of groups) {
      const m = await full(graph, `${V}/groups/${g}/transitiveMembers`, { query: { $select: 'id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled' } });
      out.set(g, m.filter((x) => String(x['@odata.type']).endsWith('user')).map((u) => ({ id: u.id, name: u.userPrincipalName || u.displayName, userType: u.userType, accountEnabled: u.accountEnabled, synced: !!u.onPremisesSyncEnabled })));
    }
    return out;
  }, log);

  // every identity that holds a privileged role, with the roles it holds and how
  await inv.step('privilegedHolders', 'Privileged role holders', 'RoleManagement.Read.Directory', async () => {
    const defs = inv.get('roleDefinitions'), assigns = inv.get('roleAssignments');
    let groupMembers = new Map();
    try { groupMembers = inv.get('roleGroupMembers'); } catch { inv.notes.push('Members of role-assigned groups could not be read, so privileged users who hold a role only through a group are not covered.'); }
    const holders = new Map();
    const add = (id, base, role, via) => {
      if (!holders.has(id)) holders.set(id, { ...base, id, roles: new Map(), via: new Set() });
      const h = holders.get(id);
      h.roles.set(role.templateId, role.name);
      if (via) h.via.add(via);
    };
    for (const a of assigns) {
      const role = defs.get(a.roleId);
      if (!role || !role.privileged || a.scope !== '/') continue;     // administrative-unit-scoped assignments are not tenant-wide
      if (a.type === 'group') {
        for (const m of groupMembers.get(a.principalId) || []) add(m.id, { type: 'user', name: m.name, userType: m.userType, accountEnabled: m.accountEnabled, synced: m.synced, appOwnerOrg: null }, role, a.name);
      } else add(a.principalId, { type: a.type === 'servicePrincipal' ? 'servicePrincipal' : 'user', name: a.name, userType: a.userType, accountEnabled: a.accountEnabled, synced: a.synced, appOwnerOrg: a.appOwnerOrg }, role, null);
    }
    return [...holders.values()];
  }, log);

  // ── users, applications, consent ──
  await inv.step('users', 'Users', 'User.Read.All', async () => {
    const select = 'id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled,createdDateTime,passwordPolicies,externalUserState,externalUserStateChangeDateTime';
    let items;
    inv.d.signInActivityAvailable = true;
    try {
      items = await full(graph, `${V}/users`, { query: { $select: `${select},signInActivity`, $top: 500 } });
    } catch (e) {
      if (!(e instanceof GraphError) || ![400, 403].includes(e.status)) throw e;
      inv.d.signInActivityAvailable = false;
      inv.d.signInActivityReason = explain(e, 'AuditLog.Read.All');
      inv.notes.push(`Sign-in activity is not available (${inv.d.signInActivityReason}); stale-account checks are not assessed.`);
      items = await full(graph, `${V}/users`, { query: { $select: select, $top: 500 } });
    }
    return items.map((u) => {
      inv.names.set(u.id, u.userPrincipalName || u.displayName);
      const s = u.signInActivity || null;
      const times = s ? [s.lastSuccessfulSignInDateTime, s.lastSignInDateTime, s.lastNonInteractiveSignInDateTime].map(asDate).filter(Boolean) : [];
      return {
        id: u.id, upn: u.userPrincipalName, name: u.displayName, guest: GUEST(u), enabled: u.accountEnabled !== false, synced: !!u.onPremisesSyncEnabled, created: asDate(u.createdDateTime),
        passwordPolicies: u.passwordPolicies || '', inviteState: u.externalUserState || null, inviteStateChanged: asDate(u.externalUserStateChangeDateTime),
        lastSignIn: times.length ? new Date(Math.max(...times.map((t) => t.getTime()))) : null, hasSignInData: !!s,
      };
    });
  }, log);
  // a tenant without the licence returns no signInActivity at all: treat that as unavailable rather than "nobody ever signed in"
  if (inv.status.get('users') && inv.status.get('users').ok && inv.d.signInActivityAvailable && inv.d.users.length && !inv.d.users.some((u) => u.hasSignInData)) {
    inv.d.signInActivityAvailable = false;
    inv.d.signInActivityReason = 'no user object carried signInActivity (requires Microsoft Entra ID P1/P2 and AuditLog.Read.All)';
    inv.notes.push(`Sign-in activity is not available (${inv.d.signInActivityReason}); stale-account checks are not assessed.`);
  }

  await inv.step('applications', 'App registrations', 'Application.Read.All', async () => (await full(graph, `${V}/applications`, { query: { $select: 'id,appId,displayName,createdDateTime,signInAudience,passwordCredentials,keyCredentials,web,spa,publicClient,verifiedPublisher', $top: 999 } })).map((a) => {
    inv.names.set(a.id, a.displayName);
    return {
      id: a.id, appId: a.appId, name: a.displayName || a.appId, audience: a.signInAudience,
      secrets: (a.passwordCredentials || []).map((c) => ({ name: c.displayName || null, start: asDate(c.startDateTime), end: asDate(c.endDateTime) })),
      certs: (a.keyCredentials || []).map((c) => ({ name: c.displayName || null, start: asDate(c.startDateTime), end: asDate(c.endDateTime) })),
      redirectUris: [...((a.web && a.web.redirectUris) || []), ...((a.spa && a.spa.redirectUris) || []), ...((a.publicClient && a.publicClient.redirectUris) || [])],
      implicitAccessToken: !!(a.web && a.web.implicitGrantSettings && a.web.implicitGrantSettings.enableAccessTokenIssuance),
      implicitIdToken: !!(a.web && a.web.implicitGrantSettings && a.web.implicitGrantSettings.enableIdTokenIssuance),
    };
  }), log);

  await inv.step('servicePrincipals', 'Service principals', 'Application.Read.All', async () => {
    const items = await full(graph, `${V}/servicePrincipals`, { query: { $select: 'id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled,verifiedPublisher', $top: 999 } });
    const m = new Map();
    for (const s of items) { inv.names.set(s.id, s.displayName); m.set(s.id, { id: s.id, appId: s.appId, name: s.displayName || s.appId, type: s.servicePrincipalType, ownerOrg: s.appOwnerOrganizationId || null, enabled: s.accountEnabled !== false, verified: !!(s.verifiedPublisher && s.verifiedPublisher.verifiedPublisherId), firstParty: s.appOwnerOrganizationId === MS_SERVICES_TENANT }); }
    return m;
  }, log);

  await inv.step('graphGrants', 'Application permissions on Microsoft Graph', 'Application.Read.All', async () => {
    const sps = inv.get('servicePrincipals');
    const graphSp = [...sps.values()].find((s) => s.appId === GRAPH_APP_ID);
    if (!graphSp) throw new Unavailable('the Microsoft Graph service principal was not found in the tenant');
    const def = await graph.get(`${V}/servicePrincipals/${graphSp.id}`, { query: { $select: 'id,appRoles' } });
    const roleName = new Map((def.appRoles || []).map((r) => [r.id, r.value]));
    const items = await full(graph, `${V}/servicePrincipals/${graphSp.id}/appRoleAssignedTo`, { query: { $top: 999 } });
    return items.filter((a) => a.principalType === 'ServicePrincipal').map((a) => ({ principalId: a.principalId, name: a.principalDisplayName || inv.nameOf(a.principalId), permission: roleName.get(a.appRoleId) || a.appRoleId }));
  }, log);

  await inv.step('consents', 'Delegated permission grants', 'Directory.Read.All', async () => (await full(graph, `${V}/oauth2PermissionGrants`)).map((g) => ({ clientId: g.clientId, consentType: g.consentType, scopes: String(g.scope || '').split(/\s+/).filter(Boolean) })), log);

  // ── MFA registration, identity protection ──
  await inv.step('mfaRegistration', 'MFA registration details', 'AuditLog.Read.All', async () => (await full(graph, `${V}/reports/authenticationMethods/userRegistrationDetails`, { query: { $top: 999 } })).map((r) => ({ id: r.id, upn: r.userPrincipalName, isAdmin: !!r.isAdmin, mfaRegistered: !!r.isMfaRegistered, mfaCapable: !!r.isMfaCapable, userType: r.userType })), log);

  await inv.step('riskyUsers', 'Risky users', 'IdentityRiskyUser.Read.All', async () => (await full(graph, `${V}/identityProtection/riskyUsers`, { query: { $top: 500 } })).map((r) => ({ id: r.id, upn: r.userPrincipalName, state: r.riskState, level: r.riskLevel, detail: r.riskDetail })), log);

  return inv;
}

export { Inventory, Unavailable, collect, explain, GLOBAL_ADMIN, MS_SERVICES_TENANT, GRAPH_APP_ID };
