'use strict';
// inventory.js — everything the ubel-ad rules read, collected once through read-only LDAP searches.
//
// Each dataset has a status. inv.get(key) returns the data or throws Unavailable when that dataset could not be read
// (access denied, a truncated result …), so the rule that needed it is reported as "not assessed" instead of passing on
// missing data. Passwords, LAPS secrets and SACLs are never requested: of the confidential attributes only their
// *presence* (userPassword) or their expiry timestamps (LAPS) are read.

import { LdapError, RESULT, escapeFilterValue, OID } from './ldap.js';
import {
  sidToString, stringToSid, ridOf, domainOf, parseSecurityDescriptor, WELL_KNOWN_SIDS, WELL_KNOWN_RIDS, UAC,
  fileTimeToDate, generalizedToDate, intervalToDays,
} from './sd.js';

class Unavailable extends Error {}

/** Password-looking text in free-text attributes ("pwd: Summer2024!", "Password=…"). Matches are never stored. */
const PASSWORD_TEXT = /\b(pass(?:word|wd)?|pwd|pw|passcode)\s*[:=]\s*\S{3,}/i;
const looksLikePasswordText = (text) => PASSWORD_TEXT.test(String(text || ''));

const domainDnsFromDn = (dn) => (String(dn || '').match(/DC=([^,]+)/gi) || []).map((x) => x.slice(3)).join('.').toLowerCase();

// ── the privileged groups the checks care about ─────────────────────────────────────────────────────────────

/**
 * rid → a domain group (domain SID + RID); sid → a fixed BUILTIN SID; name → resolved by sAMAccountName.
 * `root` groups live only in the forest root domain. `protected` = covered by AdminSDHolder / SDProp.
 */
const PRIV_GROUPS = [
  { key: 'administrators', name: 'Administrators', sid: 'S-1-5-32-544', protected: true, tier0: true },
  { key: 'domain_admins', name: 'Domain Admins', rid: 512, protected: true, tier0: true },
  { key: 'enterprise_admins', name: 'Enterprise Admins', rid: 519, root: true, protected: true, tier0: true },
  { key: 'schema_admins', name: 'Schema Admins', rid: 518, root: true, protected: true, tier0: true },
  { key: 'account_operators', name: 'Account Operators', sid: 'S-1-5-32-548', protected: true, operator: true },
  { key: 'server_operators', name: 'Server Operators', sid: 'S-1-5-32-549', protected: true, operator: true },
  { key: 'print_operators', name: 'Print Operators', sid: 'S-1-5-32-550', protected: true, operator: true },
  { key: 'backup_operators', name: 'Backup Operators', sid: 'S-1-5-32-551', protected: true, operator: true },
  { key: 'replicator', name: 'Replicator', sid: 'S-1-5-32-552', protected: true },
  { key: 'domain_controllers', name: 'Domain Controllers', rid: 516, protected: true },
  { key: 'rodc', name: 'Read-only Domain Controllers', rid: 521, protected: true },
  { key: 'dnsadmins', name: 'DnsAdmins', byName: 'DnsAdmins' },
  { key: 'gpo_creators', name: 'Group Policy Creator Owners', rid: 520 },
  { key: 'protected_users', name: 'Protected Users', rid: 525 },
];

// ── normalisation ───────────────────────────────────────────────────────────────────────────────────────────

const USER_ATTRS = [
  'sAMAccountName', 'userPrincipalName', 'objectSid', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'whenCreated', 'servicePrincipalName',
  'adminCount', 'sIDHistory', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'description', 'info', 'primaryGroupID',
  'msDS-SupportedEncryptionTypes', 'userPassword', 'unixUserPassword', 'msSFU30Password', 'accountExpires',
];
const COMPUTER_ATTRS = [
  'sAMAccountName', 'dNSHostName', 'objectSid', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'whenCreated', 'operatingSystem', 'operatingSystemVersion',
  'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime', 'primaryGroupID',
];

function baseAccount(e) {
  const sid = sidToString(e.buf('objectSid'));
  const uac = e.int('userAccountControl') ?? 0;
  const pls = e.str('pwdLastSet');
  return {
    dn: e.dn, sam: e.str('sAMAccountName') || e.dn, sid, rid: ridOf(sid), uac, enabled: !(uac & UAC.ACCOUNTDISABLE),
    pwdLastSet: fileTimeToDate(pls), pwdNeverSet: pls === '0', lastLogon: fileTimeToDate(e.str('lastLogonTimestamp')), created: generalizedToDate(e.str('whenCreated')),
    spns: e.strs('servicePrincipalName'), allowedToDelegateTo: e.strs('msDS-AllowedToDelegateTo'), hasRbcd: e.has('msDS-AllowedToActOnBehalfOfOtherIdentity'),
    encTypes: e.int('msDS-SupportedEncryptionTypes') ?? null, primaryGroupId: e.int('primaryGroupID') ?? null,
  };
}

function normUser(e) {
  const u = baseAccount(e);
  const hit = looksLikePasswordText(e.str('description')) ? 'description' : (looksLikePasswordText(e.str('info')) ? 'info' : null);
  return {
    ...u, upn: e.str('userPrincipalName') || null, adminCount: e.int('adminCount') ?? 0,
    sidHistory: e.bufs('sIDHistory').map(sidToString).filter(Boolean),
    passwordHint: hit,                                              // which attribute looked like it holds a password (the text itself is dropped)
    clearTextAttrs: ['userPassword', 'unixUserPassword', 'msSFU30Password'].filter((a) => e.bufs(a).some((v) => v.length)),
    accountExpires: fileTimeToDate(e.str('accountExpires')),
  };
}

function normComputer(e) {
  const c = baseAccount(e);
  return {
    ...c, dns: e.str('dNSHostName') || null, os: e.str('operatingSystem') || '', osVersion: e.str('operatingSystemVersion') || '',
    isDc: !!(c.uac & UAC.SERVER_TRUST), isRodc: !!(c.uac & UAC.PARTIAL_SECRETS_ACCOUNT),
    lapsLegacy: e.has('ms-Mcs-AdmPwdExpirationTime'), lapsWindows: e.has('msLAPS-PasswordExpirationTime'),
  };
}

function parseGpLink(text) {
  const out = [];
  const re = /\[LDAP:\/\/([^;\]]+);(\d+)\]/gi;
  let m;
  while ((m = re.exec(text || ''))) {
    const g = /cn=(\{[0-9a-f-]+\})/i.exec(m[1]);
    if (g) out.push({ guid: g[1].toLowerCase(), disabled: !!(Number(m[2]) & 1) });
  }
  return out;
}

// ── the inventory ───────────────────────────────────────────────────────────────────────────────────────────

class Inventory {
  constructor(options = {}) {
    this.now = options.now || new Date();
    this.options = { staleDays: 90, passwordAgeDays: 365, probeAdcsWeb: false, ...options };
    this.d = {};
    this.status = new Map();
    this.notes = [];
    this.probes = {};          // anonymous / signing / tls results, filled by index.js
    this.sidNames = new Map();
  }

  get(key) {
    const st = this.status.get(key);
    if (st && !st.ok) throw new Unavailable(`${st.label || key}: ${st.reason}`);
    if (!(key in this.d)) throw new Unavailable(`${key} was not collected`);
    return this.d[key];
  }

  /** Display name of a SID ("CORP\\jdoe", "BUILTIN\\Administrators", "Domain Admins"), or the SID itself. */
  nameOf(sid) { return this.sidNames.get(sid) || WELL_KNOWN_SIDS[sid] || sid; }

  /** Is this SID one of the principals that legitimately administer the directory (SYSTEM, Administrators, DA, EA …)? */
  isDefaultAdminSid(sid) {
    if (!sid) return false;
    if (['S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-9'].includes(sid)) return true;
    const rid = ridOf(sid);
    return /^S-1-5-21-/.test(sid) && [512, 518, 519, 516].includes(rid) && (domainOf(sid) === this.d.domainSid || rid === 519 || rid === 518);
  }

  async step(key, label, fn, log = () => {}) {
    try {
      this.d[key] = await fn();
      this.status.set(key, { ok: true, label });
      log(`  ${label}: ok`);
    } catch (e) {
      let reason = e && e.message ? e.message : String(e);
      if (e instanceof LdapError && e.code === RESULT.INSUFFICIENT_ACCESS) reason = `access denied — ${reason}`;
      this.status.set(key, { ok: false, label, reason });
      log(`  ${label}: ${reason}`);
    }
  }
}

/** A search that must be complete: a truncated list would turn a missing item into a false "pass". */
async function fullSearch(client, q) {
  const r = await client.search(q);
  if (!r.complete) throw new Unavailable(`the server cut the result of "${q.filter}" short (LDAP result ${r.resultCode}); raise the server's page / size limits or use an account with wider read access`);
  return r;
}

/**
 * Reads the directory. `client` is a bound LdapClient.
 * @param {import('./ldap.js').LdapClient} client
 * @param {Inventory} inv
 * @param {{baseDn?:string, log?:Function}} [opts]
 */
async function collect(client, inv, opts = {}) {
  const log = opts.log || (() => {});
  const r = await client.rootDse(['*', '+']);
  if (!r) throw new Error('the server did not return a RootDSE');
  const dse = {
    defaultNC: r.str('defaultNamingContext'), configNC: r.str('configurationNamingContext'), schemaNC: r.str('schemaNamingContext'), rootNC: r.str('rootDomainNamingContext'),
    domainFunctionality: r.int('domainFunctionality'), forestFunctionality: r.int('forestFunctionality'), dcFunctionality: r.int('domainControllerFunctionality'),
    dnsHostName: r.str('dnsHostName') || null, serverName: r.str('serverName') || null, supportedControl: r.strs('supportedControl'), supportedLdapVersion: r.strs('supportedLDAPVersion'),
  };
  const baseDn = opts.baseDn || dse.defaultNC;
  if (!baseDn) throw new Error('the RootDSE has no defaultNamingContext — is this an Active Directory domain controller? (pass --base-dn to override)');
  inv.d.rootDse = dse;
  inv.d.baseDn = baseDn;
  inv.d.domainDns = domainDnsFromDn(baseDn);
  inv.d.forestDns = domainDnsFromDn(dse.rootNC || baseDn);
  inv.d.isForestRoot = !dse.rootNC || dse.rootNC.toLowerCase() === baseDn.toLowerCase();
  const cfg = dse.configNC;

  // ── the domain object (password policy, MachineAccountQuota, ACL, gPLink) ──
  await inv.step('domain', 'Domain object', async () => {
    const x = await client.search({ base: baseDn, scope: 'base', attributes: ['objectSid', 'ms-DS-MachineAccountQuota', 'minPwdLength', 'pwdProperties', 'pwdHistoryLength', 'maxPwdAge', 'minPwdAge', 'lockoutThreshold', 'lockoutDuration', 'lockoutObservationWindow', 'gPLink', 'nTSecurityDescriptor', 'whenCreated'], sdFlags: 5 });
    const e = x.entries[0];
    if (!e) throw new Unavailable('the domain object could not be read');
    const sid = sidToString(e.buf('objectSid'));
    inv.d.domainSid = sid;
    return {
      dn: e.dn, sid, machineAccountQuota: e.int('ms-DS-MachineAccountQuota') ?? null,
      policy: {
        name: 'Default domain password policy', minLength: e.int('minPwdLength'), properties: e.int('pwdProperties'), history: e.int('pwdHistoryLength'),
        lockoutThreshold: e.int('lockoutThreshold'), maxAgeDays: intervalToDays(e.str('maxPwdAge')), minAgeDays: intervalToDays(e.str('minPwdAge')),
        lockoutDurationMin: intervalToDays(e.str('lockoutDuration')) === null ? null : intervalToDays(e.str('lockoutDuration')) * 1440,
      },
      gpLinks: parseGpLink(e.str('gPLink')), sd: parseSecurityDescriptor(e.buf('nTSecurityDescriptor')), created: generalizedToDate(e.str('whenCreated')),
    };
  }, log);
  const domainSid = inv.d.domainSid;
  if (domainSid) inv.sidNames.set(domainSid, inv.d.domainDns);

  // ── accounts ──
  await inv.step('users', 'User accounts', async () => (await fullSearch(client, { base: baseDn, filter: '(&(objectCategory=person)(objectClass=user))', attributes: USER_ATTRS })).entries.map(normUser), log);
  await inv.step('computers', 'Computer accounts', async () => (await fullSearch(client, { base: baseDn, filter: '(objectCategory=computer)', attributes: COMPUTER_ATTRS })).entries.map(normComputer), log);
  if (inv.status.get('computers').ok) inv.d.domainControllers = inv.d.computers.filter((c) => c.isDc);
  for (const a of [...(inv.d.users || []), ...(inv.d.computers || [])]) if (a.sid) inv.sidNames.set(a.sid, `${(inv.d.domainDns || '').split('.')[0].toUpperCase()}\\${a.sam}`);
  for (const [rid, n] of Object.entries(WELL_KNOWN_RIDS)) if (domainSid && !inv.sidNames.has(`${domainSid}-${rid}`)) inv.sidNames.set(`${domainSid}-${rid}`, n);

  // ── privileged groups and their (nested) members ──
  await inv.step('privGroups', 'Privileged groups', async () => {
    const out = [];
    for (const def of PRIV_GROUPS) {
      if (def.root && !inv.d.isForestRoot) { out.push({ ...def, skipped: 'lives in the forest root domain' }); continue; }
      let filter;
      if (def.byName) filter = `(&(objectClass=group)(sAMAccountName=${escapeFilterValue(def.byName)}))`;
      else {
        const sid = def.sid || `${domainSid}-${def.rid}`;
        const bin = stringToSid(sid);
        if (!bin) { out.push({ ...def, skipped: 'domain SID unknown' }); continue; }
        filter = `(objectSid=${escapeFilterValue(bin)})`;
      }
      const g = await client.search({ base: baseDn, filter, attributes: ['objectSid', 'nTSecurityDescriptor'], sdFlags: 5 });
      const ge = g.entries[0];
      if (!ge) { out.push({ ...def, missing: true, members: [] }); continue; }
      const m = await fullSearch(client, { base: baseDn, filter: `(memberOf:${OID.MATCH_IN_CHAIN}:=${escapeFilterValue(ge.dn)})`, attributes: ['objectSid', 'objectClass', 'sAMAccountName', 'userAccountControl'] });
      const members = m.entries.map((x) => {
        const cls = x.strs('objectClass').map((c) => c.toLowerCase());
        const type = cls.includes('computer') ? 'computer' : cls.includes('group') ? 'group' : cls.includes('foreignsecurityprincipal') ? 'foreign' : 'user';
        return { dn: x.dn, type, sam: x.str('sAMAccountName') || x.dn, sid: sidToString(x.buf('objectSid')), uac: x.int('userAccountControl') ?? 0 };
      });
      const sid = sidToString(ge.buf('objectSid'));
      if (sid) inv.sidNames.set(sid, def.name);
      out.push({ ...def, dn: ge.dn, resolvedSid: sid, members, sd: parseSecurityDescriptor(ge.buf('nTSecurityDescriptor')) });
    }
    return out;
  }, log);
  if (inv.status.get('privGroups').ok) {
    const prot = new Set(), tier0 = new Set(), any = new Set();
    for (const g of inv.d.privGroups) for (const m of g.members || []) {
      if (m.type !== 'user') continue;
      const k = m.dn.toLowerCase();
      if (g.protected) prot.add(k);
      if (g.tier0) tier0.add(k);
      if (g.protected || g.key === 'dnsadmins') any.add(k);
    }
    inv.d.protectedDns = prot; inv.d.tier0Dns = tier0; inv.d.privilegedDns = any;
  }

  // ── trusts, fine-grained password policies, GPOs, AdminSDHolder ──
  await inv.step('trusts', 'Trusts', async () => (await fullSearch(client, { base: `CN=System,${baseDn}`, filter: '(objectClass=trustedDomain)', attributes: ['name', 'flatName', 'trustDirection', 'trustType', 'trustAttributes', 'securityIdentifier', 'whenCreated'] })).entries.map((e) => ({
    dn: e.dn, name: e.str('name') || e.dn, flat: e.str('flatName') || null, direction: e.int('trustDirection') ?? 0, type: e.int('trustType') ?? 0, attributes: e.int('trustAttributes') ?? 0, sid: sidToString(e.buf('securityIdentifier')), created: generalizedToDate(e.str('whenCreated')),
  })), log);

  await inv.step('psos', 'Fine-grained password policies', async () => {
    const r = await client.search({ base: `CN=Password Settings Container,CN=System,${baseDn}`, filter: '(objectClass=msDS-PasswordSettings)', attributes: ['name', 'msDS-PasswordSettingsPrecedence', 'msDS-MinimumPasswordLength', 'msDS-PasswordComplexityEnabled', 'msDS-LockoutThreshold', 'msDS-PasswordReversibleEncryptionEnabled', 'msDS-PasswordHistoryLength', 'msDS-MaximumPasswordAge', 'msDS-PSOAppliesTo'] });
    return r.entries.map((e) => ({
      name: e.str('name') || e.dn, precedence: e.int('msDS-PasswordSettingsPrecedence'), minLength: e.int('msDS-MinimumPasswordLength'), complexity: (e.str('msDS-PasswordComplexityEnabled') || '').toUpperCase() === 'TRUE',
      lockoutThreshold: e.int('msDS-LockoutThreshold'), reversible: (e.str('msDS-PasswordReversibleEncryptionEnabled') || '').toUpperCase() === 'TRUE', history: e.int('msDS-PasswordHistoryLength'), appliesTo: e.strs('msDS-PSOAppliesTo'),
    }));
  }, log);

  await inv.step('gpos', 'Group Policy objects', async () => {
    const r = await fullSearch(client, { base: `CN=Policies,CN=System,${baseDn}`, filter: '(objectClass=groupPolicyContainer)', attributes: ['displayName', 'cn', 'gPCFileSysPath', 'nTSecurityDescriptor'], sdFlags: 5 });
    const dcOu = await client.search({ base: `OU=Domain Controllers,${baseDn}`, scope: 'base', attributes: ['gPLink'] }).catch(() => ({ entries: [] }));
    inv.d.dcOuLinks = dcOu.entries[0] ? parseGpLink(dcOu.entries[0].str('gPLink')) : [];
    return r.entries.map((e) => ({ dn: e.dn, guid: (e.str('cn') || '').toLowerCase(), name: e.str('displayName') || e.str('cn') || e.dn, sd: parseSecurityDescriptor(e.buf('nTSecurityDescriptor')) }));
  }, log);

  await inv.step('adminSdHolder', 'AdminSDHolder', async () => {
    const r = await client.search({ base: `CN=AdminSDHolder,CN=System,${baseDn}`, scope: 'base', attributes: ['nTSecurityDescriptor'], sdFlags: 5 });
    return r.entries[0] ? { dn: r.entries[0].dn, sd: parseSecurityDescriptor(r.entries[0].buf('nTSecurityDescriptor')) } : null;
  }, log);

  // ── configuration partition: dSHeuristics, Recycle Bin, AD CS ──
  if (cfg) {
    await inv.step('dsHeuristics', 'dSHeuristics', async () => {
      const r = await client.search({ base: `CN=Directory Service,CN=Windows NT,CN=Services,${cfg}`, scope: 'base', attributes: ['dSHeuristics'] });
      return r.entries[0] ? (r.entries[0].str('dSHeuristics') || '') : '';
    }, log);
    await inv.step('recycleBin', 'AD Recycle Bin', async () => {
      const r = await client.search({ base: `CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,${cfg}`, scope: 'base', attributes: ['msDS-EnabledFeatureBL'] });
      if (!r.entries[0]) throw new Unavailable('the Recycle Bin feature object could not be read');
      return { enabled: r.entries[0].strs('msDS-EnabledFeatureBL').length > 0 };
    }, log);
    const pki = `CN=Public Key Services,CN=Services,${cfg}`;
    await inv.step('adcsCas', 'AD CS enrollment services', async () => {
      const r = await client.search({ base: `CN=Enrollment Services,${pki}`, filter: '(objectClass=pKIEnrollmentService)', attributes: ['cn', 'dNSHostName', 'certificateTemplates'] });
      return r.entries.map((e) => ({ dn: e.dn, name: e.str('cn') || e.dn, host: e.str('dNSHostName') || null, templates: e.strs('certificateTemplates') }));
    }, log);
    await inv.step('adcsTemplates', 'AD CS certificate templates', async () => {
      const r = await fullSearch(client, { base: `CN=Certificate Templates,${pki}`, filter: '(objectClass=pKICertificateTemplate)', attributes: ['cn', 'displayName', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'msPKI-Template-Schema-Version', 'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy', 'nTSecurityDescriptor'], sdFlags: 5 }).catch((e) => { if (e instanceof LdapError && e.code === RESULT.NO_SUCH_OBJECT) return { entries: [] }; throw e; });
      return r.entries.map((e) => ({
        dn: e.dn, cn: e.str('cn') || e.dn, name: e.str('displayName') || e.str('cn') || e.dn, nameFlag: e.int('msPKI-Certificate-Name-Flag') ?? 0, enrollFlag: e.int('msPKI-Enrollment-Flag') ?? 0,
        raSignatures: e.int('msPKI-RA-Signature') ?? 0, schemaVersion: e.int('msPKI-Template-Schema-Version') ?? 1,
        ekus: [...new Set([...e.strs('pKIExtendedKeyUsage'), ...e.strs('msPKI-Certificate-Application-Policy')])], sd: parseSecurityDescriptor(e.buf('nTSecurityDescriptor')),
      }));
    }, log);
  }

  if (dse.schemaNC) {
    await inv.step('lapsSchema', 'LAPS schema extensions', async () => {
      const r = await client.search({ base: dse.schemaNC, filter: '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))', attributes: ['lDAPDisplayName'] });
      const names = r.entries.map((e) => e.str('lDAPDisplayName'));
      return { legacy: names.includes('ms-Mcs-AdmPwd'), windows: names.includes('msLAPS-Password') };
    }, log);
  }

  await resolveAclPrincipals(client, inv, baseDn, log);
  return inv;
}

/** Gives every SID that appears in a collected ACL a readable name (one batched lookup for the unknown ones). */
async function resolveAclPrincipals(client, inv, baseDn, log) {
  const sds = [];
  const add = (sd) => { if (sd) sds.push(sd); };
  if (inv.d.domain) add(inv.d.domain.sd);
  if (inv.d.adminSdHolder) add(inv.d.adminSdHolder.sd);
  for (const g of inv.d.privGroups || []) add(g.sd);
  for (const g of inv.d.gpos || []) add(g.sd);
  for (const t of inv.d.adcsTemplates || []) add(t.sd);
  const unknown = new Set();
  for (const sd of sds) for (const s of [sd.owner, ...sd.aces.map((a) => a.sid)]) if (s && !inv.sidNames.has(s) && !WELL_KNOWN_SIDS[s]) unknown.add(s);
  const list = [...unknown].slice(0, 300);
  if (unknown.size > list.length) inv.notes.push(`${unknown.size - list.length} principals in ACLs were not resolved to names (limit of ${list.length} lookups).`);
  for (let i = 0; i < list.length; i += 40) {
    const chunk = list.slice(i, i + 40);
    const f = `(|${chunk.map((s) => `(objectSid=${escapeFilterValue(stringToSid(s))})`).join('')})`;
    try {
      const r = await client.search({ base: baseDn, filter: f, attributes: ['sAMAccountName', 'objectSid'] });
      for (const e of r.entries) { const s = sidToString(e.buf('objectSid')); if (s) inv.sidNames.set(s, `${(inv.d.domainDns || '').split('.')[0].toUpperCase()}\\${e.str('sAMAccountName') || e.dn}`); }
    } catch (e) { log(`  could not resolve ACL principals: ${e.message}`); break; }
  }
  log(`  resolved ${list.length} ACL principals`);
}

export { Inventory, Unavailable, collect, normUser, normComputer, parseGpLink, looksLikePasswordText, domainDnsFromDn, PRIV_GROUPS, USER_ATTRS, COMPUTER_ATTRS };
