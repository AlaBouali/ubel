'use strict';
// Identity scanners — ubel-ad (Active Directory domain) and ubel-eid (Microsoft Entra ID tenant) → canonical. Both emit the same payload as
// ubel-vm / ubel-k8s (vm/lib/html_report.js): profile, target, scan_options, coverage, stats, compliance_summary, compliance_posture, checks[],
// findings[] {scope, area, check, severity, title, resource, description, remediation, compliance}, diffs, executive_summary.
//
// ONE FINDING PER AFFECTED OBJECT. The checks do not lump accounts into a list inside one finding ("12 accounts have not logged on: a, b, c …"):
// each stale account, computer, guest, role assignee or application is a finding of its own, and an inventory entry of its own, so a dashboard
// can assign, triage and close it one by one and the object's page lists exactly what was found on it. What a check reports as ONE finding is
// a thing that is itself one object (a group, a GPO, a certificate template, a policy, a trust, a setting) or a property of the whole
// directory (a count threshold, a missing control).
//
// What a finding's `resource` ("<kind>/<name>") becomes in the inventory (type; the audited domain / tenant is the parent of all of them):
//   ubel-ad    user ad_user · computer ad_computer · group ad_group · principal ad_principal (a SID that holds a right) · gpo ad_gpo ·
//              template ad_certificate_template · ca ad_certification_authority · trust ad_trust · policy ad_password_policy ·
//              forest ad_forest · dc ad_domain_controller (its certificate findings share it) · domain/<dns> = the audited domain itself
//   ubel-eid   user entra_user (members and guests) · app entra_application · role entra_directory_role · policy entra_conditional_access_policy ·
//              authmethod entra_authentication_method · setting entra_setting · domain entra_domain · tenant/<name> = the audited tenant itself
//   a resource of another shape is a `directory_object`.
// inventory: the audited domain (`ad_domain`, id = its DNS name) / tenant (`entra_tenant`, id = its tenant id) and every object a finding or
// observation names. A finding about the directory as a whole points at the domain / tenant.
//
// finding.type   secret       a password written in an attribute everyone can read (ad-user-cleartext-password-attribute, ad-user-password-in-description)
//                hardening    a protection that is missing: password policy strength, MFA / Conditional Access baseline, authentication methods,
//                             LAPS, Protected Users, LDAP signing, Recycle Bin, krbtgt rotation, the MSOnline module
//                misconfig    everything else (a setting, an account flag, a group membership, an ACL, a template, a trust, an application)
// Observations (appended after the findings): a passed check (same type as the failed one), a check that could not be assessed (coverage, low).
//
// finding_id   failed check   sha256(check, object): the offending object's resource ("user/jsmith"); the audited domain / tenant id when the check
//                             names the directory as a whole (the tenant NAME is not used: it can change, its id cannot)
//              passed / not-assessed check   sha256("check", check, domain / tenant id) (common.js checkObservations)
//              So the same account has the same finding id for the same check in the next scan.
import { arr, first, isObj, mkFinding, mkInventory, applyFindingStatus, dedupeInventory, failOnPredicate, checkObservations, sha, TYPES } from '../common.js';

export const family = 'identity';

const AD = {
  subjectType: 'ad_domain',
  subjectPrefixes: ['domain'],
  kinds: {
    user: 'ad_user', computer: 'ad_computer', group: 'ad_group', principal: 'ad_principal', gpo: 'ad_gpo', template: 'ad_certificate_template',
    ca: 'ad_certification_authority', trust: 'ad_trust', policy: 'ad_password_policy', forest: 'ad_forest', dc: 'ad_domain_controller',
  },
};
const EID = {
  subjectType: 'entra_tenant',
  subjectPrefixes: ['tenant'],
  kinds: {
    user: 'entra_user', app: 'entra_application', role: 'entra_directory_role', policy: 'entra_conditional_access_policy',
    authmethod: 'entra_authentication_method', setting: 'entra_setting', domain: 'entra_domain',
  },
};
export const IDENTITY_KINDS = { ad: AD, eid: EID };

const SECRET_CHECKS = new Set(['ad-user-cleartext-password-attribute', 'ad-user-password-in-description']);
const HARDENING_CHECKS = new Set([
  'ad-ldap-signing', 'ad-domain-recycle-bin', 'ad-krbtgt-password-age', 'ad-laps-not-deployed', 'ad-computer-no-laps', 'ad-priv-not-sensitive',
  'ad-priv-not-protected-users', 'eid-authz-msol-powershell',
]);
const HARDENING_AREAS = { ad: new Set(['password']), eid: new Set(['conditional-access', 'authentication']) };

/** finding.type of a check. */
export function typeOf(key, check, area) {
  if (SECRET_CHECKS.has(check)) return TYPES.SECRET;
  if (HARDENING_CHECKS.has(check) || (HARDENING_AREAS[key] && HARDENING_AREAS[key].has(area))) return TYPES.HARDENING;
  return TYPES.MISCONFIG;
}

/**
 * A finding's resource → the inventory object it is about. `subject` is true for the audited domain / tenant itself.
 * "dc/<host>/certificate-expiry" is about the domain controller `dc/<host>`: the three certificate findings of one DC share it.
 */
export function objectOf(key, resource) {
  const def = IDENTITY_KINDS[key] || AD;
  const res = String(resource ?? '');
  const slash = res.indexOf('/');
  const prefix = slash > 0 ? res.slice(0, slash) : '';
  const rest = slash > 0 ? res.slice(slash + 1) : res;
  if (def.subjectPrefixes.includes(prefix)) return { subject: true, resource: res, name: rest };
  if (!res) return { subject: true, resource: res, name: '' };
  const kind = def.kinds[prefix];
  if (!kind) return { subject: false, id: res, name: res, type: 'directory_object', kind: null, resource: res };
  if (prefix === 'dc') { const host = rest.split('/')[0]; return { subject: false, id: `dc/${host}`, name: host, type: kind, kind: prefix, resource: res }; }
  return { subject: false, id: res, name: rest, type: kind, kind: prefix, resource: res };
}

export function translate(p, opts, H) {
  const key = p.profile?.key === 'eid' ? 'eid' : 'ad';
  const def = IDENTITY_KINDS[key];
  const t = p.target || {};
  const violates = failOnPredicate(opts.fail_on);
  const out = { findings: [], inventory: [], scopes: [] };

  // The audited domain / tenant: what a check about the directory as a whole is about, and the parent of every object.
  const subjectName = first(key === 'eid' ? t.tenant_name : null, t.subject, key === 'eid' ? t.tenant_id : null, key);
  const subjectId = String(key === 'eid' ? first(t.tenant_id, t.subject, subjectName) : first(t.subject, t.domain, subjectName));
  const subjectType = def.subjectType;

  for (const f of arr(p.findings)) {
    const o = objectOf(key, f.resource);
    const comp = o.subject ? { id: subjectId, name: subjectName, type: subjectType } : { id: o.id, name: o.name, type: o.type };
    out.findings.push(mkFinding({
      finding_id: sha(f.check, o.subject ? subjectId : o.resource),
      rule_id: f.check,
      title: f.title,
      component_id: comp.id,
      component_name: o.subject ? subjectName : (o.name || comp.id),
      component_type: comp.type,
      severity: f.severity,
      confidence: f.check === 'ad-user-password-in-description' ? 'medium' : 'high',   // a text pattern, not a certainty
      violate_policy: violates(f.severity),
      type: typeOf(key, f.check, f.area),
      details: { ...f, object: { kind: o.subject ? 'directory' : o.kind, name: o.subject ? subjectName : o.name, type: comp.type } },
    }));
    if (!o.subject) {
      out.inventory.push(mkInventory({
        component_id: o.id, component_name: o.name, status: 'unknown', type: o.type, parent_component_id: subjectId,
        details: { resource: o.id, kind: o.kind, scope: f.scope || null, area: f.area || null },
      }));
    }
  }

  // Passed / not-assessed checks (observations, appended after the findings so those keep their positions). A passed check has the type of the
  // check, as its failed counterpart would.
  const obs = checkObservations(p.checks, { passType: TYPES.HARDENING, component_id: subjectId, component_name: subjectName, component_type: subjectType, resource: subjectName });
  const byCheck = new Map(arr(p.checks).map((c) => [c.check, c]));
  for (const o of obs) if (o.type !== TYPES.COVERAGE) o.type = typeOf(key, o.rule_id, byCheck.get(o.rule_id)?.area);
  out.findings.push(...obs);

  const assessed = p.coverage?.status === 'partial' ? 'partially_assessed' : 'assessed';
  out.inventory.unshift(mkInventory({ component_id: subjectId, component_name: subjectName, status: assessed, type: subjectType, details: { ...t } }));
  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings, { vulnerable: 'non_compliant', clean: 'compliant' });

  if (key === 'ad') {
    out.scopes.push({ type: 'ad_domain', name: subjectName, status: p.coverage?.status ?? 'scanned', forest: t.forest ?? null, naming_context: t.naming_context ?? null, server: t.server ?? null, transport: t.transport ?? null, bind: t.bind ?? null, domain_functional_level: t.domain_functional_level ?? null, forest_functional_level: t.forest_functional_level ?? null });
  } else {
    out.scopes.push({ type: 'entra_tenant', name: subjectName, status: p.coverage?.status ?? 'scanned', tenant_id: t.tenant_id ?? null, cloud: t.cloud ?? null, auth_method: t.auth_method ?? null, token_kind: t.token_kind ?? null, graph_permissions: arr(t.graph_permissions) });
  }

  const meta = H.buildMetadata({
    payload: p, opts, os_meta: null, git: p.git_metadata,
    runtime: { arch: p.arch, node_version: p.runtime_version },
    scan: {
      generated_at: p.generated_at, status: p.coverage?.status === 'partial' ? 'partial' : 'completed',
      scan_type: p.profile?.key ?? key, scan_scope: t.source ?? (key === 'eid' ? 'microsoft-graph' : 'ldap'),
      ecosystems: [], vulnerability_scan: false, report_id: p.report_id, asset_id: p.asset_id, asset_name: p.asset_name, asset_type: p.asset_type, machine_id: p.machine_id, tool_version: p.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: opts.fail_on != null ? { fail_on: opts.fail_on } : null, flags: isObj(p.scan_options) ? p.scan_options : {}, profile: p.profile ?? null, checks: p.checks ?? [] },
    ...out,
    root: { component_id: subjectId, component_name: subjectName, type: subjectType },
    stats_extra: { source: p.stats ?? null, coverage: p.coverage ?? null, compliance_posture: p.compliance_posture ?? null },
    diffs: p.diffs ?? null,
    compliance_summary: p.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}
