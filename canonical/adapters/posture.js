'use strict';
// VM (ubel-vm), Kubernetes (ubel-k8s) and repository (ubel-repo) → canonical. All emit the same payload from vm/lib/html_report.js.
// Original keys used: profile, target, scan_options, coverage, stats, compliance_summary, compliance_posture,
// checks[], findings[] {scope, area, check, severity, title, resource, description, remediation, compliance}, diffs, executive_summary.
// `checks` (every evaluated baseline check, pass/fail/n-a/not-assessed) goes under policy.checks; `coverage` under stats.coverage.
//
// finding_id   failed check   sha256(check, component): the component is the offending resource (k8s: "<namespace>/<kind>/<name>"), or the audited
//                             host / cluster when the check names no resource
//              passed / not-assessed check   sha256("check", check, host / cluster) (common.js checkObservations); ubel-repo emits no passed-check observation
// Every resource is an inventory entry under the audited host (vm), cluster (k8s) or repository (repo), and so is a finding with no resource: it is about the subject.
// repo: a resource is "<file>[:<line>]" (a workflow, a tracked file) — the inventory entry is the FILE, the finding_id keeps the line — or a
// prefixed object: "git:…" (configuration, history, signing), "github:<owner/repo>:…" (a setting on GitHub), "repository:…" (a missing file).
import { getLinux } from '../../sca/os_metadata.js';
import { arr, first, mkFinding, mkInventory, makeRel, applyFindingStatus, dedupeInventory, failOnPredicate, checkObservations, advisoryOf, sha, TYPES } from '../common.js';

export const family = 'posture';

const K8S_KIND = /^([A-Za-z]+)\//;

// ubel-repo: what a resource names, and the inventory component it belongs to.
const REPO_LINE = /:(\d+)$/;
function repoComponent(res) {
  if (res.startsWith('github:')) return { id: res, type: 'github_setting' };
  if (res.startsWith('git:')) return { id: res, type: 'git_object' };
  if (res.startsWith('repository:')) return { id: res, type: 'repository_object' };
  return { id: res.replace(REPO_LINE, ''), type: 'repository_file' };
}

// OS of the audited machine. A mounted disk image (--root) is NOT the machine ubel-vm runs on, so its os-release is read from that root
// (like the SCA container-image scan does); for the live host buildMetadata falls back to this process's own OS.
function vmOsMeta(t, opts) {
  const base = { os_name: t.os ?? null };
  if (!opts.live || t.mode !== 'offline-root' || !t.root) return base;
  const m = getLinux(t.root);
  return { os_id: m.os_id, os_name: m.os_name ?? base.os_name, os_version: m.os_version, os_release: m.os_release };
}

export function translate(p, opts, H) {
  const isK8s = (p.profile?.key || p.tool || '').toString().includes('k8s');
  const isRepo = p.profile?.key === 'repo';
  const t = p.target || {};
  const root = (isK8s || isRepo) ? (opts.cwd ?? null) : first(p.scan_options?.root, t.root, opts.cwd);
  const R = makeRel(root);
  const violates = failOnPredicate(opts.fail_on);
  const out = { findings: [], inventory: [], scopes: [] };
  // The audited host (vm) or cluster / manifest set (k8s): what a check with no resource is about, and what every resource belongs to.
  const subject = isRepo ? (t.subject ?? 'repository') : isK8s ? (t.subject ?? 'cluster') : (t.hostname ?? 'vm');
  const subjectType = isRepo ? 'repository' : isK8s ? 'kubernetes_cluster' : 'host';

  for (const f of arr(p.findings)) {
    const adv = advisoryOf(f);
    if (adv) {   // package advisory: advisory rule / id and a dependency component, as in the SCA report
      out.findings.push(mkFinding({
        finding_id: adv.finding_id, rule_id: adv.rule_id, title: f.title, component_id: adv.component_id, component_name: adv.name, component_type: 'dependency',
        severity: f.severity, confidence: 'high', violate_policy: violates(f.severity), type: adv.type, details: R.deep(adv.v),
      }));
      out.inventory.push(mkInventory({ component_id: adv.component_id, component_name: adv.name, status: 'unknown', type: 'dependency', parent_component_id: subject, details: R.deep({ id: adv.component_id, name: adv.v.affected_dependency, version: adv.v.affected_dependency_version, ecosystem: adv.v.ecosystem }) }));
      continue;
    }
    const res = f.resource == null || f.resource === '' ? null : (isRepo ? String(f.resource) : R.rel(f.resource));
    const rc = isRepo && res != null ? repoComponent(res) : null;   // ubel-repo: the component is the file / object, not the line
    const cid = res == null ? null : (rc ? rc.id : (isK8s && f.scope ? `${f.scope}/${res}` : res));
    const kind = res == null ? subjectType : (rc ? rc.type : (isK8s ? 'kubernetes_resource' : (typeof res === 'string' && res.startsWith('/') ? 'filesystem' : 'host_object')));
    out.findings.push(mkFinding({
      finding_id: sha(f.check, isRepo ? (res ?? subject) : (cid ?? subject)),
      rule_id: f.check,
      title: f.title,
      component_id: cid ?? subject,
      component_name: rc ? rc.id : (res ?? subject),
      component_type: kind,
      severity: f.severity,
      confidence: "high",
      violate_policy: violates(f.severity),
      type: (isK8s || isRepo) ? (isRepo && f.check === 'repo-git-history-secrets' ? TYPES.SECRET : TYPES.MISCONFIG) : TYPES.HARDENING,
      details: R.deep(f),
    }));
    if (cid) {
      out.inventory.push(mkInventory({ component_id: cid, component_name: rc ? rc.id : res, status: 'unknown', type: kind, parent_component_id: subject, details: { resource: res, scope: f.scope || null, area: f.area || null, kind: isK8s ? (res.match(K8S_KIND)?.[1] ?? null) : null } }));
    }
  }
  // Passed / not-assessed checks (observations, appended after the findings so those keep their positions).
  // ubel-repo lists findings only: a passed check is not a finding there (it stays in policy.checks and the coverage stats). A check that
  // applies but could not be evaluated is still listed as a coverage gap, so an incomplete scan is never read as a clean one.
  out.findings.push(...checkObservations(isRepo ? arr(p.checks).filter((k) => k && k.status !== 'pass') : p.checks, { passType: (isK8s || isRepo) ? TYPES.MISCONFIG : TYPES.HARDENING, component_id: subject, component_name: subject, component_type: subjectType, resource: subject }));
  // The artifact a passed / not-assessed check is about: the audited host (vm) or the audited cluster / manifest set (k8s). Findings of a failed
  // check point at the offending resource instead; these observations have no resource, so they point at the subject, which is listed here.
  const assessed = p.coverage?.status === 'partial' ? 'partially_assessed' : 'assessed';
  if (isRepo) {
    out.inventory.unshift(mkInventory({ component_id: subject, component_name: subject, status: assessed, type: 'repository', details: R.deep({ subject, source: t.source ?? 'local', branch: t.branch ?? null, head_commit: t.head_commit ?? null, remote: t.remote ?? null, default_branch: t.default_branch ?? null, visibility: t.visibility ?? null, shallow: !!t.shallow, workflow_files: t.workflow_files ?? 0, actions_used: t.actions_used ?? 0 }) }));
  } else if (isK8s) {
    out.inventory.unshift(mkInventory({ component_id: subject, component_name: subject, status: assessed, type: 'kubernetes_cluster', details: R.deep({ subject, source: t.source ?? 'manifests', paths: arr(t.paths), scopes_scanned: arr(t.scopes_scanned) }) }));
  } else {
    out.inventory.unshift(mkInventory({ component_id: t.hostname ?? 'vm', component_name: t.hostname ?? 'vm', status: assessed, type: 'host', details: R.deep(t) }));
  }
  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings, { vulnerable: 'non_compliant', clean: 'compliant' });

  if (isRepo) {
    for (const f of arr(t.scopes_scanned)) out.scopes.push({ type: 'workflow_file', name: String(f), status: 'scanned', path: String(f) });
    out.scopes.push({ type: 'repository', name: subject, status: p.coverage?.status ?? 'scanned', source: t.source ?? 'local', github_checks: t.github_checks ?? null });
  } else if (isK8s) {
    for (const f of arr(t.paths)) out.scopes.push({ type: 'manifest', name: R.rel(f), status: 'scanned', path: R.rel(f) });
    for (const ns of arr(t.scopes_scanned)) out.scopes.push({ type: 'kubernetes_namespace', name: ns, status: 'scanned', findings: out.findings.filter((x) => x.details?.scope === ns).length });
    if (t.source && t.source !== 'manifests') out.scopes.push({ type: 'kubernetes_cluster', name: subject, status: p.coverage?.status ?? 'scanned', source: t.source });
  } else {
    out.scopes.push({ type: 'filesystem', name: R.rel(t.root ?? '/'), status: 'scanned', path: R.rel(t.root ?? '/'), mode: t.mode ?? null });
    out.scopes.push({ type: 'host', name: subject, status: p.coverage?.status ?? 'scanned', os: t.os ?? null, kernel: t.kernel ?? null, virtualization: t.virtualization ?? null, container: !!t.container });
  }

  const meta = H.buildMetadata({
    payload: p, opts, os_meta: (isK8s || isRepo) ? null : vmOsMeta(t, opts), git: isRepo ? { url: t.remote_url ?? null, branch: t.branch ?? null, latest_commit: t.head_commit ?? null } : p.git_metadata,
    runtime: { arch: p.arch, node_version: p.runtime_version },
    scan: {
      generated_at: p.generated_at, status: p.coverage?.status === 'partial' ? 'partial' : 'completed',
      scan_type: p.profile?.key ?? (isK8s ? 'k8s' : 'vm'), scan_scope: isRepo ? (t.source ?? 'local') : isK8s ? (t.source ?? 'manifests') : (t.mode ?? 'live'),
      ecosystems: [], vulnerability_scan: false, report_id: p.report_id, asset_id: p.asset_id, asset_name: p.asset_name, asset_type: p.asset_type, machine_id: p.machine_id, tool_version: p.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: opts.fail_on != null ? { fail_on: opts.fail_on } : null, flags: p.scan_options ?? {}, profile: p.profile ?? null, checks: p.checks ?? [] },
    ...out,
    root: { component_id: subject, component_name: subject, type: subjectType },
    stats_extra: { source: p.stats ?? null, coverage: p.coverage ?? null, compliance_posture: p.compliance_posture ?? null },
    diffs: p.diffs ?? null,
    compliance_summary: p.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}
