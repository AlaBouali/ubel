'use strict';
// EASM (ubel-url / ubel-domain / ubel-host / ubel-easm) → canonical.
// Original keys used: inventory[] (detected products), vulnerabilities[], misconfigurations[] (grouped by rule, with
// occurrences per target), secrets[], scope[], assets[], hosts[], targets[], scan_options, stats, compliance_summary,
// executive_summary, diffs, threat_intel.
//
// component_id = detected product name (+version) → "name@version" ("name" when no version is known).
// A grouped misconfiguration is anchored on the first of its targets (all of its occurrences stay in `details`: the EASM report rebuilds its
// grouped table from them). Open ports are observations: one finding per host and port, each port an inventory `network_service`.
//
// finding_id     advisories        sha256("advisory-ecosystem-name@version"): the rule id, in the same form as the SCA and app-scan reports, so the
//                                  same advisory on the same component has the same id in every report that finds it
//                misconfigurations sha256(rule, anchor target): the anchor is the first of the group's targets in sorted order (not report order), so it
//                                  stays the same while that target is affected
//                secrets           sha256(rule, url, the scanner's fingerprint or the redacted preview): two secrets of one rule on one page are two findings
//                open ports        sha256("exposure.port", host, port)
// Every URL a finding points at is an inventory entry (`url`), under the host (`domain` / `ip`) it is served from when the scan lists that host;
// an open port (`network_service`) is under its host too.
// violate_policy  advisories: the engine's verdict; misconfigurations and secrets: the run's --fail-on (they count toward it exactly like the
//                 advisories do, easm/lib/report_output.js failOnExitCode); null only when the run's --fail-on is not known.
import { arr, isObj, first, mkFinding, observe, mkInventory, depName, makeRel, uniq, applyFindingStatus, dedupeInventory, portRisk, failOnPredicate, sha, TYPES } from '../common.js';

export const family = 'easm';

const prodId = (name, ver) => (ver ? `${name}@${ver}` : `${name}`);

export function translate(p, opts, H) {
  const R = makeRel(first(p.working_dir, opts.cwd));
  const so = p.scan_options || {};
  const failOn = first(opts.fail_on, so.fail_on);
  const violates = failOnPredicate(failOn);
  const out = { findings: [], inventory: [], scopes: [] };

  // The host a URL is served from, when the scan lists it (scope[] rows are the domains / IPs it resolved and scanned).
  const hostNames = new Set(arr(p.scope).map((r) => String(r.name)));
  const hostOf = (u) => {
    let h = null;
    try { h = new URL(String(u)).hostname.replace(/^\[|\]$/g, ''); } catch { h = String(u ?? '').replace(/^[a-z]+:\/\//i, '').split(/[/:?#]/)[0] || null; }
    return h && hostNames.has(h) ? h : null;
  };
  const urls = new Map();
  const urlEntry = (u) => {
    if (!urls.has(u)) { const e = mkInventory({ component_id: u, component_name: u, status: 'unknown', type: 'url', parent_component_id: hostOf(u), details: { url: u } }); urls.set(u, e); out.inventory.push(e); }
    return urls.get(u);
  };

  // detected products, keyed by every id they are known by, so a vulnerability's affected_package_id resolves
  const byId = new Map();
  for (const it of arr(p.inventory)) {
    const cid = prodId(it.name ?? 'unknown', it.version);
    const cname = depName(it.name, it.ecosystem, it.version);
    for (const id of [it.id, ...arr(it.ids)]) if (id) byId.set(id, { cid, cname, name: it.name ?? 'unknown', version: it.version, ecosystem: it.ecosystem ?? null });
    out.inventory.push(mkInventory({ component_id: cid, component_name: cname, status: it.state ?? 'undetermined', type: 'application', details: R.deep(it) }));
  }

  for (const v of arr(p.vulnerabilities)) {
    const hit = byId.get(v.affected_package_id) || null;
    const cid = hit ? hit.cid : prodId(v.affected_dependency ?? 'unknown', v.affected_dependency_version);
    const cname = hit ? hit.cname : depName(v.affected_dependency, v.ecosystem, v.affected_dependency_version);
    const pname = hit ? hit.name : (v.affected_dependency ?? 'unknown');
    const pver = hit ? hit.version : v.affected_dependency_version;
    const rule = `${v.id}-${hit?.ecosystem ?? v.ecosystem ?? 'unknown'}-${pname}@${pver ?? ''}`;   // advisory-ecosystem-name@version (as in the SCA report)
    out.findings.push(mkFinding({
      rule_id: rule,
      finding_id: sha(rule),
      title: `${v.id} affecting ${cname}`,
      component_id: cid, component_name: cname, component_type: 'application',
      severity: v.severity,
      confidence: first(v.release_confidence?.level, typeof v.release_confidence === 'string' ? v.release_confidence : null, 'high'),
      violate_policy: v.is_policy_violation ?? (v.policy_decision != null ? v.policy_decision === 'block' : null),
      type: v.is_infection ? TYPES.SC_INFECTION : TYPES.SC_VULN, details: R.deep(v),
    }));
  }

  for (const g of arr(p.misconfigurations)) {
    const targets = uniq([...arr(g.occurrences).map((o) => o.target), ...arr(g.targets)]).map(String);
    const t = [...targets].sort()[0] ?? null;   // a group can span several targets: it is one finding, anchored on the first in sorted order
    const fid = sha(g.id, t ?? '');
    for (const u of targets) {
      const e = urlEntry(u);
      if (u === t) continue;
      // the group's other targets have the same misconfiguration: affected, and pointing at the finding that covers them
      e.status = 'vulnerable';
      if (violates(g.severity) === true) e.violate_policy = true;
      (e.details.related_finding_ids ??= []).push(fid);
    }
    out.findings.push(mkFinding({
      finding_id: fid,
      rule_id: g.id, title: g.title, component_id: t, component_name: t, component_type: 'url',
      severity: g.severity, confidence: g.confidence ?? 'high', violate_policy: violates(g.severity), type: TYPES.MISCONFIG, details: R.deep(g),
    }));
  }

  for (const s of arr(p.secrets)) {
    const t = first(s.url, s.target, s.file, s.source);
    if (t != null) urlEntry(String(t));
    out.findings.push(mkFinding({
      // rule + page + the scanner's fingerprint (a hash: the secret is never part of the id), or its redacted preview when it has none
      finding_id: sha(s.id, t ?? '', first(s.fingerprint, s.match_preview) ?? ''),
      rule_id: s.id, title: `${s.title ?? s.id}${t ? ` in ${t}` : ''}`, component_id: t, component_name: t, component_type: 'url',
      severity: s.severity, confidence: s.confidence ?? 'high', violate_policy: violates(s.severity), type: TYPES.SECRET, details: R.deep(s),
    }));
  }

  // discovered network entities → inventory (ip / domain); the scanned scope itself goes to scopes[]
  // A scope from a raw row: the canonical type / name / status win; a row field of the same name that says something else stays as raw_<field>.
  const scopeOf = (o, canon) => {
    const d = R.deep(o);
    for (const k of ['type', 'name', 'status']) if (k in d) { if (d[k] !== canon[k] && d[k] != null) d[`raw_${k}`] = d[k]; delete d[k]; }
    return { ...d, ...canon };
  };
  for (const row of arr(p.scope)) {
    const type = row.type === 'ip' ? 'ip' : 'domain';
    out.inventory.push(mkInventory({ component_id: row.name, component_name: row.name, ecosystem: row.ecosystem ?? "network", status: row.status ?? 'unknown', type, details: R.deep(row) }));
    out.scopes.push(scopeOf(row, { type, name: row.name, status: row.status ?? null }));
  }
  for (const a of arr(p.assets)) out.scopes.push(scopeOf(a, { type: 'url', name: a.target, status: a.status ?? null }));
  for (const h of arr(p.hosts)) out.scopes.push(scopeOf(h, { type: 'host', name: h.host, status: h.status ?? null }));

  // Network surface (observations, appended after the findings): one finding per open port per scanned address / host name, and each port is an
  // inventory entry of its own (network_service, `host:port`), so a dashboard can follow, assign and close a single port. Web and mail ports are
  // the normal case (info); administration, database and clear-text service ports are rated by what listens there.
  for (const row of arr(p.scope)) {
    if (row.status === 'skipped') continue;
    const web = new Set(arr(row.http_ports).map(String));
    const hostRef = String(row.name).includes(':') ? `[${row.name}]` : String(row.name);   // an IPv6 literal is bracketed so the port stays readable
    for (const port of uniq([...arr(row.open_ports), ...arr(row.scanned_ports)])) {
      const { service, severity } = portRisk(port);
      const id = `${hostRef}:${port}`;
      const svc = service ?? (web.has(String(port)) ? 'HTTP(S)' : null);
      out.inventory.push(mkInventory({ component_id: id, component_name: id, status: 'open', type: 'network_service', parent_component_id: String(row.name),
        details: R.deep({ address: row.name, host: row.name, host_type: row.type === 'ip' ? 'ip' : 'domain', port: Number(port), protocol: 'tcp', service: svc, http: web.has(String(port)) }) }));
      out.findings.push(observe({
        rule_id: `exposure.port.${port}`,
        finding_id: sha('exposure.port', row.name, port),   // per host AND port: the same port open on two hosts is two observations
        title: `Port ${port}/tcp open${service ? ` (${service})` : web.has(String(port)) ? ' (HTTP)' : ''} on ${row.name}`,
        component_id: id, component_name: id, component_type: 'network_service', severity, type: TYPES.EXPOSURE,
        details: R.deep({ target: row.name, port, protocol: 'tcp', service: svc, http: web.has(String(port)), artifact: id,
          description: `${row.name} accepts TCP connections on port ${port}${service ? ` (${service})` : ''}. ${severity === 'info' ? 'This is an expected, publicly reachable service.' : 'Make sure this service is meant to be reachable from the network it was scanned from.'}` }),
      }));
    }
  }

  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings);

  const meta = H.buildMetadata({
    payload: p, opts, os_meta: p.os_metadata, git: p.git_metadata, runtime: { arch: p.arch, node_version: p.runtime_version },
    scan: {
      generated_at: p.generated_at, status: arr(p.hosts).some((h) => h.status === 'error') || arr(p.assets).some((a) => a.status === 'error') ? 'partial' : 'completed',
      scan_type: String(p.tool || '').replace(/^ubel-/, '') || null, scan_scope: 'external',
      ecosystems: ['web'], vulnerability_scan: true,
      report_id: p.report_id, asset_id: p.asset_id, asset_name: p.asset_name, asset_type: p.asset_type, machine_id: p.machine_id, tool_version: p.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: failOn != null ? { fail_on: failOn } : null, flags: so, targets: p.targets ?? [], allow_private: p.allow_private ?? false },
    ...out,
    // what a finding with no target (a domain-wide check) is about: the domain / host the run was given
    root: (() => { const r = first(p.domain, p.host, arr(p.domains)[0], arr(p.targets)[0]); return r == null ? null : { component_id: String(r), component_name: String(r), type: hostNames.has(String(r)) ? (arr(p.scope).find((x) => String(x.name) === String(r))?.type === 'ip' ? 'ip' : 'domain') : 'scan_target' }; })(),
    stats_extra: { source: p.stats ?? null },
    diffs: p.diffs ?? null,
    threat_intel: p.threat_intel ?? null,
    compliance_summary: p.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}
