'use strict';
// Runtime scanner (ubel-runtime) → canonical. It uses the same payload as ubel-vm (profile, target, scan_options, coverage,
// checks[], findings[], compliance_*, diffs, executive_summary) plus a top-level `runtime` block {processes, listeners,
// containers, inspections, summary}. The original has no scanned directory: processes, libraries and containers belong to a
// machine, so paths are kept as they are (nothing is made relative).
//
// finding.type by check:  rt-secret-*              → secret
//                         deleted exe / memfd / code or library from temp / traced / preload hijack → behavior
//                         containers, network exposure → misconfig
//                         everything else (root service, capabilities, sandbox, wildcard bind, EOL) → hardening
// Observations (info unless noted, appended after the findings): passed checks (hardening), checks that could not run (coverage, low),
// every running program / loaded Node.js inspection / container (behavior) and every listening socket (exposure; a non-loopback port
// is rated by what normally listens there).
// inventory (one id per artifact, unique in the report):
//   host               the audited machine (target.hostname)                         id <hostname>
//   application        a running program, per scope (host or one container)          id <label> on the host, "<scope>:<label>" in a container
//   container          a container the engine lists                                  id "container:<name>"
//   network_service    a listening socket, per scope                                 id <address>:<port> on the host, "<scope>:<address>:<port>" in a container
//   container_engine   the engine socket, when it could not be read                   id <socket>
//   host_object / filesystem   what a finding names that is none of the above (a library, a file, a package …)
// parent_component_id   program → its container (in a container) or the host · container → the host · socket → the program listening on it, else
//                       the host · whatever a finding names → the program / container it names, else the host
// A scanner finding is tied to the program or container its resource names (the checks write "<program label> …" / "container <name> (…)"),
// so a program's page lists every finding about it.
// finding_id   scanner finding   sha256(check, scope, resource with pids removed): the same problem on the same thing, whichever pid it has this time
//              observations      sha256 of what they are about (scope, program / address + port / container name), never a pid or a count
// One observation per artifact: one per program (a program with several instances is still one program: the payload keeps no per-instance
// attributes beyond the pid list, and a pid does not survive to the next scan), one per listening socket, one per container, one per inspection.
import { arr, isObj, mkFinding, observe, mkInventory, uniq, applyFindingStatus, dedupeInventory, failOnPredicate, checkObservations, advisoryOf, listenerRisk, isLoopback, sha, TYPES } from '../common.js';

export const family = 'runtime';

const BEHAVIOUR = /^rt-(proc-(deleted-exe|memfd-exec|code-in-temp|traced)|lib-(from-temp|preload-hijack|stale-mapped))$/;

function typeOf(f) {
  const c = String(f.check || '');
  if (/^rt-secret|secret/.test(c) || f.area === 'secrets') return TYPES.SECRET;
  if (BEHAVIOUR.test(c)) return TYPES.BEHAVIOR;
  if (f.area === 'containers' || f.area === 'exposure' || /^rt-net-/.test(c)) return TYPES.MISCONFIG;
  return TYPES.HARDENING;
}

const scopeKey = (sc) => (sc && sc !== 'host' ? String(sc) : 'host');
const procId = (label, sc) => (scopeKey(sc) === 'host' ? String(label) : `${sc}:${label}`);
const listenerId = (addr, port, sc) => (scopeKey(sc) === 'host' ? `${addr}:${port}` : `${sc}:${addr}:${port}`);
const containerId = (name) => `container:${name}`;
// A resource with its pids taken out: "node app.js (pid 4242)" and "pid 4242: …" name the same thing in the next scan with another pid.
const stablePart = (r) => String(r ?? '').replace(/\s*\(pid \d+\)/g, '').replace(/\bpid \d+\b/g, 'pid').trim();

export function translate(p, opts, H) {
  const rt = isObj(p.runtime) ? p.runtime : {};
  const violates = failOnPredicate(opts.fail_on);
  const out = { findings: [], inventory: [], scopes: [] };
  const t0 = p.target || {};
  const hostId = t0.hostname ?? t0.subject ?? 'host';

  // ── the artifacts the runtime block lists (before the findings, which are tied to them) ──
  const containers = arr(rt.containers?.items);
  const containerOfScope = (sc) => {   // scope "docker:<12-char id>" → that container's inventory id
    const short = String(sc ?? '').split(':').pop();
    const c = scopeKey(sc) === 'host' ? null : containers.find((x) => x.id && String(x.id) === short);
    return c ? containerId(c.name) : null;
  };
  const scopeParent = (sc) => containerOfScope(sc) ?? hostId;
  const procs = arr(rt.processes);
  for (const pr of procs) {
    const id = procId(pr.label, pr.scope);
    out.inventory.push(mkInventory({ component_id: id, component_name: pr.label, status: 'running', type: 'application', parent_component_id: scopeParent(pr.scope), details: { ...pr, component_key: id } }));
  }
  const procByLabel = new Map(procs.map((pr) => [`${scopeKey(pr.scope)}\u0000${pr.label}`, procId(pr.label, pr.scope)]));
  for (const l of arr(rt.listeners)) {
    const id = listenerId(l.address, l.port, l.scope);
    const owner = l.program ? procByLabel.get(`${scopeKey(l.scope)}\u0000${l.program}`) : null;
    out.inventory.push(mkInventory({ component_id: id, component_name: `${l.address}:${l.port}`, status: 'listening', type: 'network_service', parent_component_id: owner ?? scopeParent(l.scope), details: l }));
  }
  for (const c of containers) {
    out.inventory.push(mkInventory({ component_id: containerId(c.name), component_name: c.name, status: 'running', type: 'container', parent_component_id: hostId, details: c }));
  }

  // ── scanner findings: tied to the program / container their resource names ──
  // Longest label first, so "node app.js" wins over "node" for "node app.js :3000".
  const labelsByScope = new Map();
  for (const pr of procs) { const k = scopeKey(pr.scope); if (!labelsByScope.has(k)) labelsByScope.set(k, []); labelsByScope.get(k).push(String(pr.label)); }
  for (const l of labelsByScope.values()) l.sort((a, b) => b.length - a.length);
  const startsWithLabel = (res, label) => res === label || res.startsWith(`${label} `);
  const resolve = (f) => {
    const res = String(f.resource ?? '');
    const m = res.match(/^container (.+?) \(/);
    if (m && containers.some((c) => c.name === m[1])) return { id: containerId(m[1]), name: m[1], type: 'container', own: true };
    const label = (labelsByScope.get(scopeKey(f.scope)) || []).find((lb) => startsWithLabel(res, lb));
    if (label) return { id: procId(label, f.scope), name: label, type: 'application', own: true };
    return null;
  };
  const derived = [];   // what a finding names that the runtime block does not list
  for (const f of arr(p.findings)) {
    const adv = advisoryOf(f);
    if (adv) {   // package advisory: advisory rule / id and a dependency component, as in the SCA report (one per scope: host or container)
      const cid = scopeKey(f.scope) === 'host' ? adv.component_id : `${f.scope}:${adv.component_id}`;
      out.findings.push(mkFinding({
        finding_id: scopeKey(f.scope) === 'host' ? adv.finding_id : sha(adv.rule_id, f.scope), rule_id: adv.rule_id, title: f.title, component_id: cid, component_name: adv.name, component_type: 'dependency',
        severity: f.severity, confidence: 'high', violate_policy: violates(f.severity), type: adv.type, details: adv.v,
      }));
      derived.push(mkInventory({ component_id: cid, component_name: adv.name, status: 'unknown', type: 'dependency', parent_component_id: scopeParent(f.scope), details: { id: adv.component_id, name: adv.v.affected_dependency, version: adv.v.affected_dependency_version, ecosystem: adv.v.ecosystem, scope: f.scope ?? null } }));
      continue;
    }
    const type = typeOf(f);
    const hit = f.resource ? resolve(f) : null;
    let comp;
    if (hit) comp = hit;
    else if (f.resource) {
      const res = stablePart(f.resource);
      const id = scopeKey(f.scope) === 'host' ? res : `${f.scope}:${res}`;
      comp = { id, name: f.resource, type: res.startsWith('/') ? 'filesystem' : 'host_object' };
      derived.push(mkInventory({ component_id: id, component_name: res, status: 'unknown', type: comp.type, parent_component_id: scopeParent(f.scope), details: { resource: f.resource, scope: f.scope ?? null, area: f.area ?? null } }));
    } else comp = { id: hostId, name: hostId, type: 'host' };
    out.findings.push(mkFinding({
      finding_id: sha(f.check, scopeKey(f.scope), stablePart(f.resource)),
      rule_id: f.check, title: f.title, component_id: comp.id, component_name: f.resource ?? comp.name, component_type: comp.type,
      severity: f.severity, confidence: 'high', violate_policy: violates(f.severity), type, details: { ...f },
    }));
  }

  // ── observations ──
  // the audited machine: what a passed / not-assessed check is about
  out.inventory.unshift(mkInventory({ component_id: hostId, component_name: hostId, status: p.coverage?.status === 'partial' ? 'partially_assessed' : 'assessed', type: 'host',
    details: { hostname: t0.hostname ?? null, subject: t0.subject ?? null, os: t0.os ?? null, arch: t0.arch ?? null, mode: t0.mode ?? 'live', processes_assessed: t0.processes_assessed ?? null } }));
  out.findings.push(...checkObservations(p.checks, { passType: TYPES.HARDENING, component_id: hostId, component_name: hostId, component_type: 'host', resource: hostId }));
  const obs = (o) => out.findings.push(observe({ component_type: 'application', ...o, details: { severity: o.severity ?? 'info', scope: o.details?.scope ?? '', area: o.area, check: o.rule_id, resource: o.component_name, title: o.title, remediation: '', compliance: null, ...o.details } }));
  for (const pr of procs) {
    const listens = arr(pr.listening);
    obs({
      finding_id: sha('behavior.process', scopeKey(pr.scope), pr.label),
      rule_id: 'behavior.process', area: 'processes', title: `Process running: ${pr.label}${pr.count > 1 ? ` (${pr.count} instances)` : ''}`, component_id: procId(pr.label, pr.scope), component_name: pr.label, type: TYPES.BEHAVIOR,
      details: { ...pr, description: `${pr.label} runs as ${pr.root ? 'root' : pr.user}${listens.length ? ` and listens on ${listens.slice(0, 5).join(', ')}` : ''}${pr.node ? '; it is a Node.js process' : ''}.` },
    });
  }
  for (const l of arr(rt.listeners)) {
    const id = `${l.address}:${l.port}`;
    const { service, severity } = listenerRisk(l.address, l.port);
    obs({
      // address, port and scope: the socket; the program listening on it can change without it being another socket
      finding_id: sha('exposure.listener', l.address, l.port, scopeKey(l.scope)),
      rule_id: `exposure.listener.${l.port}`, area: 'exposure', title: `Listening on ${id}${service ? ` (${service})` : ''}${l.program ? `: ${l.program}` : ''}`, component_id: listenerId(l.address, l.port, l.scope), component_name: id,
      component_type: 'network_service', severity, type: TYPES.EXPOSURE,
      details: { ...l, service, description: `${l.program || 'A process'} accepts connections on ${id}${isLoopback(l.address) ? ' (loopback only)' : severity === 'info' ? '' : '; this port is reachable from the network and normally hosts a service that should not be exposed unauthenticated'}.` },
    });
  }
  for (const c of containers) {
    obs({
      finding_id: sha('behavior.container', c.name),
      rule_id: 'behavior.container', area: 'containers', title: `Container running: ${c.name}`, component_id: containerId(c.name), component_name: c.name, component_type: 'container', type: TYPES.BEHAVIOR,
      details: { ...c, description: `Container ${c.name} runs image ${c.image} as ${c.user}${arr(c.published_ports).length ? `, publishing ${c.published_ports.slice(0, 4).join(', ')}` : ''}.` },
    });
  }
  const cont = rt.containers;
  if (cont && cont.status && cont.status !== 'ok') {
    const eid = cont.socket ?? 'container engine';
    out.inventory.push(mkInventory({ component_id: eid, component_name: 'container engine', status: cont.status, type: 'container_engine', parent_component_id: hostId, details: { socket: cont.socket ?? null, status: cont.status, reason: cont.reason ?? null } }));
    obs({ finding_id: sha('coverage.containers', eid), rule_id: 'coverage.containers', area: 'containers', title: 'Container engine not inspected', component_id: eid, component_name: 'container engine', component_type: 'container_engine', severity: 'low', type: TYPES.COVERAGE,
      details: { description: `Containers could not be inspected (${cont.status}${cont.reason ? `: ${cont.reason}` : ''}).`, status: cont.status, reason: cont.reason ?? null } });
  }
  for (const i of arr(rt.inspections)) {
    const pid = procId(i.label, i.scope);
    if (i.ok) obs({ finding_id: sha('behavior.inspection', scopeKey(i.scope), i.label), rule_id: 'behavior.inspection', area: 'inspection', title: `Node.js process inspected: ${i.label}`, component_id: pid, component_name: i.label, type: TYPES.BEHAVIOR,
      details: { ...i, description: `${i.loaded_files ?? 0} script file(s) loaded by the running process were read through the V8 inspector${i.left_open ? ' (the inspector was left open)' : ''}.` } });
    else obs({ finding_id: sha('coverage.inspection', scopeKey(i.scope), i.label), rule_id: 'coverage.inspection', area: 'inspection', title: `Node.js process could not be inspected: ${i.label}`, component_id: pid, component_name: i.label, severity: 'low', type: TYPES.COVERAGE,
      details: { ...i, description: `The V8 inspector could not be used on this process${i.reason ? ` (${i.reason})` : ''}; what it has loaded is not in this report.` } });
  }

  out.inventory.push(...derived);
  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings, { vulnerable: 'at_risk', clean: 'running' });
  // keep the original "running"/"listening" state for components with no findings; applyFindingStatus only overrides 'unknown'

  const t = p.target || {};
  out.scopes.push({ type: 'host', name: hostId, status: p.coverage?.status ?? 'scanned', os: t.os ?? null, arch: t.arch ?? null, mode: t.mode ?? 'live', processes_assessed: t.processes_assessed ?? null });
  for (const sc of uniq([...arr(rt.processes).map((x) => x.scope), ...arr(p.findings).map((x) => x.scope)])) {
    if (sc && sc !== 'host') out.scopes.push({ type: 'container_scope', name: sc, status: 'scanned', container: containerOfScope(sc) });
  }
  if (cont) out.scopes.push({ type: 'container_engine', name: cont.socket ?? 'container engine', status: cont.status ?? null, reason: cont.reason ?? null });
  for (const [k, v] of Object.entries(p.scan_options?.scope || {})) out.scopes.push({ type: 'selection', name: k, status: null, value: v });

  const meta = H.buildMetadata({
    payload: p, opts, os_meta: { os_name: t.os ?? null }, git: p.git_metadata, runtime: { arch: t.arch ?? p.arch, node_version: p.runtime_version },
    scan: {
      generated_at: p.generated_at, status: p.coverage?.status === 'partial' ? 'partial' : 'completed', scan_type: 'runtime', scan_scope: t.mode ?? 'live',
      ecosystems: [], vulnerability_scan: false,
      report_id: p.report_id, asset_id: p.asset_id, asset_name: p.asset_name, asset_type: p.asset_type, machine_id: p.machine_id, tool_version: p.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: opts.fail_on != null ? { fail_on: opts.fail_on } : null, flags: p.scan_options ?? {}, profile: p.profile ?? null, checks: p.checks ?? [] },
    ...out,
    root: { component_id: hostId, component_name: hostId, type: 'host' },
    stats_extra: { source: p.stats ?? null, coverage: p.coverage ?? null, compliance_posture: p.compliance_posture ?? null, runtime_summary: rt.summary ?? null },
    diffs: p.diffs ?? null,
    compliance_summary: p.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}
