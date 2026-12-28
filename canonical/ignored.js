'use strict';
// canonical/ignored.js — the last canonical step: marks the findings the findings service says are ignored (any family, any finding type),
// and evaluates the policy again without them, the way sca/engine.js + sca/policy.js treat ignored vulnerabilities.
import { arr, isObj, sha, STATUS, TYPES } from './common.js';
import { evaluatePolicy } from '../sca/policy.js';
import { buildExecutiveSummary as scaSummary } from '../sca/executive_summary.js';
import { summarizeCompliance } from '../sca/compliance_mappings.js';
import { buildSastExecutiveSummary } from '../sast/executive_summary.js';
import { buildExecutiveSummary as postureSummary } from '../vm/lib/executive_summary.js';
import { buildExecutiveSummary as cloudSummary } from '../cloud/lib/executive_summary.js';
import { buildExecutiveSummary as easmSummary } from '../easm/lib/executive_summary.js';
import { resummarize as appSummary } from '../mobile/lib/report.js';

/**
 * Changes `t` (what normalizeReport() returned: final finding ids) in place. `payload` is never modified.
 * @param {Map<string,string>} ignored  finding_id → reason
 */
export function applyIgnored(t, payload, family, ignored) {
  const fresh = [];          // ignored here, not already by the engine
  const violated = [];       // … of those, the ones that violated the policy
  for (const f of t.findings) {
    if (!ignored.has(f.finding_id)) continue;
    if (!f.is_ignored) {
      fresh.push(f);
      if (f.violate_policy === true) violated.push(f);
    }
    f.is_ignored = true;
    f.ignoring_reason = ignored.get(f.finding_id) ?? null;
    f.violate_policy = false;
    if (isObj(f.details)) {
      f.details = { ...f.details, is_ignored: true, ignoring_reason: f.ignoring_reason };
      if ('policy_decision' in f.details) f.details.policy_decision = 'allow';
      if ('is_policy_violation' in f.details) f.details.is_policy_violation = false;
      if ('policy_violations' in f.details) f.details.policy_violations = [];
    }
  }
  if (fresh.length) {
    clearInventory(t, violated);
    decide(t, payload, family, ignored, fresh, violated);
  }
  return { fresh: fresh.length, violated: violated.length };
}

/** An app-scan / MCP gate (mobile/index.js evaluateGate), changed in place: ignored findings are no longer hits. */
export function clearGate(gate, verdict) {
  if (!gate || gate.exit_code !== 2 || !verdict?.violated) return;
  gate.hits = Math.max(0, gate.hits - verdict.violated);
  gate.tripped = gate.hits > gate.tolerated;
  if (!gate.tripped) gate.exit_code = gate.incomplete && !gate.allow_partial ? 3 : 0;
}

/** Whether a count gate (ubel-vm, ubel-cloud …) still trips: `hits` found by the scanner, more than `tolerated` allowed. */
export function stillTrips(hits, tolerated, verdict) {
  const left = verdict?.violated ? Math.min(hits, verdict.remaining.filter((f) => f.violate_policy === true).length) : hits;
  return left > tolerated;
}

// The components (and their parents) that lost a violation: they violate only through a finding or a child that still does.
function clearInventory(t, violated) {
  const byId = new Map(t.inventory.map((c) => [c.component_id, c]));
  const lost = new Set(violated.map((f) => f.affected_component_id));
  for (const id of [...lost]) {
    for (let p = byId.get(id)?.parent_component_id; p && !lost.has(p); p = byId.get(p)?.parent_component_id) lost.add(p);
  }
  if (!lost.size) return;
  const still = new Set(t.findings.filter((f) => f.violate_policy === true && !f.observation && f.status !== STATUS.FALSE_POSITIVE).map((f) => f.affected_component_id));
  for (const id of lost) { const c = byId.get(id); if (c) c.violate_policy = still.has(id); }
  for (let changed = true; changed;) {
    changed = false;
    for (const c of t.inventory) {
      const p = c.violate_policy === true && lost.has(c.parent_component_id) ? byId.get(c.parent_component_id) : null;
      if (p && p.violate_policy !== true) { p.violate_policy = true; changed = true; }
    }
  }
}

function decide(t, payload, family, ignored, fresh, violated) {
  // SCA: the engine's own rules (sca/policy.js) over what is left.
  if (family === 'sca' && isObj(payload.policy) && isObj(t.policy.decision)) {
    const vulnerabilities = arr(payload.vulnerabilities).map((v) => {
      const id = sha(`${v.id}-${v.ecosystem ?? 'unknown'}-${v.affected_dependency ?? 'unknown'}@${v.affected_dependency_version ?? ''}`);
      return ignored.has(id) ? { ...v, is_ignored: true } : v;
    });
    let secrets = payload.secrets;
    if (fresh.some((f) => f.type === TYPES.SECRET)) secrets = { ...secrets, count: t.findings.filter((f) => f.type === TYPES.SECRET && !f.is_ignored).length };
    let stats = payload.stats;
    const byRisk = stats?.license_stats?.by_risk;
    if (byRisk) {
      const left = { ...byRisk };
      for (const f of fresh) {
        if (f.type !== TYPES.LICENSE) continue;
        const risk = String(f.details?.license_info?.risk ?? 'unknown').toLowerCase();
        if (left[risk] > 0) left[risk]--;
      }
      stats = { ...stats, license_stats: { ...stats.license_stats, by_risk: left } };
    }
    const [allowed, reason] = evaluatePolicy({ ...payload, vulnerabilities, secrets, stats });
    t.policy.decision = { ...t.policy.decision, allowed, reason };
    return;
  }
  // every other family: the rule of normalizeReport()
  const violating = t.findings.filter((f) => f.violate_policy === true);
  const n = violating.length;
  const gate = t.policy.gate;
  clearGate(gate, { violated: violated.length });
  const tolerated = Number(gate?.tolerated ?? gate?.count ?? /^(\d+):/.exec(gate?.fail_on ?? '')?.[1] ?? 0);
  const allowed = n <= tolerated && !(n && violating.some((f) => f.details?.is_kev === true || f.details?.policy_reasons?.length));
  const g = gate && gate.fail_on != null ? ` (fail on ${gate.fail_on})` : '';
  t.policy.decision = {
    allowed,
    reason: n ? `${n} finding(s) violate the policy${g}${allowed ? `, within the ${tolerated} tolerated` : ''}.` : (gate ? `No finding violates the policy${g}.` : 'No policy gate was set for this scan.'),
    source: 'findings',
  };
}

// ── executive summary ───────────────────────────────────────────────────────
// Written by the scanner before the ignored findings were known: the same builder runs again over the payload without them.

// Every list item (and a finding's nested `vuln`) gets a `_ref`, which the adapters carry into `details`.
function tag(node, next = { n: 0 }, mark = false) {
  if (mark && isObj(node)) node._ref = ++next.n;
  if (Array.isArray(node)) for (const x of node) tag(x, next, true);
  else if (isObj(node)) for (const [k, v] of Object.entries(node)) if (k !== '_ref') tag(v, next, k === 'vuln');
  return node;
}

function prune(node, drop) {
  if (Array.isArray(node)) return node.filter((x) => !(isObj(x) && drop(x))).map((x) => prune(x, drop));
  if (!isObj(node)) return node;
  const o = {};
  for (const [k, v] of Object.entries(node)) if (k !== '_ref') o[k] = prune(v, drop);
  if (o.vulnerability_count != null && Array.isArray(o.vulnerabilities)) o.vulnerability_count = o.vulnerabilities.length;
  return o;
}

const advisoryKey = (name, version, id) => `${name}@${version ?? ''}|${id}`;

function scaAdjust(q, t) {
  if (isObj(q.decision) && isObj(t.policy.decision)) q.decision = { ...q.decision, allowed: t.policy.decision.allowed, reason: t.policy.decision.reason };
  if (q.secrets) q.secrets = { ...q.secrets, count: arr(q.secrets.findings).length };
  const infected = new Set(arr(q.vulnerabilities).filter((v) => v.is_infection).map((v) => v.affected_package_id));
  const vulnerable = new Set(arr(q.vulnerabilities).map((v) => v.affected_package_id).filter((id) => !infected.has(id)));
  if (q.stats?.inventory_stats) q.stats.inventory_stats = { ...q.stats.inventory_stats, infected: infected.size, vulnerable: vulnerable.size };
  const cleared = new Set(t.findings.filter((f) => f.is_ignored && f.type !== TYPES.LICENSE).map((f) => f.affected_component_id));
  const licenses = new Set(t.findings.filter((f) => f.is_ignored && f.type === TYPES.LICENSE).map((f) => f.affected_component_id));
  for (const c of arr(q.inventory)) {
    const id = c.id ?? `${c.name}@${c.version}`;
    if (cleared.has(id) && !infected.has(id) && !vulnerable.has(id)) c.state = 'safe';
    const risk = String(c.license_info?.risk ?? '').toLowerCase();
    if (licenses.has(id) && (risk === 'high' || risk === 'medium')) {
      c.license_info = { ...c.license_info, risk: 'low' };
      const by = q.stats?.license_stats?.by_risk;
      if (by?.[risk] > 0) { by[risk]--; by.low = (by.low || 0) + 1; }
    }
  }
  if (q.compliance_summary) q.compliance_summary = summarizeCompliance([...arr(q.vulnerabilities), ...arr(q.secrets?.findings)].map((x) => x.compliance));
}

/**
 * The executive summary without the ignored findings, or the scanner's own when it cannot be rebuilt.
 * @param {(payload:object) => object[]} translate  the findings of a payload, in the order of `t.findings`
 */
export function summaryWithoutIgnored(t, payload, family, translate) {
  const old = t.executive_summary;
  const count = t.findings.filter((f) => f.is_ignored).length;
  if (old == null || !count) return old;
  try {
    const tagged = tag(JSON.parse(JSON.stringify(payload)));
    const goneRefs = new Set(), keptRefs = new Set(), goneKeys = new Set();
    translate(tagged).forEach((f, i) => {
      const d = f.details || {};
      const ignored = t.findings[i].is_ignored;
      if (d._ref) (ignored ? goneRefs : keptRefs).add(d._ref);
      if (ignored && d.id && d.affected_dependency) goneKeys.add(advisoryKey(d.affected_dependency, d.affected_dependency_version, d.id));
    });
    const gone = (ref) => goneRefs.has(ref) && !keptRefs.has(ref);
    const q = prune(tagged, (x) => gone(x._ref) || gone(x.vuln?._ref)
      || (x.component?.advisory != null && goneKeys.has(advisoryKey(x.component.name, x.component.version, x.component.advisory))));
    let next;
    if (family === 'sca') { scaAdjust(q, t); next = scaSummary(q); }
    else if (family === 'sast') next = buildSastExecutiveSummary(q.results, q.meta);
    else if (family === 'cloud') next = cloudSummary(q);
    else if (family === 'easm') {
      if (q.stats?.secrets && typeof q.stats.secrets === 'object') q.stats.secrets = { ...q.stats.secrets, total: arr(q.secrets).length };
      next = easmSummary(q);
    } else if (family === 'appscan' || family === 'mcp') next = appSummary(q);
    else next = postureSummary(q);
    if (old.cover) next.cover = old.cover;   // the same report: same title page and id
    const note = `${count} ignored finding(s) are left out of this summary; the report still lists them, marked as ignored.`;
    if (Array.isArray(next.notes)) next.notes.push(note);
    else if (Array.isArray(next.paragraphs)) next.paragraphs.push(note);
    return next;
  } catch (e) {
    console.warn(`[canonical] executive summary not rebuilt: ${e.message}`);
    return old;
  }
}
