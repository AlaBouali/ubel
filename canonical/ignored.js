'use strict';
// canonical/ignored.js — the last canonical step: marks the findings the findings service says are ignored (any family, any finding type),
// and evaluates the policy again without them, the way sca/engine.js + sca/policy.js treat ignored vulnerabilities.
import { arr, isObj, sha, STATUS, TYPES } from './common.js';
import { IGNORED, IGNORED_LICENSE } from './marks.js';
import { evaluatePolicy } from '../sca/policy.js';
import { buildExecutiveSummary as scaSummary } from '../sca/executive_summary.js';
import { summarizeCompliance } from '../sca/compliance_mappings.js';
import { buildSastExecutiveSummary, complianceSummaryForVerified } from '../sast/executive_summary.js';
import { buildExecutiveSummary as postureSummary } from '../vm/lib/executive_summary.js';
import { buildExecutiveSummary as cloudSummary } from '../cloud/lib/executive_summary.js';
import { buildExecutiveSummary as easmSummary } from '../easm/lib/executive_summary.js';
import { resummarize as appSummary } from '../mobile/lib/report.js';
import { buildCoverage, buildCompliancePosture } from '../vm/lib/html_report.js';

// the families whose payload holds a check catalogue (`checks`, `coverage`, `compliance_posture`)
const CHECK_FAMILIES = new Set(['posture', 'runtime', 'identity']);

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

// ── compliance and executive summary ────────────────────────────────────────
// Both are written by the scanner before the ignored findings were known: they are computed again over the payload without them.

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

// The advisories that are ignored for every occurrence, as "component id|advisory id".
function ignoredAdvisories(q, t) {
  const key = (v) => `${v.affected_package_id}|${v.id}`;
  const kept = new Set(arr(q.vulnerabilities).map(key));
  return new Set(t.findings.filter((f) => f.is_ignored && f.details?.id && f.details.affected_package_id).map((f) => key(f.details)).filter((k) => !kept.has(k)));
}

// Upgrade advice (`suggested_fixes`) without the ignored advisories, as integrations/minerva/findings.js upgradeItems() sends it.
function dropIgnoredFixes(inventory, gone) {
  for (const item of arr(inventory)) {
    const sf = item?.suggested_fixes;
    if (!isObj(sf)) continue;
    const left = (list) => arr(list).filter((v) => !gone.has(`${item.id}|${v?.id}`));
    const fixes = arr(sf.fixes).map((f) => {
      const all = arr(f?.vulnerabilities);
      const rest = left(all);
      if (rest.length === all.length) return f;
      return rest.length ? { ...f, vulnerabilities: rest, count: rest.length } : null;
    }).filter(Boolean);
    item.suggested_fixes = { ...sf, fixes, ...(Array.isArray(sf.unfixed) ? { unfixed: left(sf.unfixed) } : {}) };
  }
}

// EASM repeats a component's advisories on the component itself (state, count) and on every scope entry: the ignored ones leave those too.
function easmAdjust(q, t) {
  const gone = ignoredAdvisories(q, t);
  if (q.stats?.secrets && typeof q.stats.secrets === 'object') q.stats.secrets = { ...q.stats.secrets, total: arr(q.secrets).length };
  if (!gone.size) return;
  for (const s of arr(q.scope)) {
    if (Array.isArray(s.vulnerabilities)) s.vulnerabilities = s.vulnerabilities.filter((v) => !gone.has(`${v.affected_package_id}|${v.id}`));
  }
  const infected = new Set(arr(q.vulnerabilities).filter((v) => v.is_infection).map((v) => v.affected_package_id));
  const vulnerable = new Set(arr(q.vulnerabilities).map((v) => v.affected_package_id));
  const lost = new Map();
  for (const k of gone) { const id = k.slice(0, k.lastIndexOf('|')); lost.set(id, (lost.get(id) || 0) + 1); }
  const counts = q.stats?.state_counts ? { ...q.stats.state_counts } : null;
  for (const c of arr(q.inventory)) {
    if (!lost.has(c.id)) continue;
    // the summary reads the difference between these counts and the listed advisories as "hidden by the severity filter"
    if (c.vulnerabilities_count != null) c.vulnerabilities_count = Math.max(0, c.vulnerabilities_count - lost.get(c.id));
    const state = infected.has(c.id) ? 'infected' : vulnerable.has(c.id) ? 'vulnerable' : 'safe';
    if (counts && c.state !== state) {
      if (counts[c.state] > 0) counts[c.state]--;
      counts[state] = (counts[state] || 0) + 1;
    }
    c.state = state;
  }
  if (counts) q.stats.state_counts = counts;
  dropIgnoredFixes(q.inventory, gone);
}

// A failed check whose findings are ALL ignored is neither passed nor failed but `ignored`. It stays in the evaluated total, so ignoring never
// raises the pass rate. A check with findings that are not listed (per-check cap, --min-severity) stays failed.
function ignoreChecks(t, q, payload) {
  const perCheck = (list) => arr(list).reduce((m, f) => m.set(f.check, (m.get(f.check) || 0) + 1), new Map());
  const all = perCheck(payload.findings), left = perCheck(q.findings);
  const gone = new Set(arr(q.checks).filter((k) => {
    const n = all.get(k.check) || 0;
    return k.status === 'fail' && n > 0 && !left.has(k.check) && !k.suppressed && n >= (k.findings || 0);
  }).map((k) => k.check));
  if (!gone.size) return;
  for (const k of arr(payload.checks)) if (gone.has(k.check)) IGNORED.set(k, null);
  const mark = (list) => arr(list).map((k) => (gone.has(k.check) ? { ...k, status: 'ignored' } : k));
  q.checks = mark(q.checks);
  q.coverage = { ...q.coverage, ...buildCoverage(q.checks, q.coverage?.notes), status: q.coverage?.status };
  q.compliance_posture = buildCompliancePosture(q.checks);
  t.policy.checks = mark(t.policy.checks);
  t.stats_extra = { ...t.stats_extra, coverage: q.coverage, compliance_posture: q.compliance_posture };
}

// The module's own `compliance_summary` over what is left, counted over the same lists the module counts it over. Its disclaimer is kept.
function recountCompliance(q, family) {
  if (family === 'sast') {
    const old = q.meta?.compliance_summary;
    if (!old) return null;
    q.meta.compliance_summary = { ...complianceSummaryForVerified(q.results, old.scope?.verification_ran ?? true), disclaimer: old.disclaimer };
    return q.meta.compliance_summary;
  }
  const old = q.compliance_summary;
  if (!old) return null;
  const list = family === 'sca' ? [...arr(q.vulnerabilities), ...arr(q.secrets?.findings)]
    : family === 'easm' || family === 'appscan' || family === 'mcp' ? [...arr(q.vulnerabilities), ...arr(q.misconfigurations), ...arr(q.secrets)]
    : arr(q.findings);
  q.compliance_summary = { ...summarizeCompliance(list.map((x) => x.compliance)), ...(old.disclaimer ? { disclaimer: old.disclaimer } : {}) };
  return q.compliance_summary;
}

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
  dropIgnoredFixes(q.inventory, ignoredAdvisories(q, t));
}

/**
 * Replaces `t.compliance_summary` and `t.executive_summary` with ones that leave the ignored findings out. Either one stays the
 * scanner's own when it cannot be rebuilt.
 * @param {(payload:object) => object[]} translate  the findings of a payload, in the order of `t.findings`
 */
export function rebuildWithoutIgnored(t, payload, family, translate) {
  const old = t.executive_summary;
  const count = t.findings.filter((f) => f.is_ignored).length;
  if (!count || (old == null && t.compliance_summary == null)) return;
  let q;
  try {
    q = payloadWithoutIgnored(t, payload, translate);
    if (family === 'sca') scaAdjust(q, t);
    else if (family === 'easm') easmAdjust(q, t);
    else if (CHECK_FAMILIES.has(family)) ignoreChecks(t, q, payload);
    // before the summary: the vm / k8s and EASM summaries read the figures from the payload
    const compliance = recountCompliance(q, family);
    if (compliance && t.compliance_summary != null) t.compliance_summary = compliance;
  } catch (e) {
    console.warn(`[canonical] ignored findings not left out of the compliance summary: ${e.message}`);
    return;
  }
  if (old == null) return;
  try {
    let next;
    if (family === 'sca') next = scaSummary(q);
    else if (family === 'sast') next = buildSastExecutiveSummary(q.results, q.meta);
    else if (family === 'cloud') next = cloudSummary(q);
    else if (family === 'easm') next = easmSummary(q);
    else if (family === 'appscan' || family === 'mcp') next = appSummary(q);
    else next = postureSummary(q);
    if (old.cover) next.cover = old.cover;   // the same report: same title page and id
    const note = `${count} ignored finding(s) are left out of this summary; the report still lists them, marked as ignored.`;
    if (Array.isArray(next.notes)) next.notes.push(note);
    else if (Array.isArray(next.paragraphs)) next.paragraphs.push(note);
    t.executive_summary = next;
  } catch (e) {
    console.warn(`[canonical] executive summary not rebuilt: ${e.message}`);
  }
}

// A tagged copy of the payload, and the ignoring reason of each of its entries that was translated into ignored findings only.
function locate(t, payload, translate) {
  const tagged = tag(JSON.parse(JSON.stringify(payload)));
  const goneRefs = new Map(), keptRefs = new Set(), goneKeys = new Map();
  translate(tagged).forEach((f, i) => {
    const d = f.details || {};
    const { is_ignored: ignored, ignoring_reason: reason = null } = t.findings[i];
    if (d._ref) { if (ignored) goneRefs.set(d._ref, reason); else keptRefs.add(d._ref); }
    if (ignored && d.id && d.affected_dependency) goneKeys.set(advisoryKey(d.affected_dependency, d.affected_dependency_version, d.id), reason);
  });
  const reasonOf = (x) => {
    for (const ref of [x._ref, x.vuln?._ref]) if (goneRefs.has(ref) && !keptRefs.has(ref)) return goneRefs.get(ref);
    return x.component?.advisory != null ? goneKeys.get(advisoryKey(x.component.name, x.component.version, x.component.advisory)) : undefined;
  };
  return { tagged, reasonOf };
}

// A copy of the payload without the entries the ignored findings were translated from.
function payloadWithoutIgnored(t, payload, translate) {
  const { tagged, reasonOf } = locate(t, payload, translate);
  return prune(tagged, (x) => reasonOf(x) !== undefined);
}

/** Records in ./marks.js the ignored entries of `payload` itself. `payload` is not modified. */
export function recordIgnored(t, payload, family, translate) {
  try {
    const { tagged, reasonOf } = locate(t, payload, translate);
    const walk = (original, copy) => {
      if (!original || !copy || typeof copy !== 'object') return;
      const reason = isObj(copy) ? reasonOf(copy) : undefined;
      if (reason !== undefined) IGNORED.set(original, reason);
      for (const k of Object.keys(copy)) if (k !== '_ref') walk(original[k], copy[k]);
    };
    walk(payload, tagged);
    if (family !== 'sca') return;
    const licenses = new Map(t.findings.filter((f) => f.is_ignored && f.type === TYPES.LICENSE).map((f) => [f.affected_component_id, f.ignoring_reason ?? null]));
    for (const c of arr(payload.inventory)) {
      const id = c.id ?? `${c.name}@${c.version}`;
      if (licenses.has(id)) IGNORED_LICENSE.set(c, licenses.get(id));
    }
  } catch (e) {
    console.warn(`[canonical] ignored findings not marked for the scanner's own output: ${e.message}`);
  }
}
