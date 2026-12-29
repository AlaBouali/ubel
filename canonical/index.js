'use strict';
// canonical/index.js — translation layer: original module payload → canonical report (schema: SCHEMA_VERSION in ./common.js).
//
//   import { toCanonical, writeCanonical } from './canonical/index.js';
//   const canon = toCanonical(originalPayload, { cwd, cli: 'ubel-vm', live: true, fail_on });
//
// The original payload is never modified. It is an in-memory intermediate only: the canonical JSON and HTML are the only report files
// a scanner writes (latest.<tag>.{json,html} and report.<tag>.{json,html} inside the history zip).
// Adapters live in ./adapters (one per payload family); see each file's header for the field mapping.
import fs from 'node:fs';
import path from 'node:path';
import { SCHEMA_VERSION, buildMetadata, buildStats, isBlocked, isObj, makeRel, normalizeReport, L, plainDeep } from './common.js';
import { localize } from './i18n.js';
import * as sca from './adapters/sca.js';
import * as sast from './adapters/sast.js';
import * as cloud from './adapters/cloud.js';
import * as posture from './adapters/posture.js';
import * as appscan from './adapters/appscan.js';
import * as mcp from './adapters/mcp.js';
import * as easm from './adapters/easm.js';
import * as runtime from './adapters/runtime.js';
import * as identity from './adapters/identity.js';
import { restore as restoreAppscan } from './adapters/appscan.js';
import { restore as restoreMcp } from './adapters/mcp.js';
import { buildZip } from '../sca/zip_writer.js';
import { reportToConsole, fetchIgnored } from '../integrations/minerva/index.js';
import { applyIgnored, rebuildWithoutIgnored, recordIgnored } from './ignored.js';

export { SCHEMA_VERSION };
const ADAPTERS = { sca, sast, cloud, posture, runtime, identity, appscan, mcp, easm };

export function detectFamily(p) {
  if (!isObj(p)) return null;
  if (isObj(p.scan_info) && isObj(p.tool_info)) return 'sca';
  if (isObj(p.meta) && Array.isArray(p.results)) return 'sast';
  if (Array.isArray(p.apps) && typeof p.schema === 'string') return p.apps.some((a) => a && a.platform === 'mcp') ? 'mcp' : 'appscan';   // MCP servers are not apps: own family, own inventory
  if (isObj(p.profile) && Array.isArray(p.checks)) return p.profile.key === 'runtime' ? 'runtime' : (p.profile.key === 'ad' || p.profile.key === 'eid') ? 'identity' : 'posture';   // ubel-ad / ubel-eid share the vm payload
  if (Array.isArray(p.providers) && Array.isArray(p.findings)) return 'cloud';
  if (Array.isArray(p.scope) && Array.isArray(p.inventory) && ('assets' in p || 'targets' in p)) return 'easm';
  return null;
}

/**
 * @param {object} payload   the module's original JSON payload
 * @param {object} [opts]
 * @param {string} [opts.cwd]      scanned directory; every filesystem path is made relative to it
 * @param {string} [opts.cli]      CLI that produced the report (e.g. "ubel-vm")
 * @param {string} [opts.called_via]
 * @param {boolean} [opts.live]    true when called by the scanner itself: unknown environment fields fall back to this process
 * @param {string} [opts.fail_on]  --fail-on of the run, for modules whose payload does not record it (cloud, vm, k8s)
 * @param {Map} [opts.sequences]   component id (purl) → dependency sequences, for SCA payloads whose inventory no longer carries them
 * @param {string} [opts.family]   force an adapter instead of auto-detecting
 * @param {Map<string,string>} [opts.ignored]  finding_id → reason: the ignored findings, left out of the policy (./ignored.js)
 * @param {{file?:string, report:object}} [opts.previous]  the previous report of the same asset, as the module's loadPreviousReport() returns it.
 *        When given, `diffs.canonical` compares EVERY finding of this report (observations and false positives included) with it by finding_id.
 */
export function toCanonical(payload, opts = {}) {
  const family = opts.family || detectFamily(payload);
  if (!family || !ADAPTERS[family]) throw new Error('canonical: unrecognised report format (cannot pick an adapter)');
  // Every family goes through the same normalization (common.js normalizeReport, contract in ./SCHEMA.md): unique and stable finding ids,
  // every finding tied to an inventory entry, one state / confidence / policy vocabulary, one scope and policy shape.
  const raw = ADAPTERS[family].translate(payload, opts, { buildMetadata });
  const t = normalizeReport(raw, { fail_on: opts.fail_on, scan_info: raw.metadata?.scan_info });
  const findings = t.findings;
  const inventory = t.inventory;
  // also when the payload already marks them (the SCA engine does, before its own policy) and no list is given here
  if (opts.ignored?.size || findings.some((f) => f.is_ignored)) {
    const applied = applyIgnored(t, payload, family, opts.ignored ?? new Map());
    opts.onIgnored?.(applied);
    const translate = (p) => normalizeReport(ADAPTERS[family].translate(p, opts, { buildMetadata }), { fail_on: opts.fail_on, scan_info: raw.metadata?.scan_info }).findings;
    if (opts.ignored?.size) recordIgnored(t, payload, family, translate);
    rebuildWithoutIgnored(t, payload, family, translate);
  }
  t.metadata.scan_info.is_blocked = isBlocked(t.policy, findings);
  // scan_family: which translator produced the report (sca · sast · cloud · posture (vm / k8s) · runtime · identity (ad / eid) · easm · appscan · mcp), next to scan_type (the tool)
  const si = {};
  for (const [k, v] of Object.entries(t.metadata.scan_info)) { si[k] = v; if (k === 'scan_type') si.scan_family = family; }
  t.metadata.scan_info = si;
  const stats = buildStats(findings, inventory, t.stats_extra?.source ?? null);
  for (const [k, v] of Object.entries(t.stats_extra || {})) if (k !== 'source' && v != null) stats[k] = v;   // module-specific blocks only: diffs and threat_intel are root keys

  const R = makeRel(opts.cwd);
  const canon = {
    schema: SCHEMA_VERSION,
    metadata: t.metadata,
    policy: R.deep(t.policy),
    findings,
    inventory,
    stats,
    diffs: t.diffs ?? null,                 // the comparison with the previous scan (was stats.diffs)
    threat_intel: t.threat_intel ?? null,   // CISA KEV / FIRST EPSS feed status (was stats.threat_intel); null for scanners without advisories
    compliance_summary: t.compliance_summary ?? null,
    executive_summary: t.executive_summary == null ? null : R.deep(t.executive_summary),
    scopes: t.scopes,
  };
  localize(canon);   // fixed English text that a registered language (./i18n.js) translates becomes a language object; no language registered: nothing changes
  if (opts.previous) canon.diffs = withFindingDiffs(canon.diffs, opts.previous, canon, opts);
  return canon;
}

export const isCanonicalReport = (p) => isObj(p) && typeof p.schema === 'string' && Array.isArray(p.findings) && Array.isArray(p.inventory) && isObj(p.metadata);

/**
 * A previous report read back from a history zip, as the module's OWN payload shape (what its native diff logic compares against).
 * Zips hold the canonical report only, so a canonical report is translated back where an adapter can do it (ubel-mobile / binary /
 * package / mcp-client / mcp-server); a report written before (native payload) is returned as it is; anything else yields null.
 */
export function restoreNative(report) {
  if (!isObj(report)) return null;
  if (!isCanonicalReport(report)) return report;
  try {
    const fam = report.metadata?.scan_info?.scan_family;
    // the module's own shape holds plain text: every language object goes back to its `en` text first
    if (fam === 'mcp') return restoreMcp(plainDeep(report));
    if (fam === 'appscan') return restoreAppscan(plainDeep(report));
  } catch { /* fall through: no native baseline */ }
  return null;
}

/** `{file, report}` as loaded from a zip, with `report` in the module's own shape (see restoreNative); null when that is not possible. */
export function nativeBaseline(prev) {
  if (!prev || !isObj(prev.report)) return null;
  const report = restoreNative(prev.report);
  return report ? { ...prev, report } : null;
}

// One row of a finding diff: enough for a dashboard to list, search and link the finding (finding_id is the key it triages on).
const diffEntry = (f) => ({
  finding_id: f.finding_id,
  rule_id: f.rule_id ?? null,
  title: L(f.title),   // a language object ({ en: … }); a report written earlier holds a plain string
  severity: f.severity ?? 'unknown',
  type: f.type ?? null,
  status: f.status ?? null,
  observation: !!(f.observation || (f.details && f.details.observation === true)),
  affected_component_id: f.affected_component_id ?? null,
  affected_component_name: f.affected_component_name ?? null,
  affected_component_type: f.affected_component_type ?? null,
});

const SEV_KEYS = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const sevOf = (e) => (e.type === 'sc_infection' || e.type === 'infection') ? 'infection' : (SEV_KEYS.includes(e.severity) ? e.severity : (e.severity === 'none' || e.severity === 'informational') ? 'info' : e.severity === 'moderate' ? 'medium' : 'unknown');

/**
 * Compares two lists of canonical findings by finding_id (SCHEMA.md, "Following a finding across scans"): in both = existing, only in the newer =
 * new, only in the older = fixed. Nothing is left out (no observation, no false positive, no severity), so new + existing is always exactly the
 * number of findings in `after`, which is the number the Findings tab shows.
 */
export function findingDiffs(before, after) {
  const B = (Array.isArray(before) ? before : []).filter(Boolean), A = (Array.isArray(after) ? after : []).filter(Boolean);
  const inBefore = new Set(B.map((f) => f.finding_id)), inAfter = new Set(A.map((f) => f.finding_id));
  const out = { new: [], existing: [], fixed: [] };
  for (const f of A) (inBefore.has(f.finding_id) ? out.existing : out.new).push(diffEntry(f));
  for (const f of B) if (!inAfter.has(f.finding_id)) out.fixed.push(diffEntry(f));
  const by_severity = {};
  const obs = { new: 0, existing: 0, fixed: 0 };
  for (const k of ['new', 'existing', 'fixed']) {
    for (const e of out[k]) {
      const s = sevOf(e);
      (by_severity[s] = by_severity[s] || { new: 0, existing: 0, fixed: 0 })[k]++;
      if (e.observation) obs[k]++;
    }
  }
  for (const s of SEV_KEYS) by_severity[s] = by_severity[s] || { new: 0, existing: 0, fixed: 0 };
  return {
    basis: 'finding_id',
    counts: { total: A.length, new: out.new.length, existing: out.existing.length, fixed: out.fixed.length, observations: obs, by_severity },
    ...out,
  };
}

/** `diffs` with `diffs.canonical` added: the finding-level comparison with the previous report. The module's own diff block (compliance, scopes …) is kept as it is. */
function withFindingDiffs(own, previous, canon, opts) {
  try {
    const rep = isObj(previous) ? previous.report : null;
    if (!isObj(rep)) return own;
    const prev = isCanonicalReport(rep) ? rep : toCanonical(rep, { cwd: opts.cwd, cli: opts.cli, live: opts.live, fail_on: opts.fail_on, called_via: opts.called_via });
    const psi = prev.metadata?.scan_info || {};
    const base = isObj(own) ? own : {};
    return {
      ...base,
      enabled: true,
      previous: base.previous || { report_id: psi.report_id ?? null, generated_at: psi.generated_at ?? null, bundle: previous.file ?? null },
      canonical: { ...findingDiffs(prev.findings, canon.findings), previous: { report_id: psi.report_id ?? null, generated_at: psi.generated_at ?? null, bundle: previous.file ?? null } },
    };
  } catch (e) {
    console.warn(`[canonical] finding diff failed: ${e.message}`);
    return own;
  }
}

/**
 * The Findings tab holds findings AND observations (behaviour, exposure, coverage …); the module's own diff compares only the findings. This compares the
 * observations of the previous report with this one (same finding_id = the same thing observed), so the Diffs tab can cover everything the Findings tab lists.
 * @returns {{new:object[], unchanged:object[], removed:object[]}|null}
 */
export function observationDiffs(previousPayload, payload, opts = {}) {
  try {
    const obs = (p) => (isCanonicalReport(p) ? p : toCanonical(p, opts)).findings.filter((f) => f.details && f.details.observation === true)
      .map((f) => ({ finding_id: f.finding_id, rule: f.rule_id, title: L(f.title), severity: f.severity, type: f.type }));
    const before = new Map(obs(previousPayload).map((e) => [e.finding_id, e])), after = new Map(obs(payload).map((e) => [e.finding_id, e]));
    return {
      new: [...after].filter(([k]) => !before.has(k)).map(([, e]) => e),
      unchanged: [...after].filter(([k]) => before.has(k)).map(([, e]) => e),
      removed: [...before].filter(([k]) => !after.has(k)).map(([, e]) => e),
    };
  } catch { return null; }
}

export function canonicalFileName(base) { return String(base).replace(/\.json$/, '') + '.json'; }

/**
 * Translate + render + write latest.<tag>.{json,html}; returns the bundle entries to add to the history zip.
 * Never throws: a canonical failure must not fail the scan (same contract as the other report blocks).
 */
export async function writeCanonical({ payload, tag, cli, cwd, latestDir, fail_on, atomicWrite, withHtml = true, log = console.log, sequences, previous }) {
  const entries = [];
  try {
    const opts = { cwd, cli, live: true, fail_on, sequences, previous };
    let canon = toCanonical(payload, opts);
    // final step: the ignored findings are fetched by the final finding ids, then the report is built again with the policy re-evaluated
    const ignored = await fetchIgnored(canon.metadata.scan_info.report_id);
    let applied = null;
    if (ignored.size) canon = toCanonical(payload, { ...opts, ignored, onIgnored: (r) => { applied = r; } });
    // for the scanner's exit code: what was ignored, what is left, and the policy's verdict without the ignored findings
    if (applied) {
      entries.verdict = {
        ...applied, allowed: canon.policy.decision.allowed, reason: canon.policy.decision.reason,
        remaining: canon.findings.filter((f) => !f.is_ignored), ignored: canon.findings.filter((f) => f.is_ignored),
      };
    }
    const onList = canon.findings.filter((f) => f.is_ignored).length;
    if (onList) log(`[${cli}] Ignored findings : ${onList} (on the ignore list)`);
    const json = JSON.stringify(canon);
    const write = atomicWrite || ((f, d) => fs.writeFileSync(f, d));
    const jp = path.join(latestDir, `latest.${tag}.json`);
    write(jp, json);
    entries.push({ name: `report.${tag}.json`, data: json });
    log(`[${cli}] Canonical JSON : ${jp}`);
    if (withHtml) {
      const { generateCanonicalHtml } = await import('./html.js');
      const html = await generateCanonicalHtml(canon, { family: detectFamily(payload) });
      const hp = path.join(latestDir, `latest.${tag}.html`);
      write(hp, html);
      entries.push({ name: `report.${tag}.html`, data: html });
      log(`[${cli}] Canonical HTML : ${hp}`);
    }
  } catch (e) {
    console.warn(`[${cli}] Canonical report failed: ${e.message}`);
  }
  return entries;
}

/**
 * The last step of every scanner's reporting: zips the bundle entries (the canonical report from writeCanonical, plus the SBOM / SARIF
 * where the scanner has them) IN MEMORY, writes the history zip, and, when `ubel-console join` has saved credentials
 * ($HOME/.ubel/console/credentials.json), sends that same in-memory zip and the report's numbers to the Minerva console
 * (integrations/minerva). No credentials: nothing is sent. The upload never fails the scan: the zip is already on disk when it starts,
 * and a console that is down or refuses is a warning.
 * @param {{zipPath:string, entries:{name:string,data:string|Buffer}[], atomicWrite:(file:string, data:Buffer)=>void, cli:string, log?:(msg:string)=>void}} o
 * @returns {Promise<Buffer>} the zip
 */
export async function writeBundle({ zipPath, entries, atomicWrite, cli, log }) {
  const zip = buildZip(entries);
  (atomicWrite || ((f, d) => fs.writeFileSync(f, d)))(zipPath, zip);
  try {
    await reportToConsole({ zip, entries, cli, ...(log ? { log } : {}) });
  } catch (e) {
    console.warn(`[${cli}] Console upload failed: ${e.message}`);
  }
  return zip;
}
