// easm/lib/report_output.js
//
// Everything ubel-url (index.js) and ubel-domain (domain.js) do identically
// once they each have a reportPayload in hand — severity filtering/gating
// and writing the JSON+HTML report pair to disk — lives here once instead
// of being copy-pasted between the two entry points. `reportType`/`cliLabel`
// parameters are what let them share this without colliding on each
// other's report folder, latest-pointer filenames, or console prefix.

import { ignoredTag } from "../../canonical/marks.js";
import fs from "fs";
import path from "path";
import { generateHtmlReport } from "./html_report.js";
import { reportTimestamp, reportFileName, historyZipPath, updateLatestReportZip, atomicWriteFile, assetFor, generateReportId, targetsSubject } from "../../sca/report_naming.js";
import { getGitMetadata } from "../../sca/git_info.js";
import { getOSMetadata } from "../../sca/os_metadata.js";
import { extractCveIds, loadPreviousReport } from "../../sca/engine.js";
import { computeEasmDiffs } from "./diffs.js";

import { writeCanonical, writeBundle } from "../../canonical/index.js";
import { TYPES } from "../../canonical/common.js";

// what the last report of this process ignored (canonical/index.js writeCanonical): the exit code leaves it out too
let verdict = null;
export const SEVERITY_RANK = { infection: -1, critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
export const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low", "unknown"]);

export function vulnSeverityKey(v) {
  return v.is_infection ? "infection" : (v.severity || "unknown").toLowerCase();
}

// "<count>:<severity>" is the same baseline-tolerant gate shape as
// ubel-cloud's --fail-on (see cloud/index.js's own parseFailOn) — that copy
// stays separate deliberately, to avoid a cross-module dependency between
// cloud/ and easm/; within easm/ itself, ubel-url and ubel-domain sharing
// this one copy is the same logic either way, so there's no equivalent
// reason to duplicate it a third time here.
export function parseFailOn(value) {
  if (value === "none") return { mode: "none" };
  if (value.includes(":")) {
    const [countStr, severity] = value.split(":");
    const count = Number(countStr);
    if (!Number.isInteger(count) || count < 0 || !VALID_SEVERITIES.has(severity)) return null;
    return { mode: "threshold", count, severity };
  }
  if (!VALID_SEVERITIES.has(value)) return null;
  return { mode: "severity", severity: value };
}

/** Applies --min-severity: component inventory and per-component counts
 *  are left untouched (they always reflect the full scan) — only the
 *  Vulnerabilities list itself is filtered. */
export function filterByMinSeverity(vulnerabilities, minSeverity) {
  const minRank = SEVERITY_RANK[minSeverity];
  return vulnerabilities.filter((v) => (SEVERITY_RANK[vulnSeverityKey(v)] ?? 4) <= minRank);
}

// ── KEV / EPSS gate ─────────────────────────────────────────────────────────
// Exploit-intelligence rules, mirroring the SCA policy defaults: fail on any
// CISA KEV entry and on any EPSS score at or above the threshold, whatever the
// severity. A null is_kev / epss_score means "unknown" (feed down, or no score
// exists) and can never trip the gate. `--fail-on none` disables these too.
export const DEFAULT_EPSS_THRESHOLD = 0.1;

/** Parses --epss-threshold: a fraction in (0, 1] ("0.1"), a percentage ("10%"), or "none". Returns undefined if invalid. */
export function parseEpssThresholdArg(raw) {
  if (raw === "none") return "none";
  const m = /^(\d*\.?\d+)(%?)$/.exec(raw);
  if (!m) return undefined;
  const n = m[2] ? parseFloat(m[1]) / 100 : parseFloat(m[1]);
  return (n > 0 && n <= 1) ? n : undefined;
}

/** @returns {object[]} the vulnerabilities that trip the KEV/EPSS gate */
export function intelGateHits(vulnerabilities, { blockKev = true, epssThreshold = DEFAULT_EPSS_THRESHOLD } = {}) {
  const t = typeof epssThreshold === "number" ? epssThreshold : null;
  return vulnerabilities.filter(v =>
    (blockKev !== false && v.is_kev === true) ||
    (t !== null && typeof v.epss_score === "number" && v.epss_score >= t)
  );
}

/** Normalises misconfiguration findings to the {severity} shape the --fail-on
 *  severity/threshold logic reads. Misconfigurations are never infections and
 *  carry no KEV/EPSS data, so they only ever count toward the severity gate. */
function misconfigGateItems(findings) {
  return (Array.isArray(findings) ? findings : []).map((f) => ({ severity: f?.severity }));
}

/**
 * @param {object[]} vulnerabilities
 * @param {object} failOn  resolved parseFailOn() result
 * @param {{blockKev?: boolean, epssThreshold?: number|string, misconfigurations?: object[]}} intel
 *        `misconfigurations` is the raw findings array from scanMisconfigurations();
 *        its findings count toward --fail-on exactly like vulnerabilities do.
 * @returns {number} process exit code (0 or 2) for a resolved --fail-on gate plus the KEV/EPSS gate
 */
export function failOnExitCode(vulnerabilities, failOn, intel = {}) {
  if (failOn.mode === "none") return 0;
  if (verdict?.fresh) {
    // keys whose every finding in the report is ignored
    const gone = (key) => {
      const kept = new Set(verdict.remaining.map(key));
      return new Set(verdict.ignored.map(key).filter((k) => k && !kept.has(k)));
    };
    const advisory = (v) => `${v?.id}|${v?.affected_dependency}|${v?.affected_dependency_version}`;
    const advisories = gone((f) => (f.type === TYPES.SC_VULN || f.type === TYPES.SC_INFECTION ? advisory(f.details) : null));
    const rules = gone((f) => (f.type === TYPES.MISCONFIG ? f.rule_id : null));
    vulnerabilities = vulnerabilities.filter((v) => !advisories.has(advisory(v)));
    intel = { ...intel, misconfigurations: (Array.isArray(intel.misconfigurations) ? intel.misconfigurations : []).filter((m) => !rules.has(m?.id)) };
  }
  if (intelGateHits(vulnerabilities, intel).length > 0) return 2;
  const gated = [...vulnerabilities, ...misconfigGateItems(intel.misconfigurations)];
  const failRank = SEVERITY_RANK[failOn.severity];
  const matchCount = gated.filter((v) => (SEVERITY_RANK[vulnSeverityKey(v)] ?? 4) <= failRank).length;
  if (failOn.mode === "threshold") return matchCount > failOn.count ? 2 : 0;
  return matchCount > 0 ? 2 : 0;
}


/**
 * Host/runtime provenance for the report, mirroring the SAST module's
 * collectMetadata() (see sast/main.js) so an EASM report carries the same
 * "what machine produced this, from what checkout" trail every other UBEL
 * report does. Both lookups are best-effort and non-fatal: a scan run from
 * outside a git repo, or on a platform os_metadata can't introspect, still
 * produces a complete report — it just omits those blocks.
 *
 * @param {{workingDir?: string}} opts
 */
export async function collectScanMetadata(opts = {}) {
  let gitMetadata = {};
  let osMetadata = {};
  try { gitMetadata = getGitMetadata(); } catch { /* non-fatal */ }
  try { osMetadata = await getOSMetadata(); } catch { /* non-fatal */ }
  return {
    platform: process.platform,
    arch: process.arch,
    runtime_version: process.version.replace(/^v/, ""),
    workingDir: opts.workingDir ? path.resolve(opts.workingDir) : process.cwd(),
    gitMetadata,
    osMetadata,
  };
}

/**
 * Writes the scan's reports, following the same flow the SAST/malware
 * scanners use (see writeAnalyzeReports in sast/main.js):
 *
 *   - the timestamped per-run copies are bundled into ONE .zip under
 *     $HOME/.ubel/history/<asset_id>/
 *     rather than written out as loose files, to keep file count and
 *     storage down as runs accumulate
 *   - the always-current "latest" copies under .ubel/reports/ stay as
 *     plain, unzipped files, so anything watching them (a CI step, a
 *     dashboard, a browser tab on latest.<mode>.html) needs no unpacking step
 *   - each piece only makes it into the bundle if it generated
 *     successfully; a failed HTML render warns and still leaves a complete
 *     JSON report behind rather than losing the whole run
 *
 * JSON and HTML are the only formats here — no SBOM, no SARIF (see
 * ../README.md for why neither applies to a remote-fingerprint scan).
 *
 * @param {object} reportPayload
 * @param {{workingDir?: string}} opts
 * @param {{reportType: string, cliLabel: string}} labels  e.g.
 *   {reportType: "easm-url", cliLabel: "[ubel-url]"} or
 *   {reportType: "easm-domain", cliLabel: "[ubel-domain]"}. The mode is
 *   reportType without its "easm-" prefix ("easm-full" -> "easm"), so these
 *   write to $HOME/.ubel/history/<asset_id>/<timestamp>.url.zip and
 *   <project>/.ubel/reports/latest.url.* (and domain, host, easm for the
 *   other entry points).
 */
export async function writeEasmReports(reportPayload, opts, { reportType, cliLabel }) {
  // Every hyphen, not just the first, so a future label with two hyphens
  // can't leave one behind in a file or folder name.
  reportType = reportType.replace(/-/g, "_");
  const ts       = reportTimestamp();

  const workingDir = opts.workingDir ? path.resolve(opts.workingDir) : process.cwd();

  const latestDir = path.join(workingDir, ".ubel", "reports");
  fs.mkdirSync(latestDir, { recursive: true });

  // Tag = the CLI's own mode: url | domain | host | easm
  // ("easm_url" -> "url", "easm_full" -> "easm"). It names the history folder
  // and the files: $HOME/.ubel/history/<asset_id>/<timestamp>.<tag>.zip,
  // latest.<tag>.<ext>, and report.<tag>.<ext> inside the zip.
  const tag     = reportType === "easm_full" ? "easm" : reportType.replace(/^easm_/, "");
  const asset   = assetFor(tag, path.join(workingDir, ".ubel"), undefined, { subject: targetsSubject(opts.domains ?? opts.targets ?? opts.hosts) });
  const zipPath = historyZipPath(ts, tag, asset.asset_id);

  // Identity goes into the report itself (JSON + HTML) — on a copy, so the
  // caller's payload object is left as it was.
  const report_id = generateReportId(tag, asset.asset_id);
  reportPayload = {
    ...reportPayload,
    report_id,
    asset_id:     asset.asset_id,
    asset_name:   asset.asset_name,
    asset_type:   asset.asset_type,
    machine_id:   asset.machine_id,
  };
  // The executive summary was built before the asset was known, so its cover is
  // given the same report id (JSON, HTML and the summary must all agree).
  if (reportPayload.executive_summary?.cover) {
    reportPayload.executive_summary = {
      ...reportPayload.executive_summary,
      cover: { ...reportPayload.executive_summary.cover, report_id },
    };
  }

  // Diffs vs the previous report of this asset (newest earlier <ts>.<tag>.zip in the
  // same history folder): the "Diffs" tab, and `diffs` in the JSON. Built from the
  // finished payload, so JSON and HTML agree.
  reportPayload.diffs = await computeEasmDiffs(reportPayload, zipPath, tag);


  // latest.<tag>.{json,html}: written by writeCanonical below (the canonical report)
  const latestJson = path.join(latestDir, reportFileName("latest", tag, "json"));
  const latestHtml = path.join(latestDir, reportFileName("latest", tag, "html"));

  const bundleEntries = [];

  // The module's own JSON / HTML are not written: the canonical JSON + HTML below are the report (latest.<tag>.* and the zip's report.<tag>.*).
  // fail_on: the run's --fail-on (parsed), which the payload does not record: the canonical report evaluates the misconfigurations and secrets against it
  const canonical = await writeCanonical({ payload: reportPayload, tag, cli: String(cliLabel).replace(/[\[\]\s]/g, ""), cwd: workingDir, latestDir, fail_on: opts?.failOn, atomicWrite: atomicWriteFile, previous: await loadPreviousReport(zipPath, tag) });
  bundleEntries.push(...canonical);
  verdict = canonical.verdict;
  await writeBundle({ zipPath, entries: bundleEntries, atomicWrite: atomicWriteFile, cli: String(cliLabel).replace(/[\[\]\s]/g, "") });
  updateLatestReportZip(zipPath, tag);

  console.log(`\n${cliLabel} Timestamped bundle : ${zipPath}`);
  console.log(`${cliLabel} Latest reports     : ${latestDir}`);
  console.log(`${cliLabel}   - JSON : ${latestJson}`);
  console.log(`${cliLabel}   - HTML : ${latestHtml}`);
  console.log("");

  return { zipPath, latestJson, latestHtml };
}

export function printScanSummary(reportPayload, headerLabel) {
  const s = reportPayload.stats;
  const res = s.resolution || { total: 0, resolved: 0, dead: 0 };
  console.log(`\n=== ${headerLabel} ===`);
  console.log(`Targets: ${reportPayload.targets.length}  Components: ${s.component_count}  Vulnerabilities: ${s.total_vulnerabilities}`);
  console.log(`  resolved: ${res.resolved}  dead (no DNS): ${res.dead}`);
  const sec = s.secrets || { total: 0 };
  if (sec.total) {
    console.log(`  exposed secrets in client-side JS: ${sec.total} across ${sec.affected_urls || 0} URL(s)`);
  }
  console.log(
    `  infections: ${s.infections}  critical: ${s.severity.critical}  high: ${s.severity.high}  ` +
    `medium: ${s.severity.medium}  low: ${s.severity.low}  unknown: ${s.severity.unknown}`
  );
  // Web misconfigurations count toward --fail-on exactly like vulnerabilities (see
  // failOnExitCode), so they are summarised here too — otherwise a run that fails the
  // gate on a misconfiguration prints all-zero columns. Counted per occurrence (one
  // per host/URL a rule fired on), the same unit the gate counts.
  const mc = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  let mcTotal = 0;
  for (const g of (reportPayload.misconfigurations || [])) {
    for (const o of (g.occurrences || [])) {
      const k = String(o.severity || "unknown").toLowerCase();
      mc[k in mc ? k : "unknown"]++;
      mcTotal++;
    }
  }
  console.log(
    `  misconfigurations: ${mcTotal}  critical: ${mc.critical}  high: ${mc.high}  ` +
    `medium: ${mc.medium}  low: ${mc.low}  unknown: ${mc.unknown}`
  );
  // KEV / EPSS — "unknown" (never 0) when a feed was down, so a clean-looking
  // count can't be mistaken for "checked and none found".
  const ti   = reportPayload.threat_intel || {};
  const opts = reportPayload.scan_options || {};
  const vulns = reportPayload.vulnerabilities;
  const epssT = typeof opts.epss_threshold === "number" ? opts.epss_threshold : null;
  const kevCount    = vulns.filter(v => v.is_kev === true).length;
  const nonKevCount = vulns.filter(v => v.is_kev === false).length;
  const kevUnknown  = vulns.filter(v => v.is_kev !== true && v.is_kev !== false).length;
  const kevText  = ti.kev?.status === "unavailable" ? "unknown" : String(kevCount);
  const nonKevText = ti.kev?.status === "unavailable" ? "unknown" : String(nonKevCount);
  const epssText = epssT === null ? "off"
    : (ti.epss?.status === "unavailable" ? "unknown"
       : String(vulns.filter(v => typeof v.epss_score === "number" && v.epss_score >= epssT).length));
  console.log(`  known-exploited (KEV): ${kevText}  non-KEV: ${nonKevText}` + (kevUnknown && ti.kev?.status !== "unavailable" ? `  KEV-unknown: ${kevUnknown}` : "") + `  EPSS >= ${epssT === null ? "n/a" : parseFloat((epssT * 100).toFixed(2)) + "%"}: ${epssText}`);
  for (const w of (ti.warnings || [])) console.log(`  [!] ${w}`);
  console.log("");
  for (const v of reportPayload.vulnerabilities) {
    const item = reportPayload.inventory.find(i => i.id === v.affected_package_id);
    const label = item ? `${item.name}@${item.version || "unknown"}` : v.affected_package_id;
    // GHSA-/OSV-style ids hide the CVE; surface it (from aliases) next to the id.
    const cves = extractCveIds(v).filter(c => c !== String(v.id).toUpperCase());
    const cveTag = cves.length ? `  [${cves.join(", ")}]` : "";
    const kevTag = v.is_kev === true ? "  KEV" : "";
    console.log(`[${v.is_infection ? "INFECTION" : v.severity.toUpperCase()}] ${v.id}${cveTag}${kevTag}  (${label})${ignoredTag(v)}`);
    for (const fix of (v.fixes || [])) console.log(`  fix: ${fix}`);
  }
  console.log("");
}