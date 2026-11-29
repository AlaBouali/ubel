#!/usr/bin/env node
'use strict';

import fs   from 'fs';
import path from 'path';

import { buildChunks }            from './src/chunker/index.js';
import { analyzeSast, analyzeMalware } from './src/analyzer/index.js';
import { STATIC_ENGINE_VERSION } from './src/static/engine.js';
import { MALWARE_RULESET_VERSION } from './src/static/rules/malware.js';
import { SastSarifBuilder }       from './sarif_report_generator.js';
import { generateSastHTMLReport } from './html_report_generator.js';
import { buildSastExecutiveSummary } from './executive_summary.js';
import { evaluateSastGate, isUnresolvedSastFinding, COVERAGE_TRIGGER_KEYS } from './sast_gate.js';
import { loadPreviousSastReport, buildSastDiffs } from './diffs.js';
import { getGitMetadata }         from '../sca/git_info.js';
import { getOSMetadata }          from '../sca/os_metadata.js';
import { TOOL_VERSION }           from '../sca/info.js';
import { buildZip }               from '../sca/zip_writer.js';
import { reportTimestamp, reportFileName, historyZipPath, updateLatestReportZip, atomicWriteFile, assetFor, generateReportId, provisionAssetAt } from '../sca/report_naming.js';
import { ensureUbelIgnoreEntries } from '../sca/ignore_files.js';
import { writeCanonical } from '../canonical/index.js';
import {
  getComplianceForSastFinding,
  getComplianceForMalwareFinding,
  getCwesForSastClass,
  getCwesForMalwareClass,
  summarizeCompliance,
} from '../sca/compliance_mappings.js';

// ─── Console-printing helpers ──────────────────────────────────────────────────
// Findings come from an LLM and any field can be missing. The HTML generator
// already treats confidence/snippet/fix as optional; the console summaries must
// too, or one sparse finding throws after the reports are written.
const upper = v => String(v ?? '?').toUpperCase();
const clip  = (v, n) => String(v ?? '').slice(0, n);

// ─── Shared CLI flag parser ────────────────────────────────────────────────────

// Flags that never take a value. Without this list, `ubel-sast --only-diff
// /path/to/project` read "/path/to/project" as the value of --only-diff, left
// the target path unset, and silently scanned the current directory instead.
const BOOLEAN_FLAGS = new Set(['no-llm', 'no-retry', 'no-verify', 'no-taint', 'include-signals', 'only-diff', 'no-pack', 'include-generated', 'skip-tests']);

function parseArgs(args) {
  const flags = {};
  let positional = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      const val = (!BOOLEAN_FLAGS.has(key) && args[i + 1] && !args[i + 1].startsWith('--')) ? args[++i] : true;
      flags[key] = val;
    } else if (!positional) {
      positional = args[i];
    }
  }
  return { flags, positional };
}

// ─── .gitignore / .dockerignore guard ──────────────────────────────────────────
// Same guard ubel-npm/pip/... apply (see sca/ignore_files.js, and the "Ubel's own
// files stay out of git and docker contexts" note in sca/main.js): make sure
// `.gitignore` and `.dockerignore` in the directory that holds `.ubel/` ignore
// `.ubel/` and `.ubelignore`, creating either file if missing. Idempotent,
// append-only, honours `!.ubelignore`, never throws, kill switch
// UBEL_NO_IGNORE_FILES=1.
//
// Done HERE, at the entry points (runAnalyzeCommand / runMalwareCommand and the
// programmatic main()), never inside the analyzers. The directory is the one
// writeAnalyzeReports()/writeMalwareReports() put `.ubel/` under: the target
// path / --working-dir / projectRoot, else the cwd. `chunk` is not covered: it
// only writes sast_chunks.json into the cwd and creates no `.ubel/`.
//
// @param {string|undefined} dir     target directory (undefined = cwd)
// @param {{notify?: boolean}} [opts] notify: one stderr line per changed file
export function ensureUbelIgnoreFiles(dir, { notify = false } = {}) {
  return ensureUbelIgnoreEntries(dir, { notify });
}

// Parses a positive/zero integer flag; exits with a clear error instead of
// letting NaN reach the pipeline (parseInt('abc') used to become NaN silently).
function intFlag(flags, name, { min = 0 } = {}) {
  if (flags[name] === undefined) return undefined;
  const n = parseInt(flags[name], 10);
  if (!Number.isFinite(n) || n < min) {
    console.error(`Error: --${name} must be an integer >= ${min} (got "${flags[name]}")`);
    process.exit(2);
  }
  return n;
}

const csvFlag = (v) => String(v).split(',').map(s => s.trim()).filter(Boolean);

// Scope / chunker / packing flags shared by `chunk`, `analyze` and `malware`.
function applyScopeFlags(flags, opts, { packing = true } = {}) {
  const maxFileSize = intFlag(flags, 'max-file-size', { min: 1 });
  if (maxFileSize !== undefined) opts.maxFileSize = maxFileSize;
  if (flags['include-folders']) opts.includeFolders = csvFlag(flags['include-folders']);
  if (flags['include-generated']) opts.includeMinified = true;
  if (flags['skip-tests']) opts.skipTests = true;
  if (packing) {
    const packSize = intFlag(flags, 'pack-size');
    if (packSize !== undefined) opts.packSize = packSize;
    if (flags['no-pack']) opts.packSize = 0;
    const packMax = intFlag(flags, 'pack-max-chunks', { min: 1 });
    if (packMax !== undefined) opts.packMaxChunks = packMax;
  }
}


// The non-secret run settings the report needs in order to say what was and
// was not checked (verification off, diff mode, chunk limits, ...). Built from
// an explicit whitelist — never spread `opts`, which carries the API key and
// endpoint.
// Compliance covers VERIFIED findings only (is_valid === true: verification confirmed a real weakness). Candidates that verification
// dismissed as false alarms, and ones it could not settle or that were never verified (--no-verify), are left out of the per-finding
// mapping and of this summary, so a framework count never includes something the tool itself judged not to be a weakness.
// `scope` records the basis and what was excluded, so the report can say so.
function complianceSummaryForVerified(results, verifyRan) {
  const all = results.flatMap(chunk => (chunk.findings || []).filter(f => !f._parse_error));
  const verified = all.filter(f => f.is_valid === true);
  const dismissed = all.filter(f => f.is_valid === false).length;
  const notVerified = all.length - verified.length - dismissed;
  // one entry per verified finding (null = a verified finding with no mapping), so the coverage figure is relative to verified findings
  const summary = summarizeCompliance(verified.map(f => f.compliance));
  summary.scope = {
    basis: 'verified',
    verification_ran: verifyRan,
    findings_total: all.length,
    findings_verified: verified.length,
    findings_dismissed: dismissed,
    findings_not_verified: notVerified,
  };
  summary.scope_note = !verifyRan
    ? 'Verification was switched off, so no finding is verified and none is mapped to a compliance framework.'
    : `Compliance references cover the ${verified.length} finding${verified.length === 1 ? '' : 's'} confirmed by verification only` +
      (dismissed || notVerified
        ? `; ${[dismissed ? `${dismissed} dismissed as false alarm${dismissed === 1 ? '' : 's'}` : '', notVerified ? `${notVerified} not verified` : ''].filter(Boolean).join(' and ')} ${dismissed + notVerified === 1 ? 'is' : 'are'} left out.`
        : '.');
  return summary;
}

function scanOptionsFor(opts, mode, results) {
  const stats    = (results && results.scan_stats) || null;
  const coverage = stats ? stats.coverage : null;
  const tooLarge = coverage && Array.isArray(coverage.files_skipped_too_large) ? coverage.files_skipped_too_large : null;
  const staticEngine = !!opts.noLlm;                       // both scans: ubel-sast --no-llm and ubel-mal --no-llm
  let options = {
    mode,
    engine:          staticEngine ? 'static' : 'llm',        // 'static' = --no-llm: deterministic rule engine, no model was used
    engine_version:  staticEngine ? STATIC_ENGINE_VERSION : null,
    llm:             !staticEngine,
    verify:          opts.verify !== false,
    taint_trace:     mode === 'analyze' ? opts.taintTrace !== false : false,
    include_signals: opts.skipSignals === false,
    only_diff:       !!opts.onlyDiff,
    diff_base:       opts.onlyDiff ? (opts.diffBase || 'HEAD^') : null,
    // The limits actually in force (a flag left unset used to be recorded as null,
    // so a run silently capped at the 1000-chunk default looked unlimited).
    max_chunk_size:  opts.maxChunkSize ?? 12000,
    chunks_start:    opts.chunksStart  || null,
    max_chunks:      opts.maxChunks    || null,              // only when set explicitly
    max_chunks_effective: opts.maxChunks || coverage?.max_chunks_effective || 1000,
    pack_size:       staticEngine ? null : (opts.packSize ?? 12000),
    max_file_size:   opts.maxFileSize ?? 512000,
    include_folders: opts.includeFolders || null,
    include_generated: mode === 'malware' ? opts.includeMinified !== false : !!opts.includeMinified,
    skip_tests:      !!opts.skipTests,
    languages:       opts.languages    || null,
    skip_folders:    opts.skipFolders  || null,
    skip_files:      opts.skipFiles    || null,
    custom_rules_dirs: staticEngine && opts.rulesDir ? [].concat(opts.rulesDir) : null,
    fail_on:         opts.failOn       || 'any',
    // What the run did NOT cover — measured by the chunker, not inferred from flags.
    chunks_found:             coverage ? coverage.chunks_found : null,
    chunks_scanned:           coverage ? coverage.chunks_scanned : null,
    chunks_dropped_by_cap:    coverage ? coverage.chunks_dropped_by_cap : null,
    files_skipped_too_large_count: tooLarge ? tooLarge.length : null,
    files_skipped_too_large:  tooLarge ? tooLarge.slice(0, 50) : null,
    files_skipped_generated:  coverage ? coverage.files_skipped_generated : null,
    chunks_partial_output:    coverage ? coverage.chunks_partial_output : null,
  };
  if (options.engine === 'static') {
    options.max_chunk_size = 1000000;  // static engine ignores --max-chunk-size, so report the default it actually used
    options.max_chunks_effective = 1000000;  // static engine ignores --max-chunks, so report the default it actually used
    options.max_chunks = 1000000;  // static engine ignores --max-chunks, so report the default it actually used
  }
  return options;
}

// Token usage + call counters for the report (real provider-reported numbers
// where the provider gave them; `estimated_calls` says how many were guessed).
function scanStatsFor(results) {
  const st = results && results.scan_stats;
  if (!st) return null;
  const total = { calls: 0, input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0, estimated_calls: 0 };
  for (const pass of Object.values(st.usage || {})) for (const k of Object.keys(total)) total[k] += pass[k] || 0;
  return { usage: { ...st.usage, total }, pipeline: st.pipeline || {} };
}

// Built once per run and handed to both the JSON and the HTML writer, so the
// two always carry the same executive summary. Never allowed to fail the scan:
// without it the JSON simply lacks the key and the HTML tab says it is not
// available.
function buildExecutiveSummarySafe(results, meta, tag) {
  try {
    return buildSastExecutiveSummary(results, meta);
  } catch (e) {
    console.warn(`[${tag}] Executive summary failed: ${e.message}`);
    return null;
  }
}

// Comparison with the previous report of the same asset and type (the "Diffs" tab).
// Must run before this scan's own bundle is written, so the "previous" report is
// always an earlier one. Never allowed to fail the scan.
function buildDiffsSafe(results, meta, zipPath, tag, logTag) {
  try {
    return buildSastDiffs(results, meta, loadPreviousSastReport(zipPath, tag));
  } catch (e) {
    console.warn(`[${logTag}] Diffs failed: ${e.message}`);
    return {
      enabled: true, previous: null, counts: null, scope_note: null,
      chunks: { new: [], unchanged: [], removed: [] },
      vulns: { new: [], existing: [], fixed: [] },
      compliance: null, error: e.message,
    };
  }
}

async function collectMetadata(opts) {
  let gitMetadata = {};
  let osMetadata  = {};
  try { gitMetadata = getGitMetadata();      } catch { /* non-fatal */ }
  try { osMetadata  = await getOSMetadata(); } catch { /* non-fatal */ }
  return {
    generated_at:    new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    tool_version:    TOOL_VERSION,
    provider:        opts.noLlm ? 'none (--no-llm, static rules)' : (opts.provider || null),
    model:           opts.noLlm ? `ubel-static-rules ${STATIC_ENGINE_VERSION}${opts.scanMode === 'malware' ? ` (malware ruleset ${MALWARE_RULESET_VERSION})` : ''}` : (opts.model || null),
    workingDir:      opts.workingDir,
    platform:        process.platform,
    arch:            process.arch,
    runtime_version: process.version.replace(/^v/, ''),
    gitMetadata,
    osMetadata,
  };
}

// ─── Shared report writer: `analyze` ───────────────────────────────────────────
// Used by BOTH the CLI `analyze` subcommand and the programmatic
// main({ mode: "analyze", ... }) path. Never calls process.exit — the
// caller decides what to do with the returned `shouldFail` flag.

async function writeAnalyzeReports(results, opts) {
  const now      = new Date();
  const ts       = reportTimestamp(now);

  const workingDir = opts.workingDir ? path.resolve(opts.workingDir) : process.cwd();

  const latestDir = path.join(workingDir, '.ubel', 'reports');
  fs.mkdirSync(latestDir, { recursive: true });

  // <timestamp>.sast.zip (in $HOME/.ubel/history/<asset_id>/), latest.sast.<ext>, and report.sast.<ext> inside the zip.
  const tag     = 'sast';
  const asset   = assetFor('sast', path.join(workingDir, '.ubel'));
  const zipPath = historyZipPath(ts, tag, asset.asset_id);

  const latestJson  = path.join(latestDir, reportFileName('latest', tag, 'json'));
  const latestHtml  = path.join(latestDir, reportFileName('latest', tag, 'html'));
  const latestSarif = path.join(latestDir, reportFileName('latest', tag, 'sarif.json'));

  const meta = await collectMetadata({ ...opts, workingDir });
  meta.report_id    = generateReportId(tag, asset.asset_id);
  meta.asset_id     = asset.asset_id;
  meta.asset_name   = asset.asset_name;
  meta.asset_type   = asset.asset_type;
  meta.machine_id   = asset.machine_id;
  meta.scan_type    = 'analyze';
  meta.scan_options = scanOptionsFor(opts, 'analyze', results);
  meta.scan_stats   = scanStatsFor(results);

  // ── Normalize findings ────────────────────────────────────────────────────
  // The LLM outputs `vuln_name` (per the prompt schema). The HTML and SARIF
  // generators expect `vuln_class`. The LLM also sometimes appends the CWE
  // tag to the name (e.g. "SQL injection (CWE-89)") — strip it so lookup
  // tables in the generators get an exact canonical match. Also align field
  // name aliases that diverged between the prompt schema, the workers layer,
  // and the report generators.
  for (const chunk of results) {
    for (const f of (chunk.findings || [])) {
      if (f._parse_error) continue;
      const raw = f.vuln_class || f.vuln_name || 'unknown';
      f.vuln_class = raw.replace(/\s*\(CWE[^)]*\)\s*$/i, '').trim();
      f.vuln_name  = f.vuln_class;
      if (f.taint && f.taint.reasoning && !f.taint.rationale) {
        f.taint.rationale = f.taint.reasoning;
      }
      if (f.verification_reason && !f.reason) {
        f.reason = f.verification_reason;
      }
      // compliance mapping is a claim about a real weakness: only findings confirmed by verification carry it
      f.compliance = f.is_valid === true ? getComplianceForSastFinding(f.vuln_class) : null;
      f.cwe = getCwesForSastClass(f.vuln_class);
    }
  }
  meta.compliance_summary = complianceSummaryForVerified(results, opts.verify !== false);

  const executiveSummary = buildExecutiveSummarySafe(results, meta, 'ubel-sast');
  const diffs = buildDiffsSafe(results, meta, zipPath, tag, 'ubel-sast');

  // ── Timestamped bundle ────────────────────────────────────────────────────
  // json/html/sarif used to be written out as three separate files per scan
  // alongside each other; they're now bundled into a single
  // <timestamp>.<tag>.zip to cut down on file count and storage as reports accumulate
  // over time. The "latest" copies below are intentionally left as plain
  // files, unzipped. Each piece only makes it into the bundle if it was
  // generated successfully, matching the previous per-file tolerance for a
  // failed HTML/SARIF generation step.
  const bundleEntries = [];

  const jsonPayload = JSON.stringify({
    generated_at: meta.generated_at, meta,
    ...(executiveSummary ? { executive_summary: executiveSummary } : {}),
    diffs,
    results,
  }, null, 2);
  // ── Console summary ────────────────────────────────────────────────────────
  const exploitableResults = results.filter(r =>
    r.findings.some(f => f.taint?.exploitable === true)
  );

  const unresolvedFindings = results.flatMap(r =>
    r.findings
      .filter(f => !f._parse_error)
      .map(f => ({ result: r, finding: f }))
  ).filter(({ finding: f }) => isUnresolvedSastFinding(f));

  if (exploitableResults.length > 0) {
    console.log('\n── Exploitable findings ─────────────────────────────────────');
    for (const result of exploitableResults.slice(0, 10)) {
      for (const f of result.findings.filter(f => f.taint?.exploitable === true)) {
        console.log(`\n  ⚠️ [${upper(f.confidence)}] ${f.vuln_name}`);
        console.log(`  Chunk : ${result.id}`);
        console.log(`  Lines : ${result.startLine}–${result.endLine}`);
        if (f.line) console.log(`  Line  : ${f.line}`);
        console.log(`  Issue : ${f.description}`);
        console.log(`  Snip  : ${clip(f.code_snippet, 100)}`);
        console.log(`  Fix   : ${clip(f.fix, 120)}`);
        if (f.taint?.flow_path) console.log(`  Flow  : ${f.taint.flow_path}`);
        if (f.taint?.reasoning) console.log(`  Reason: ${clip(f.taint.reasoning, 200)}`);
      }
    }
  } else if (unresolvedFindings.length === 0) {
    console.log('\n[ubel-sast] No exploitable vulnerabilities found.');
  } else {
    console.log(`\n[ubel-sast] No CONFIRMED exploitable vulnerabilities — but ${unresolvedFindings.length} finding(s) below could not be resolved either way. Review them before treating this run as clean.`);
  }

  const verifiedResults = results.filter(r =>
    r.findings.some(f => f.is_valid === true && f.taint?.exploitable !== true)
  );

  if (verifiedResults.length > 0) {
    console.log('\n── Verified but mitigated findings ──────────────────────────');
    for (const result of verifiedResults.slice(0, 5)) {
      for (const f of result.findings.filter(f => f.is_valid === true && f.taint?.exploitable !== true)) {
        const status = f.taint?.reachable === false ? '(not reachable)' :
                       f.taint?.sanitized === true ? '(sanitized)' :
                       f.taint?.exploitable === false ? '(mitigated)' :
                       f.taint_skipped ? '(no attacker input needed)' : '(unknown)';
        console.log(`  🛡️ [${upper(f.confidence)}] ${f.vuln_name} ${status}`);
        console.log(`  Chunk : ${result.id}`);
        console.log(`  Lines : ${result.startLine}–${result.endLine}`);
        if (f.line) console.log(`  Line  : ${f.line}`);
        console.log(`  Issue : ${f.description}`);
        if (f.taint?.reasoning) console.log(`  Reason: ${clip(f.taint.reasoning, 150)}`);
      }
    }
  }

  if (unresolvedFindings.length > 0) {
    console.log('\n── ⚠️  Unverified / untraced findings (NOT cleared, NOT confirmed) ──');
    for (const { result, finding: f } of unresolvedFindings.slice(0, 10)) {
      const why = f.verification_error?.reason || f.taint?.error?.reason ||
                  f.taint?.inconclusive_reason ||
                  (f.is_valid === null ? 'unknown' : 'unresolved');
      const detail = f.verification_error?.detail || f.taint?.error?.detail || '';
      console.log(`\n  ❓ [${upper(f.confidence)}] ${f.vuln_name}  (reason: ${why})`);
      console.log(`  Chunk : ${result.id}`);
      console.log(`  Lines : ${result.startLine}–${result.endLine}`);
      if (f.line) console.log(`  Line  : ${f.line}`);
      console.log(`  Issue : ${f.description}`);
      if (detail) console.log(`  Detail: ${String(detail).slice(0, 150)}`);
    }
    if (unresolvedFindings.length > 10) {
      console.log(`\n  … and ${unresolvedFindings.length - 10} more — see ${zipPath}`);
    }
  }
  atomicWriteFile(latestJson, jsonPayload);
  bundleEntries.push({ name: reportFileName('report', tag, 'json'), data: jsonPayload });
  console.log(`\n[ubel-sast] JSON  report : ${latestJson}`);

  try {
    const htmlReport = await generateSastHTMLReport(results, meta, { executiveSummary, diffs });
    atomicWriteFile(latestHtml, htmlReport);
    bundleEntries.push({ name: reportFileName('report', tag, 'html'), data: htmlReport });
    console.log(`[ubel-sast] HTML  report : ${latestHtml}`);
  } catch (e) {
    console.warn(`[ubel-sast] HTML report failed: ${e.message}`);
  }

  try {
    const sarifBuilder = new SastSarifBuilder(results, meta);
    const sarifPayload = JSON.stringify(sarifBuilder.generate(), null, 2);
    atomicWriteFile(latestSarif, sarifPayload);
    bundleEntries.push({ name: reportFileName('report', tag, 'sarif.json'), data: sarifPayload });
    console.log(`[ubel-sast] SARIF report : ${latestSarif}`);
  } catch (e) {
    console.warn(`[ubel-sast] SARIF report failed: ${e.message}`);
  }

  bundleEntries.push(...await writeCanonical({ payload: JSON.parse(jsonPayload), tag, cli: 'ubel-sast', cwd: workingDir, latestDir, atomicWrite: atomicWriteFile, previous: loadPreviousSastReport(zipPath, tag) }));
  atomicWriteFile(zipPath, buildZip(bundleEntries));
  updateLatestReportZip(zipPath, tag);

  console.log(`\n[ubel-sast] Timestamped bundle : ${zipPath}`);
  console.log(`[ubel-sast] Latest reports      : ${latestDir}`);


  // ── Pass/fail evaluation ────────────────────────────────────────────────────
  // One shared definition (sast_gate.js): the executive summary states the same
  // verdict from the same function, so the report and the exit code always agree.
  const failOn = opts.failOn || 'any';
  const gate = evaluateSastGate(results, {
    mode: 'analyze', failOn, verify: opts.verify, taintTrace: opts.taintTrace, scanOptions: meta.scan_options,
  });
  const shouldFail    = gate.shouldFail;
  const hasExploitable = gate.counts.exploitable > 0;
  const hasValid       = gate.counts.valid > 0;
  const hasUnresolved  = gate.counts.unresolved > 0;

  if (shouldFail && hasUnresolved && !(failOn === 'exploitable' ? hasExploitable : failOn === 'valid' ? hasValid : true)) {
    console.log(`\n[ubel-sast] Exiting non-zero: no finding met the --fail-on ${failOn} bar, but ${unresolvedFindings.length} finding(s) could not be resolved either way (see "Unverified / untraced findings" above).`);
  }

  const incomplete = gate.triggers.filter(t => COVERAGE_TRIGGER_KEYS.has(t.key));
  if (shouldFail && incomplete.length) {
    console.log(`\n[ubel-sast] Exiting non-zero: the analysis was incomplete — ${incomplete.map(t => t.text).join('; ')}. Code that was not analyzed is not evidence of a clean result.`);
  }

  return { zipPath, meta, shouldFail };
}

// ─── Shared report writer: `malware` ───────────────────────────────────────────
// Same contract as writeAnalyzeReports: never calls process.exit.

async function writeMalwareReports(results, opts) {
  const now      = new Date();
  const ts       = reportTimestamp(now);

  const workingDir = opts.workingDir ? path.resolve(opts.workingDir) : process.cwd();

  const latestDir = path.join(workingDir, '.ubel', 'reports');
  fs.mkdirSync(latestDir, { recursive: true });

  // <timestamp>.malware.zip (in $HOME/.ubel/history/<asset_id>/), latest.malware.<ext>, and report.malware.<ext> inside the zip.
  const tag     = 'malware';
  const asset   = assetFor('malware', path.join(workingDir, '.ubel'));
  const zipPath = historyZipPath(ts, tag, asset.asset_id);

  const latestJson  = path.join(latestDir, reportFileName('latest', tag, 'json'));
  const latestHtml  = path.join(latestDir, reportFileName('latest', tag, 'html'));
  const latestSarif = path.join(latestDir, reportFileName('latest', tag, 'sarif.json'));

  const meta = await collectMetadata({ ...opts, workingDir, scanMode: 'malware' });
  meta.report_id    = generateReportId(tag, asset.asset_id);
  meta.asset_id     = asset.asset_id;
  meta.asset_name   = asset.asset_name;
  meta.asset_type   = asset.asset_type;
  meta.machine_id   = asset.machine_id;
  meta.scan_type = 'malware';
  meta.scan_options = scanOptionsFor(opts, 'malware', results);
  meta.scan_stats   = scanStatsFor(results);

  for (const chunk of results) {
    for (const f of (chunk.findings || [])) {
      if (f._parse_error) continue;
      const raw = f.vuln_class || f.vuln_name || 'unknown';
      f.vuln_class = raw.replace(/\s*\(CWE[^)]*\)\s*$/i, '').trim();
      f.vuln_name  = f.vuln_class;
      if (f.verification_reason && !f.reason) {
        f.reason = f.verification_reason;
      }
      f.compliance = f.is_valid === true ? getComplianceForMalwareFinding() : null;     // verified findings only
      f.cwe = getCwesForMalwareClass(f.vuln_class);
    }
  }
  meta.compliance_summary = complianceSummaryForVerified(results, opts.verify !== false);

  const executiveSummary = buildExecutiveSummarySafe(results, meta, 'ubel-malware');
  const diffs = buildDiffsSafe(results, meta, zipPath, tag, 'ubel-malware');

  // ── Timestamped bundle ────────────────────────────────────────────────────
  // See writeAnalyzeReports() above — same rationale: json/html/sarif are
  // now bundled into one <timestamp>.<tag>.zip instead of three separate files, and
  // the "latest" copies stay as plain files.
  const bundleEntries = [];

  const jsonPayload = JSON.stringify({
    generated_at: meta.generated_at, meta,
    ...(executiveSummary ? { executive_summary: executiveSummary } : {}),
    diffs,
    results,
  }, null, 2);
  atomicWriteFile(latestJson, jsonPayload);
  bundleEntries.push({ name: reportFileName('report', tag, 'json'), data: jsonPayload });
  console.log(`\n[ubel-malware] JSON  report : ${latestJson}`);

  try {
    const htmlReport = await generateSastHTMLReport(results, meta, { executiveSummary, diffs });
    atomicWriteFile(latestHtml, htmlReport);
    bundleEntries.push({ name: reportFileName('report', tag, 'html'), data: htmlReport });
    console.log(`[ubel-malware] HTML  report : ${latestHtml}`);
  } catch (e) {
    console.warn(`[ubel-malware] HTML report failed: ${e.message}`);
  }

  try {
    const sarifBuilder = new SastSarifBuilder(results, meta);
    const sarifPayload = JSON.stringify(sarifBuilder.generate(), null, 2);
    atomicWriteFile(latestSarif, sarifPayload);
    bundleEntries.push({ name: reportFileName('report', tag, 'sarif.json'), data: sarifPayload });
    console.log(`[ubel-malware] SARIF report : ${latestSarif}`);
  } catch (e) {
    console.warn(`[ubel-malware] SARIF report failed: ${e.message}`);
  }

  bundleEntries.push(...await writeCanonical({ payload: JSON.parse(jsonPayload), tag, cli: 'ubel-mal', cwd: workingDir, latestDir, atomicWrite: atomicWriteFile, previous: loadPreviousSastReport(zipPath, tag) }));
  atomicWriteFile(zipPath, buildZip(bundleEntries));
  updateLatestReportZip(zipPath, tag);

  console.log(`\n[ubel-malware] Timestamped bundle : ${zipPath}`);
  console.log(`[ubel-malware] Latest reports      : ${latestDir}`);

  const allFindings   = results.flatMap(r => r.findings).filter(f => !f._parse_error);
  const confirmed      = allFindings.filter(f => f.is_valid === true);
  const unresolved      = allFindings.filter(f => f.is_valid !== true && f.is_valid !== false);

  // --no-llm: a "confirmed" finding is a rule match that survived the engine's own checks. It is a signature hit, not a judgement of
  // intent, and a run with no match only means no known signature matched.
  const staticRun = meta.scan_options?.engine === 'static';

  if (confirmed.length > 0) {
    console.log(staticRun
      ? '\n── 🚨 Malicious-code rule matches (static rules: a signature hit, not a verdict on intent) ──'
      : '\n── 🚨 Confirmed malicious-code findings ─────────────────────────');
    for (const result of results) {
      for (const f of result.findings.filter(f => f.is_valid === true)) {
        console.log(`\n  🚨 [${f.severity ? upper(f.severity) : upper(f.confidence)}] ${f.vuln_name}`);
        console.log(`  Chunk : ${result.id}`);
        console.log(`  Lines : ${f.detection === 'static' && f.line ? f.line : `${result.startLine}–${result.endLine}`}`);
        console.log(`  Issue : ${f.description}`);
        console.log(`  Snip  : ${clip(f.code_snippet, 100)}`);
        console.log(`  Fix   : ${clip(f.fix, 120)}`);
        if (f.verification_reason) console.log(`  Reason: ${clip(f.verification_reason, 200)}`);
      }
    }
  } else if (unresolved.length === 0) {
    console.log(staticRun
      ? '\n[ubel-malware] No known malware signature matched. That is not proof the code is safe: the classes listed under "not statically decidable" (and anything obfuscated beyond the rules) need the LLM scan or a human review.'
      : '\n[ubel-malware] No malicious code found.');
  } else {
    console.log(`\n[ubel-malware] No CONFIRMED malicious code — but ${unresolved.length} finding(s) could not be resolved either way (verify pass failed/skipped). Review them before treating this run as clean.`);
  }

  if (unresolved.length > 0) {
    console.log('\n── ⚠️  Unverified findings (NOT cleared, NOT confirmed) ──────────');
    for (const result of results) {
      for (const f of result.findings.filter(f => f.is_valid !== true && f.is_valid !== false && !f._parse_error)) {
        console.log(`\n  ❓ [${upper(f.confidence)}] ${f.vuln_name}`);
        console.log(`  Chunk : ${result.id}`);
        console.log(`  Lines : ${f.detection === 'static' && f.line ? f.line : `${result.startLine}–${result.endLine}`}`);
        console.log(`  Issue : ${f.description}`);
      }
    }
  }

  const failOn = opts.failOn || 'any';
  const gate = evaluateSastGate(results, { mode: 'malware', failOn, scanOptions: meta.scan_options });
  const shouldFail = gate.shouldFail;
  const incomplete = gate.triggers.filter(t => COVERAGE_TRIGGER_KEYS.has(t.key));
  if (shouldFail && incomplete.length) {
    console.log(`\n[ubel-malware] Exiting non-zero: the analysis was incomplete — ${incomplete.map(t => t.text).join('; ')}. Code that was not analyzed is not evidence of a clean result.`);
  }

  return { zipPath, meta, shouldFail };
}

// ─── `chunk` subcommand ─────────────────────────────────────────────────────────
// Mirrors the original sast_chunker.js CLI entry: builds chunks from a
// directory/file and writes them to sast_chunks.json.

function runChunkCommand(args) {
  const { flags, positional } = parseArgs(args);

  const opts = {};
  if (positional)              opts.workingDir    = positional;
  if (flags['working-dir'])    opts.workingDir    = String(flags['working-dir']);
  if (flags['max-chunk-size']) opts.maxChunkSize  = parseInt(flags['max-chunk-size'], 10);
  if (flags['chunks-start'])   opts.chunksStart   = parseInt(flags['chunks-start'],   10);
  if (flags['max-chunks'])     opts.maxChunks     = parseInt(flags['max-chunks'],      10);
  if (flags['skip-folders'])   opts.skipFolders   = String(flags['skip-folders']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['skip-files'])     opts.skipFiles     = String(flags['skip-files']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['languages'])      opts.languages     = String(flags['languages']).split(',').map(s => s.trim()).filter(Boolean);
  applyScopeFlags(flags, opts, { packing: false });

  const root = opts.workingDir ? path.resolve(opts.workingDir) : process.cwd();
  if (!fs.existsSync(root)) { console.error(`Error: path not found — ${root}`); process.exit(1); }

  // Same as analyze / malware: the scanned folder gets its asset id (and the .ubel/ ignore entries
  // that go with creating .ubel/ there).
  ensureUbelIgnoreFiles(root, { notify: true });
  provisionAssetAt(root);

  const chunks     = buildChunks(root, opts);
  const outputPath = path.join(process.cwd(), 'sast_chunks.json');
  atomicWriteFile(outputPath, JSON.stringify(chunks, null, 2));
  console.log(`\n[ubel-sast] Chunks written to: ${outputPath}`);
  const info = chunks.info;
  if (info) {
    console.log(`[ubel-sast] ${info.total_chunks} chunk(s) found, ${chunks.length} returned` +
      (info.truncated ? `  ⚠ ${info.chunks_dropped_by_cap} dropped by --max-chunks ${info.max_chunks}` : ''));
    if (info.files_skipped_too_large.length) console.log(`[ubel-sast] ⚠ ${info.files_skipped_too_large.length} file(s) over ${info.max_file_size} chars skipped`);
  }

  console.log('\n── Preview (first 3 chunks) ─────────────────────────────────');
  for (const chunk of chunks.slice(0, 3)) {
    console.log(`\nID        : ${chunk.id}`);
    console.log(`Type      : ${chunk.type}`);
    console.log(`Lines     : ${chunk.startLine}–${chunk.endLine}`);
    const preview = chunk.code.split('\n').slice(0, 5).join('\n');
    const hasMore = chunk.code.split('\n').length > 5;
    console.log(`Code      :\n${preview}${hasMore ? '\n  ...' : ''}`);
  }
}

// ─── `analyze` subcommand ────────────────────────────────────────────────────────
// Mirrors the original sast_analyzer.js CLI entry: runs the three-pass
// scan → verify → taint-trace pipeline and writes JSON + HTML + SARIF reports.

function runAnalyzeCommand(args) {
  const { flags, positional } = parseArgs(args);

  const opts = {};

  // --no-llm: the deterministic rule engine (src/static). No provider, key, model or network.
  if (flags['no-llm']) {
    opts.noLlm = true;
    const ignored = ['provider', 'api-key', 'api-key-header', 'api-key-prefix', 'endpoint', 'model', 'concurrency', 'temperature',
      'max-tokens', 'timeout', 'max-retries', 'no-retry', 'include-signals', 'pack-size', 'pack-max-chunks', 'no-pack',
      'verify-concurrency', 'taint-concurrency', 'verification-max-tokens', 'taint-max-tokens', 'taint-chain-chars'].filter(k => flags[k] !== undefined);
    if (ignored.length) console.warn(`[ubel-sast] --no-llm: ignoring LLM-only option(s): ${ignored.map(k => '--' + k).join(' ')}`);
  }

  // --rules-dir: Semgrep-syntax rules for the static engine's first pass. Refused (not ignored) without --no-llm, so a run that
  // looks like it applied the rules never silently did not.
  if (flags['rules-dir'] !== undefined) {
    if (!flags['no-llm']) {
      console.error('Error: --rules-dir requires --no-llm (it loads Semgrep-syntax rules for the built-in rule engine; the LLM passes do not use them).');
      process.exit(2);
    }
    const dirs = flags['rules-dir'] === true ? [] : csvFlag(flags['rules-dir']);
    if (!dirs.length) {
      console.error('Error: --rules-dir needs a directory (or rule file): --rules-dir ./semgrep-rules');
      process.exit(2);
    }
    opts.rulesDir = dirs;
  }

  if (flags['provider'])       opts.provider        = String(flags['provider']);
  if (flags['api-key'])        opts.apiKey          = String(flags['api-key']);
  if (flags['api-key-header']) opts.apiKeyHeader     = String(flags['api-key-header']);
  if (flags['api-key-prefix'] !== undefined && flags['api-key-prefix'] !== true)
                               opts.apiKeyPrefix     = String(flags['api-key-prefix']);
  if (flags['endpoint'])       opts.endpoint        = String(flags['endpoint']);
  if (flags['model'])          opts.model           = String(flags['model']);
  if (flags['concurrency'])    opts.concurrency     = parseInt(flags['concurrency'],   10);
  if (flags['temperature'])    opts.temperature     = parseFloat(flags['temperature']);
  if (flags['max-tokens'])     opts.maxTokens       = parseInt(flags['max-tokens'],    10);
  if (flags['timeout'])        opts.requestTimeout  = parseInt(flags['timeout'],       10);
  if (flags['max-retries'])    opts.maxRetries      = parseInt(flags['max-retries'],   10);
  if (flags['no-retry']) opts.retryOnParseError = false;
  if (flags['no-verify']) opts.verify      = false;
  if (flags['no-taint']) opts.taintTrace  = false;
  if (opts.verify === undefined)     opts.verify     = true;
  if (opts.taintTrace === undefined) opts.taintTrace = true;
  if (flags['include-signals'] ) {
    opts.skipSignals = false
  }else{
    opts.skipSignals = true
  };
  if (flags['verify-concurrency'])      opts.verifyConcurrency      = parseInt(flags['verify-concurrency'],      10);
  if (flags['taint-concurrency'])       opts.taintConcurrency       = parseInt(flags['taint-concurrency'],       10);
  if (flags['verification-max-tokens']) opts.verificationMaxTokens  = parseInt(flags['verification-max-tokens'], 10);
  if (flags['taint-max-tokens'])        opts.taintMaxTokens         = parseInt(flags['taint-max-tokens'],        10);

  if (positional)                opts.workingDir   = positional;
  if (flags['working-dir'])      opts.workingDir   = String(flags['working-dir']);
  if (flags['max-chunk-size'])   opts.maxChunkSize = parseInt(flags['max-chunk-size'],  10);
  if (flags['chunks-start'])     opts.chunksStart  = parseInt(flags['chunks-start'],    10);
  if (flags['max-chunks'])       opts.maxChunks    = parseInt(flags['max-chunks'],       10);
  if (flags['skip-folders'])     opts.skipFolders  = String(flags['skip-folders']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['skip-files'])       opts.skipFiles    = String(flags['skip-files']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['languages'])        opts.languages    = String(flags['languages']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['only-diff'] )       opts.onlyDiff   = true;
  if (flags['diff-base'])        opts.diffBase     = String(flags['diff-base']);
  applyScopeFlags(flags, opts);
  const taintChars = intFlag(flags, 'taint-chain-chars', { min: 1000 });
  if (taintChars !== undefined) opts.taintChainChars = taintChars;

  const FAIL_ON_MODES = new Set(['any', 'valid', 'exploitable']);
  const failOn = flags['fail-on'] ? String(flags['fail-on']) : 'any';
  if (!FAIL_ON_MODES.has(failOn)) {
    console.error(`Error: --fail-on must be one of: ${[...FAIL_ON_MODES].join(', ')} (got "${failOn}")`);
    process.exit(2);
  }
  opts.failOn = failOn;
  if (opts.diffBase){
    const allowedDiffBase = /^[\w\/\.\-]+$/;
    if (!allowedDiffBase.test(opts.diffBase)) {
      console.error(`Error: --diff-base must be a valid git ref (got "${opts.diffBase}")`);
      process.exit(1);
    }
  }

  // Before the first LLM call or file read: keep .ubel/ and .ubelignore out of
  // git and docker contexts (this run is about to create .ubel/ in workingDir).
  ensureUbelIgnoreFiles(opts.workingDir, { notify: true });
  provisionAssetAt(opts.workingDir); // the asset id exists before the first LLM call, not only once the report is written

  analyzeSast([], opts)
    .then(results => writeAnalyzeReports(results, opts))
    .then(({ shouldFail }) => process.exit(shouldFail ? 1 : 0))
    .catch(e => {
      console.error(`Fatal: ${e.message}`);
      process.exit(2);
    });
}

// ─── `malware` subcommand ─────────────────────────────────────────────────────
// Separate concern from `analyze`: scans for INTENTIONALLY malicious code /
// backdoors (reverse shells, C2 beacons, supply-chain implants, persistence
// mechanisms, exfiltration, etc.) rather than accidental vulnerability
// classes. Own catalog, own prompts, own report set — written under
// .ubel/reports/*.malware.* so it never collides with `analyze`'s output.

function runMalwareCommand(args) {
  const { flags, positional } = parseArgs(args);

  const opts = {};

  // --no-llm: the deterministic rule engine with the malware rule set (src/static/rules/malware.js). No provider, key, model or
  // network. There is no taint pass for malware, so --no-taint and the taint options do not exist here at all.
  if (flags['no-llm']) {
    opts.noLlm = true;
    const ignored = ['provider', 'api-key', 'api-key-header', 'api-key-prefix', 'endpoint', 'model', 'concurrency', 'temperature',
      'max-tokens', 'timeout', 'max-retries', 'no-retry', 'include-signals', 'pack-size', 'pack-max-chunks', 'no-pack',
      'verify-concurrency', 'verification-max-tokens'].filter(k => flags[k] !== undefined);
    if (ignored.length) console.warn(`[ubel-malware] --no-llm: ignoring LLM-only option(s): ${ignored.map(k => '--' + k).join(' ')}`);
  }

  // --rules-dir: your own Semgrep-syntax rules, run next to the built-in malware rules. Refused (not ignored) without --no-llm.
  if (flags['rules-dir'] !== undefined) {
    if (!flags['no-llm']) {
      console.error('Error: --rules-dir requires --no-llm (it loads Semgrep-syntax rules for the built-in rule engine; the LLM passes do not use them).');
      process.exit(2);
    }
    const dirs = flags['rules-dir'] === true ? [] : csvFlag(flags['rules-dir']);
    if (!dirs.length) {
      console.error('Error: --rules-dir needs a directory (or rule file): --rules-dir ./malware-rules');
      process.exit(2);
    }
    opts.rulesDir = dirs;
  }

  if (flags['provider'])       opts.provider        = String(flags['provider']);
  if (flags['api-key'])        opts.apiKey          = String(flags['api-key']);
  if (flags['api-key-header']) opts.apiKeyHeader     = String(flags['api-key-header']);
  if (flags['api-key-prefix'] !== undefined && flags['api-key-prefix'] !== true)
                               opts.apiKeyPrefix     = String(flags['api-key-prefix']);
  if (flags['endpoint'])       opts.endpoint        = String(flags['endpoint']);
  if (flags['model'])          opts.model           = String(flags['model']);
  if (flags['concurrency'])    opts.concurrency     = parseInt(flags['concurrency'],   10);
  if (flags['temperature'])    opts.temperature     = parseFloat(flags['temperature']);
  if (flags['max-tokens'])     opts.maxTokens       = parseInt(flags['max-tokens'],    10);
  if (flags['timeout'])        opts.requestTimeout  = parseInt(flags['timeout'],       10);
  if (flags['max-retries'])    opts.maxRetries      = parseInt(flags['max-retries'],   10);
  if (flags['no-retry'])       opts.retryOnParseError = false;
  if (flags['no-verify'])      opts.verify      = false;
  if (opts.verify === undefined) opts.verify = true;
  if (flags['include-signals']) {
    opts.skipSignals = false
  }else{
    opts.skipSignals = true
  };
  if (flags['verify-concurrency'])      opts.verifyConcurrency      = parseInt(flags['verify-concurrency'],      10);
  if (flags['verification-max-tokens']) opts.verificationMaxTokens  = parseInt(flags['verification-max-tokens'], 10);

  if (positional)                opts.workingDir   = positional;
  if (flags['working-dir'])      opts.workingDir   = String(flags['working-dir']);
  if (flags['max-chunk-size'])   opts.maxChunkSize = parseInt(flags['max-chunk-size'],  10);
  if (flags['chunks-start'])     opts.chunksStart  = parseInt(flags['chunks-start'],    10);
  if (flags['max-chunks'])       opts.maxChunks    = parseInt(flags['max-chunks'],       10);
  if (flags['skip-folders'])     opts.skipFolders  = String(flags['skip-folders']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['skip-files'])       opts.skipFiles    = String(flags['skip-files']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['languages'])        opts.languages    = String(flags['languages']).split(',').map(s => s.trim()).filter(Boolean);
  if (flags['only-diff'])        opts.onlyDiff   = true;
  if (flags['diff-base'])        opts.diffBase     = String(flags['diff-base']);
  applyScopeFlags(flags, opts);

  const FAIL_ON_MODES = new Set(['any', 'confirmed']);
  const failOn = flags['fail-on'] ? String(flags['fail-on']) : 'any';
  if (!FAIL_ON_MODES.has(failOn)) {
    console.error(`Error: --fail-on must be one of: ${[...FAIL_ON_MODES].join(', ')} (got "${failOn}")`);
    process.exit(2);
  }
  opts.failOn = failOn;
  if (opts.diffBase) {
    const allowedDiffBase = /^[\w\/\.\-]+$/;
    if (!allowedDiffBase.test(opts.diffBase)) {
      console.error(`Error: --diff-base must be a valid git ref (got "${opts.diffBase}")`);
      process.exit(1);
    }
  }

  // Same guard as `analyze` above: this run creates .ubel/ in workingDir too.
  ensureUbelIgnoreFiles(opts.workingDir, { notify: true });
  provisionAssetAt(opts.workingDir);

  analyzeMalware([], opts)
    .then(results => writeMalwareReports(results, opts))
    .then(({ shouldFail }) => process.exit(shouldFail ? 1 : 0))
    .catch(e => {
      console.error(`Fatal: ${e.message}`);
      process.exit(2);
    });
}

// ─── Top-level CLI dispatch ───────────────────────────────────────────────────

function printUsage() {
  console.log(`UBEL SAST — usage:

  ubel-sast  [path] [options]   Run SAST analysis (scan → verify → taint trace) → .ubel/reports/
  ubel-mal   [path] [options]   Scan for intentional malicious code / backdoors (scan → verify) → .ubel/reports/
  ubel-chunk [path] [options]   Build semantic code chunks only, no LLM calls → sast_chunks.json

If no subcommand is given, "analyze" is assumed and the first argument is
treated as the target path (or --working-dir).

Asset commands (any of ubel-sast / ubel-mal / ubel-chunk; run instead of a scan):
  ubel-sast asset-id [folder] [--json]    Print this folder's asset id
  ubel-sast set-asset-id <id> [folder]    Link this folder to an existing asset id
  ubel-sast version [--json]              Print the UBEL version

Asset option (any command; the id is 32 hex characters):
  --asset-id <id>                         Use this asset id for this run: it is written into the
                                          reports and the history zip; nothing is saved to disk

PROVIDER / REQUEST OPTIONS  (analyze, malware)
  --provider <name>              LLM provider (default: openrouter)
  --api-key <key>                API key for the chosen provider
  --api-key-header <name>        Override the auth header name (provider default otherwise)
  --api-key-prefix <prefix>      Override the auth value prefix, e.g. "Bearer " (provider default otherwise)
  --endpoint <url>               Override the API base URL (provider default otherwise)
  --model <name>                 Override the model string (provider default otherwise)
  --concurrency <n>              Parallel Pass-1 requests (default: 5)
  --temperature <n>              Pass-1 sampling temperature (default: 0.1; Passes 2/3 are always 0, on every provider)
  --max-tokens <n>               Pass-1 response token budget (default: 4096)
  --timeout <ms>                 Per-request timeout, shared across all passes (default: 120000)
  --max-retries <n>              Max retry attempts per request (default: 2)
  --no-retry                     Disable the parse-error-triggered retry

PIPELINE CONTROLS  (analyze, malware)
  --no-llm                       Use the built-in deterministic rule engine instead of an LLM. No API key, no model, no
                                 network, no code leaves the machine, no 3rd-party dependency or binary. LLM-only options are
                                 ignored; --no-verify / --no-taint switch the engine's own static verification / taint passes
                                 (malware has no taint pass). analyze: the SAST rules. malware: a smaller rule set of
                                 high-precision malware signatures (reverse shells, decoded payloads run by eval, C2 / exfil
                                 endpoints, miners, persistence, droppers, ...); classes that need judgement of intent are not
                                 decided. A clean static malware run is NOT proof of safety. See the README ("--no-llm").
  --rules-dir <dir[,dir…]>       with --no-llm only (analyze and malware): also run YOUR Semgrep-syntax rules (*.yml / *.yaml with a top-level
                                 'rules:' list; a single rule file works too) in the first pass, next to the built-in rules.
                                 Supported: pattern, patterns, pattern-either, pattern-not, pattern-inside, pattern-not-inside,
                                 pattern-regex, pattern-not-regex, metavariable-regex / -pattern / -comparison, focus-metavariable,
                                 paths, fix, 'nosem'. Matching is token-based (no AST). Taint mode, join / extract mode, typed
                                 metavariables and languages ubel-sast does not scan are NOT supported: such a rule is skipped and
                                 listed with the reason. Findings are rule_id custom.<id>, carry no taint verdict, and gate under
                                 --fail-on valid|any (malware: confirmed|any). For malware, set metadata.vuln_class on a rule to
                                 file it under one of the malware classes (default: "Custom rule: <id>").
  --no-verify                    Skip Pass 2 (verification) — findings get is_valid: undefined
  --no-taint                     Skip Pass 3 (taint-trace) — analyze only; findings get no taint field
  --include-signals              Include catalog "detect when you see" bullets in Pass 1 (omitted by default; ~6x the catalog size)
  --pack-size <n>                Pack small same-language chunks into one Pass-1 call, up to <n> chars of code (default: 12000)
  --pack-max-chunks <n>          Max chunks per packed call (default: 10)
  --no-pack                      One Pass-1 call per chunk (same as --pack-size 0)
  --verify-concurrency <n>       Parallel Pass-2 requests (default: = --concurrency)
  --taint-concurrency <n>        Parallel Pass-3 requests, analyze only (default: = --concurrency)
  --verification-max-tokens <n>  Pass-2 response token budget (default: 4096)
  --taint-max-tokens <n>         Pass-3 response token budget, analyze only (default: 4096)
  --taint-chain-chars <n>        Character budget of the call chain sent to Pass 3, analyze only (default: 24000)

SCOPE & CHUNKING  (chunk, analyze, malware)
  --working-dir <path>           Target directory (same as the positional path argument)
  --max-chunk-size <n>           HARD cap on characters per chunk, over-long lines are split (default: 12000)
  --max-file-size <n>            Skip files larger than <n> characters, listed in the report (default: 512000)
  --chunks-start <n>             Skip the first N chunks
  --max-chunks <n>               Cap the number of chunks scanned (default: 1000; chunks beyond the cap are
                                 reported as NOT scanned, never silently dropped)
  --skip-folders <a,b,c>         Comma-separated folder names to exclude
  --skip-files <a,b,c>           Comma-separated file names to exclude
  --include-folders <a,b,c>      Scan these folders even though they are ignored by default (node_modules, dist,
                                 build, out, bin, obj, target, vendor, packages, Pods, ... and dot-directories)
  --skip-tests                   Skip test folders and test-named files (scanned by default)
  --include-generated            Scan *.min.js / *.bundle.js (analyze skips them by default; malware scans them)
  --languages <a,b,c>            Comma-separated language filter, e.g. java,kotlin,flutter,swift
                                 (--no-llm also scans HTML/template files: .html .ejs .vue .gohtml ... A filter leaves them out
                                 unless it lists "html" or the extension, e.g. --languages go,html)

DIFF MODE  (analyze, malware)
  --only-diff                    Restrict Pass 1 to diff-changed chunks; full chunk set is still built for Pass 3
  --diff-base <ref>              Git ref to diff against (default: HEAD^; "staged" diffs the index against HEAD)

EXIT-CODE POLICY
  --fail-on <mode>                analyze: any (default) | valid | exploitable
                                   malware: any (default) | confirmed
                                   Reports on disk always contain every finding regardless of this flag —
                                   --fail-on only changes the process exit code.

EXAMPLES
  ubel-sast
  ubel-sast /path/to/project
  ubel-sast --only-diff --diff-base main
  ubel-sast --provider anthropic --model claude-haiku-4-5-20251001
  ubel-sast --no-llm                                         # offline, deterministic, free
  ubel-sast --no-llm --only-diff --fail-on exploitable       # CI gate with no secrets needed
  ubel-mal --fail-on confirmed
  ubel-mal --no-llm --rules-dir ./my-malware-rules          # offline signature scan + your own rules, no API key
  ubel-mal ./project --include-folders node_modules,dist     # sweep a dependency tree / build output
  ubel-sast --skip-tests --pack-size 16000
  ubel-chunk /path/to/project --max-chunk-size 8000

Full documentation (pipeline mechanics, token-cost breakdown, CI examples):
  sast/README.md`);
}

// ─── Unified entry point ────────────────────────────────────────────────────────
// Mirrors sca/main.js: a single exported `main` used both by the CLI
// wrappers and by programmatic callers.
//
//   CLI path (bin/sast.js, bin/mal.js):
//     process.argv.splice(2, 0, "analyze" | "malware");
//     import("../sast/main.js").then(({ main }) => main());
//   — exactly the same pattern bin/bun.js and bin/pnpm.js use against
//   ../sca/main.js.
//
//   Programmatic path (agent.js, platform.js, extension.js, MCP server):
//     import { main } from "./sast/main.js";
//     const { results } = await main({ projectRoot, mode: "malware", ...opts });
//   Never touches process.argv and never calls process.exit — it returns
//   the results (and report paths, if save_reports isn't disabled) instead.

export async function main(programmaticOptions) {

  // ════════════════════════════════════════════════════════════════════════════
  // PROGRAMMATIC PATH
  // ════════════════════════════════════════════════════════════════════════════
  if (programmaticOptions !== undefined && typeof programmaticOptions === "object") {
    const {
      projectRoot,
      mode         = "analyze",   // "analyze" | "malware"
      save_reports = true,
      ...opts
    } = programmaticOptions;

    opts.workingDir = projectRoot ? path.resolve(projectRoot) : path.resolve(process.cwd());
    if (opts.verify === undefined) opts.verify = true;
    if (mode === "analyze" && opts.taintTrace === undefined) opts.taintTrace = true;
    if (opts.skipSignals === undefined) opts.skipSignals = true;
    if (opts.failOn === undefined) opts.failOn = "any";

    // .ubel/ is only created when reports are saved, so a caller that passes
    // save_reports: false (a pure in-memory scan) gets no changes to its tree.
    if (save_reports) { ensureUbelIgnoreFiles(opts.workingDir); provisionAssetAt(opts.workingDir); }

    if (mode === "malware") {
      const results = await analyzeMalware([], opts);
      const report  = save_reports ? await writeMalwareReports(results, opts) : {};
      return { mode, results, ...report };
    }

    const results = await analyzeSast([], opts);
    const report  = save_reports ? await writeAnalyzeReports(results, opts) : {};
    return { mode, results, ...report };
  }

  // ════════════════════════════════════════════════════════════════════════════
  // CLI PATH
  // Called by: bin/sast.js (splices "analyze"), bin/mal.js (splices "malware")
  // ════════════════════════════════════════════════════════════════════════════
  const rawArgs = process.argv.slice(2);
  const [first, ...rest] = rawArgs;

  // Checked BEFORE any subcommand dispatch, and against the full arg list —
  // not just `first` — so --help/-h can never fall through to a real scan
  // just because it wasn't the very first token (e.g. `ubel-sast /path
  // --help`, `ubel-sast --provider x --help`, or `analyze --help` typed
  // directly). A help request must never silently trigger a real,
  // possibly billed, LLM-calling scan.
  if (rawArgs.includes('--help') || rawArgs.includes('-h')) {
    printUsage();
    return;
  }

  if (first === 'chunk')   { runChunkCommand(rest);   return; }
  if (first === 'analyze') { runAnalyzeCommand(rest); return; }
  if (first === 'malware') { runMalwareCommand(rest); return; }

  // Backward-compatible default: no subcommand given → run analyze directly,
  // treating all args (including a leading path) as analyze's own args.
  runAnalyzeCommand(rawArgs);
}

export { runChunkCommand, runAnalyzeCommand, runMalwareCommand, main as SAST_scan };