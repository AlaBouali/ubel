#!/usr/bin/env node
'use strict';
// ubel-mobile — static security scan of an Android .apk or iOS .ipa (also .xapk/.apks/.apkm split bundles).
// Hardcoded secrets, insecure storage / data handling and misconfigurations, mapped to OWASP MASVS.
// Pure Node built-ins: no third-party libraries and no external binaries (no aapt, apktool, jadx, otool …).

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath, pathToFileURL } from 'url';
import { ZipArchive } from './lib/zip.js';
import { analyzeApk, bundleSigning } from './lib/android.js';
import { mergeHardening } from './lib/elf_hardening.js';
import { isAab, aabModules, ModuleView, bundletoolVersion } from './lib/aab.js';
import { Notes, gap } from './lib/coverage.js';
import { analyzeIpa, findAppDir } from './lib/ios.js';
import { SecretScanner } from './lib/secrets.js';
import { mergeBehavior } from './lib/behavior.js';
import { mergeRemoteHosts } from '../binary/lib/hosts.js';
import { runOnlineChecks, onlineData } from './lib/online.js';
export { runOnlineChecks };
import { extractMobileDependencies, extractBundleDependencies, scanMobileDependencies, summarise } from './lib/dependencies.js';
import { NativeComponents } from './lib/native_components.js';
import { addAdvisoryFindings } from '../binary/lib/advisories.js';
import { enrichAdvisories } from './lib/threatintel.js';
export { extractMobileDependencies, scanMobileDependencies };
import { Findings } from './lib/findings.js';
import { SEVERITY_RANK, SEVERITIES } from './lib/rules.js';
import { ignoredTag } from '../canonical/marks.js';
import { buildPayload, buildHtml, complianceForMobileFinding, isMisconfigurationFinding, isSecretFinding, isVulnerabilityFinding, flattenFindings } from './lib/report.js';
import { loadPreviousReport } from '../cloud/lib/previous_report.js';
import { reportTimestamp, reportFileName, historyZipPath, updateLatestReportZip, atomicWriteFile, assetFor, generateReportId } from '../sca/report_naming.js';

import { writeCanonical, writeBundle, restoreNative, nativeBaseline } from '../canonical/index.js';
import { startScan } from '../integrations/minerva/session.js';
import { clearGate } from '../canonical/ignored.js';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TOOL_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8')).version;
const TAG = 'mobile';

const HELP = `
ubel-mobile — static security scan of a mobile app package (no third-party libraries, no external tools)

Usage:
  ubel-mobile <app.apk | app.aab | app.ipa | app.xapk | app.apks> [--working-dir <path>]
              [--min-severity critical|high|medium|low|info]
              [--fail-on critical|high|medium|low|info|none|<count>:<severity>]
              [--online] [--allow-partial] [--max-entry-mb <n>] [--verbose] [--quiet]

Looks for:
  • hardcoded secrets (API keys, tokens, private keys …) in code, resources, plists, bundled files and native libraries
  • known-vulnerable components bundled inside the native libraries (.so / Mach-O): OpenSSL, SQLite, curl … version banners (NVD), Go modules and Rust crates (OSV.dev)
  • insecure storage and data handling (backups, world-readable files, weak crypto, constant keys/IVs, bundled keystores/databases)
  • misconfigurations (debuggable builds, cleartext traffic, ATS exceptions, exported components, WebView settings,
    TLS validation bypasses, weak signing, missing binary hardening)

Nothing is executed. The app package is never uploaded; with --online, the hosts the app names are contacted (see below); when exact dependency identities and versions can be extracted, UBEL sends only their package URLs/versions to OSV.dev through the shared SCA engine. Components bundled inside native libraries are read with ubel-binary's detection and looked up the same way (C/C++ version banners as NVD CPE ids, Go modules and Rust crates as package URLs); a component whose version could not be read is listed, never reported as clean.

Every run writes report.mobile.json + report.mobile.html into a timestamped zip under
$HOME/.ubel/history/<asset_id>/<timestamp>.mobile.zip and always-overwritten copies to
.ubel/reports/latest.mobile.json and .ubel/reports/latest.mobile.html.

Options:
  --working-dir <path>   Directory whose .ubel/ folder receives the reports (default: cwd)
  --min-severity <s>     Drop findings below this severity from the report (default: info). Display only: the --fail-on gate always
                         looks at every finding, so a filtered report can never hide a failing build
  --fail-on <s>          Exit 2 when findings or dependency advisories at/above <s> exist; "none" disables the gate (always exit 0);
                         "5:high" tolerates five (default: critical)
  --online               Also run the checks that need the network (default: off). Contacts hosts named by the app, read-only, no redirects,
                         public DNS names only: assetlinks.json of every android:autoVerify host compared with the signing certificate;
                         one unauthenticated shallow read of a Firebase Realtime Database; one Remote Config fetch with the app's own API key.
                         A request that fails is a coverage gap (exit 3 unless --allow-partial)
  --allow-partial        Accept an incomplete analysis (something in the package could not be examined) instead of exiting 3
  --max-entry-mb <n>     Largest single file inside the package that is inflated and scanned (default: 256)
  --verbose / --quiet    More / less console output
Exit codes: 0 gate passed and the analysis was complete · 1 scan failed (file missing, unreadable or unsupported package, report not written)
            · 2 --fail-on gate tripped, or bad arguments · 3 gate passed but the analysis was incomplete (a clean result over partial coverage is
            not a pass); --allow-partial accepts it, --fail-on none always exits 0
`;

const VALID_SEVERITIES = new Set(SEVERITIES);

export function parseArgs(argv) {
  const args = { minSeverity: 'info', failOn: 'critical', verbose: false, quiet: false, allowPartial: false, online: false, maxEntryMb: 256, file: null };
  const bad = msg => { console.error(`${msg}\n`); console.log(HELP); process.exit(2); };
  const value = (flag, i) => { const v = argv[i + 1]; if (v === undefined || v.startsWith('--')) bad(`${flag} requires a value`); return v; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
    else if (a === '--working-dir') args.workingDir = value(a, i++);
    else if (a === '--min-severity') args.minSeverity = value(a, i++);
    else if (a === '--fail-on') args.failOn = value(a, i++);
    else if (a === '--max-entry-mb') args.maxEntryMb = Number(value(a, i++));
    else if (a === '--verbose') args.verbose = true;
    else if (a === '--quiet') args.quiet = true;
    else if (a === '--allow-partial') args.allowPartial = true;
    else if (a === '--online') args.online = true;
    else if (a.startsWith('--')) bad(`Unknown argument: ${a}`);
    else if (args.file === null) args.file = a;
    else bad(`Unexpected extra argument: ${a}`);
  }
  if (!args.file) bad('A package to scan is required (.apk, .aab, .ipa, .xapk, .apks)');
  if (!VALID_SEVERITIES.has(args.minSeverity)) bad(`--min-severity must be one of: ${SEVERITIES.join(', ')}`);
  if (!Number.isFinite(args.maxEntryMb) || args.maxEntryMb < 1 || args.maxEntryMb > 1024) bad('--max-entry-mb must be a number between 1 and 1024');
  args.failOnParsed = parseFailOn(args.failOn);
  if (!args.failOnParsed) bad(`--fail-on must be "none", one of: ${SEVERITIES.join(', ')}, or "<count>:<severity>" (got "${args.failOn}")`);
  return args;
}

function severityRank(value) {
  const severity = String(value || '').toLowerCase();
  return SEVERITY_RANK[severity === 'moderate' ? 'medium' : severity] ?? 4;
}

export function parseFailOn(v) {
  if (v === 'none') return { mode: 'none' };
  const m = /^(\d+):([a-z]+)$/.exec(v);
  if (m) return VALID_SEVERITIES.has(m[2]) ? { mode: 'threshold', count: Number(m[1]), severity: m[2] } : null;
  return VALID_SEVERITIES.has(v) ? { mode: 'severity', severity: v } : null;
}

/**
 * The CI gate. Pure, so the exit-code contract can be tested without a package.
 *   2  the gate tripped: findings + dependency advisories at or above the severity exceed what --fail-on tolerates
 *   3  the gate did not trip but the analysis was incomplete (`gaps`) and --allow-partial was not given
 *   0  otherwise; --fail-on none always yields 0.
 * `findings` must be the UNFILTERED list: --min-severity shapes the report, never the gate. Advisories whose severity OSV did not give
 * are counted as `unrated` and only trip a --fail-on info gate (the long-standing behaviour), but they are always reported.
 */
export function evaluateGate({ failOn, findings = [], dependencies = [], gaps = [], allowPartial = false }) {
  const incomplete = gaps.length > 0;
  const out = { fail_on: failOn.mode === 'none' ? 'none' : failOn.mode === 'threshold' ? `${failOn.count}:${failOn.severity}` : failOn.severity,
    hits: 0, tolerated: failOn.mode === 'threshold' ? failOn.count : 0, unrated_advisories: 0, tripped: false, incomplete, gaps: gaps.length, allow_partial: !!allowPartial, exit_code: 0 };
  for (const dep of dependencies) for (const v of dep.vulnerabilities || []) if (!(String(v.severity || '').toLowerCase() in SEVERITY_RANK) && String(v.severity || '').toLowerCase() !== 'moderate') out.unrated_advisories++;
  if (failOn.mode === 'none') return out;
  const limit = SEVERITY_RANK[failOn.severity];
  const staticHits = findings.filter(x => (SEVERITY_RANK[x.severity] ?? 4) <= limit).length;
  const dependencyHits = dependencies.reduce((n, dep) => n + (dep.vulnerabilities || []).filter(v => severityRank(v.severity) <= limit).length, 0);
  out.hits = staticHits + dependencyHits;
  out.tripped = out.hits > out.tolerated;
  out.exit_code = out.tripped ? 2 : (incomplete && !allowPartial ? 3 : 0);
  return out;
}

function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(4 * 1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

/**
 * An App Bundle is a set of modules. Each is analysed as an APK (ModuleView presents it that way); the base module becomes the app, and the
 * other modules (dynamic features, asset packs) are folded into its summary so the report still describes one app. Their findings keep a
 * `<module>!` artifact prefix. Signing is read once, from the bundle's own META-INF (jar signature with the upload key).
 */
function scanAab(zip, { findings, notes, apps, dependencies, newScanner, limits, log, components }) {
  const modules = aabModules(zip);
  if (!modules.length) throw new Error('App Bundle has no module with a manifest/AndroidManifest.xml');
  const baseName = modules.includes('base') ? 'base' : modules[0];
  let base = null;
  for (const m of modules) {
    const isBase = m === baseName;
    const view = new ModuleView(zip, m);
    log(`Bundle module: ${m}`);
    let app;
    try {
      app = analyzeApk(view, { findings, notes, newScanner, prefix: `${m}!`, module: m, featureModule: !isBase, limits, components });
    } catch (err) {
      if (isBase) throw new Error(`base module ${m}: ${err.message}`);
      gap(notes, `${m}: module not analysed (${err.message}).`);
      continue;
    }
    dependencies.push(...extractMobileDependencies(view, { platform: 'android', prefix: `${m}!`, appSummary: app }));
    delete app._detected_dependencies;
    if (isBase) { base = app; base.modules = [{ name: m, type: 'base', dex_files: [...app.dex_files], native_libs: app.native_libs.length }]; apps.push(app); }
    else {
      const hasCode = app.dex_files.length > 0 || Object.values(app.components).some(c => c > 0);
      base.modules.push({ name: m, type: hasCode ? 'feature' : 'asset-pack', dex_files: [...app.dex_files], native_libs: app.native_libs.length });
      for (const k of Object.keys(base.components)) base.components[k] += app.components[k];
      base.permissions = [...new Set([...base.permissions, ...app.permissions])];
      base.dex_files.push(...app.dex_files.map(f => `${m}!${f}`));
      base.native_libs = [...new Set([...base.native_libs, ...app.native_libs])];
      base.native_hardening = mergeHardening(base.native_hardening, app.native_hardening);
      base.libraries = [...base.libraries, ...app.libraries.filter(l => !base.libraries.some(b => b.name === l.name && b.version === l.version))];
      base.frameworks = [...new Set([...base.frameworks, ...app.frameworks])];
      base.protections = [...base.protections, ...(app.protections || []).filter(p => !base.protections.some(b => b.name === p.name))];
      base.behavior = mergeBehavior(base.behavior, app.behavior);
      base.remote_hosts = mergeRemoteHosts(base.remote_hosts, app.remote_hosts);
      if (!base.remote_hosts) delete base.remote_hosts;
      const bo = onlineData(base), fo = onlineData(app);
      fo.verifyHosts.forEach(h => bo.verifyHosts.add(h)); fo.dbUrls.forEach(u => bo.dbUrls.add(u));
    }
  }
  if (!base) throw new Error('no analysable module in the App Bundle');
  const version = bundletoolVersion(zip);
  if (version) base.bundletool_version = version;
  const deps = extractBundleDependencies(zip);
  dependencies.push(...deps.records);
  if (deps.unreadable) gap(notes, 'BUNDLE-METADATA dependency list is present but unreadable; dependencies were not enumerated from it.');
  bundleSigning(zip, { findings, base: { app: base.package }, at: n => n, app: base });
}

/**
 * Scans one package and returns { findings, apps, dependencies, nativeComponents, notes, target }. Never writes files.
 * `dependencies` are the package's own (Maven, SwiftPM, CocoaPods); `nativeComponents` are the components found INSIDE its native libraries
 * (version banners, Go modules, Rust crates) and are empty unless `opts.nativeScanner` — ubel-binary's `scanEmbeddedComponents` — is given.
 * @param {string} file
 * @param {{maxEntryMb?:number, log?:(m:string)=>void, nativeScanner?:Function}} [opts]
 */
export function scanPackage(file, opts = {}) {
  const log = opts.log || (() => {});
  const st = fs.statSync(file);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  const limits = {};
  const zipOpts = { maxEntryBytes: (opts.maxEntryMb || 256) * 1024 * 1024 };
  const findings = new Findings();
  const notes = new Notes();
  const apps = [];
  const dependencies = [];
  const newScanner = base => new SecretScanner(findings, base);
  // components bundled inside the native libraries (OpenSSL / SQLite / curl banners, Go modules, Rust crates): ubel-binary's detection, injected
  // by the CLI (opts.nativeScanner); a library caller that passes none gets the scan it always had
  const components = new NativeComponents(opts.nativeScanner);
  let kind;
  const zip = new ZipArchive(file, zipOpts);
  try {
    if (zip.duplicateNames.length) gap(notes, `The archive contains ${zip.duplicateNames.length} duplicate entry name(s) (e.g. ${zip.duplicateNames[0]}); only the first of each was analysed. Duplicate names are a known package-tampering trick.`);
    if (isAab(zip)) {
      kind = 'aab'; log('Android App Bundle detected');
      scanAab(zip, { findings, notes, apps, dependencies, newScanner, limits, log, components });
    } else if (zip.has('AndroidManifest.xml')) {
      kind = 'apk'; log('Android package detected');
      const app = analyzeApk(zip, { findings, notes, newScanner, limits, components });
      apps.push(app);
      dependencies.push(...extractMobileDependencies(zip, { platform: 'android', appSummary: app }));
      delete app._detected_dependencies;
    } else if (findAppDir(zip)) {
      kind = 'ipa'; log('iOS package detected');
      const app = analyzeIpa(zip, { findings, notes, newScanner, limits, components });
      apps.push(app);
      dependencies.push(...extractMobileDependencies(zip, { platform: 'ios', appSummary: app }));
    } else {
      const nested = zip.find(/\.apk$/i).filter(e => !/\//.test(e.name) || /^(splits|config)\//i.test(e.name) || true).slice(0, 20);
      if (!nested.length) throw new Error('not an Android (.apk, .aab) or iOS (.ipa) package: no AndroidManifest.xml, no bundle module, no Payload/*.app and no nested .apk found');
      kind = 'apk-bundle';
      for (const e of nested) {
        log(`Nested APK: ${e.name}`);
        try {
          const inner = new ZipArchive(zip.read(e, 1024 * 1024 * 1024), zipOpts);
          if (!inner.has('AndroidManifest.xml')) { notes.push(`${e.name}: no AndroidManifest.xml (resource-only split).`); continue; }
          const app = analyzeApk(inner, { findings, notes, newScanner, prefix: `${e.name}!`, limits, components });
          apps.push(app);
          dependencies.push(...extractMobileDependencies(inner, { platform: 'android', prefix: `${e.name}!`, appSummary: app }));
          delete app._detected_dependencies;
        } catch (err) { gap(notes, `${e.name}: not analysed (${err.message}).`); }
      }
      if (!apps.length) throw new Error('no analysable APK inside the bundle');
    }
  } finally { zip.close(); }
  return { findings, apps, dependencies, nativeComponents: components.records, notes, target: { file: path.basename(file), kind, size_bytes: st.size, sha256: sha256File(file) } };
}

/**
 * Every issue of an earlier report as one flat list. Reports written before the vulnerabilities / secrets / misconfigurations
 * split carry a single `findings` array (which already held all three kinds); newer ones carry the three disjoint lists.
 * Returns null when the report has neither.
 */
function previousIssues(report) {
  if (Array.isArray(report?.findings)) return report.findings;
  if (['vulnerabilities', 'secrets', 'misconfigurations'].some(k => Array.isArray(report?.[k]))) return flattenFindings(report);
  return null;
}

/**
 * What a report is about, for deciding whether two reports may be diffed: the app ids (package / bundle id / name), and for a
 * binary also its format. Every run in one working directory shares an asset id, so the history folder mixes reports of
 * different targets; this is how the right baseline is told apart from another target's report.
 */
export function reportIdentity(report) {
  const apps = report?.apps || [];
  if (apps.some(a => a.platform === 'mcp')) return `mcp:${report?.tool || ''}:${report?.target?.identity || ''}`;       // one identity per scanner and scan scope, so a rescan diffs against the last of the same kind
  const pkg = apps.find(a => a.platform === 'package');
  if (pkg) return `package:${pkg.ecosystem || ''}:${pkg.name}`;                    // one identity for every version of a package, so a rescan of another version diffs against the last
  const ids = apps.map(a => a.package || a.bundle_id || a.name).sort().join(',');
  return apps.length && apps.every(a => a.platform === 'binary') ? `${ids}|${report?.target?.kind || ''}` : ids;
}

export function diffReports(prev, current) {
  const previousList = prev && previousIssues(prev.report);
  if (!previousList) return null;
  if (reportIdentity(prev.report) !== reportIdentity(current)) return null;

  const keyOf = f => String(f.fingerprint || [f.rule || '', f.artifact || '', f.line || '', f.title || ''].join('|'));
  const normalize = f => ({
    ...f,
    compliance: f.compliance && Array.isArray(f.compliance.frameworks)
      ? f.compliance
      : complianceForMobileFinding(f),
  });
  const previousFindings = previousList.map(normalize);
  const currentFindings = flattenFindings(current).map(normalize);
  const brief = f => ({
    fingerprint: keyOf(f), rule: f.rule, severity: f.severity, title: f.title,
    artifact: f.artifact, line: f.line, app: f.app,
    masvs: f.masvs, cwe: f.cwe,
    ...(f.component ? { component: f.component } : {}),          // the third-party component of a dependency advisory (binary/lib/advisories.js)
  });
  const compare = (before, after) => {
    const beforeMap = new Map(before.map(f => [keyOf(f), f]));
    const afterMap = new Map(after.map(f => [keyOf(f), f]));
    return {
      new: after.filter(f => !beforeMap.has(keyOf(f))).map(brief),
      unchanged: after.filter(f => beforeMap.has(keyOf(f))).map(brief),
      removed: before.filter(f => !afterMap.has(keyOf(f))).map(brief),
    };
  };
  // Three disjoint groups, matching the report's Vulnerabilities / Secrets / Misconfigurations tabs: an issue is in exactly one.
  // Classification is by rule id (not a stored field) so reports from before the split diff correctly too.
  const vulnerabilities = compare(previousFindings.filter(isVulnerabilityFinding), currentFindings.filter(isVulnerabilityFinding));
  const secrets = compare(previousFindings.filter(isSecretFinding), currentFindings.filter(isSecretFinding));
  const misconfigs = compare(previousFindings.filter(isMisconfigurationFinding), currentFindings.filter(isMisconfigurationFinding));

  // Build the same per-framework New / Existing / Resolved comparison used by
  // SCA. A framework entry contains the mapped finding and the control IDs.
  const complianceByFramework = list => {
    const frameworks = new Map();
    for (const finding of list) {
      for (const fw of finding.compliance?.frameworks || []) {
        if (!frameworks.has(fw.name)) frameworks.set(fw.name, { name: fw.name, version: fw.version || null, items: new Map() });
        const entry = frameworks.get(fw.name);
        const key = keyOf(finding);
        const controls = [...new Set((fw.controls || []).map(c => c.id).filter(Boolean))].sort();
        const item = {
          kind: isSecretFinding(finding) ? 'secret' : isMisconfigurationFinding(finding) ? 'misconfig' : 'vulnerability',
          id: finding.rule || key, severity: finding.severity, title: finding.title,
          where: (finding.artifact || '') + (finding.line ? ':' + finding.line : ''),
          controls: controls.join(', '),
        };
        if (entry.items.has(key)) {
          const prior = entry.items.get(key);
          item.controls = [...new Set([...(prior.controls ? prior.controls.split(', ') : []), ...controls])].sort().join(', ');
        }
        entry.items.set(key, item);
      }
    }
    return frameworks;
  };
  const beforeCompliance = complianceByFramework(previousFindings);
  const afterCompliance = complianceByFramework(currentFindings);
  const frameworkNames = new Set([...beforeCompliance.keys(), ...afterCompliance.keys()]);
  const complianceFrameworks = [...frameworkNames].sort().map(name => {
    const beforeFw = beforeCompliance.get(name);
    const afterFw = afterCompliance.get(name);
    const before = beforeFw ? beforeFw.items : new Map();
    const after = afterFw ? afterFw.items : new Map();
    return {
      name,
      version: (afterFw && afterFw.version) || (beforeFw && beforeFw.version) || null,
      new: [...after.entries()].filter(([key]) => !before.has(key)).map(([, value]) => value),
      unchanged: [...after.entries()].filter(([key]) => before.has(key)).map(([, value]) => value),
      removed: [...before.entries()].filter(([key]) => !after.has(key)).map(([, value]) => value),
    };
  });

  const counts = {
    new_vulnerabilities: vulnerabilities.new.length, unchanged_vulnerabilities: vulnerabilities.unchanged.length, fixed_vulnerabilities: vulnerabilities.removed.length,
    new_secrets: secrets.new.length, unchanged_secrets: secrets.unchanged.length, removed_secrets: secrets.removed.length,
    new_misconfigs: misconfigs.new.length, unchanged_misconfigs: misconfigs.unchanged.length, fixed_misconfigs: misconfigs.removed.length,
  };
  return {
    enabled: true,
    previous: {
      file: prev.file || null,
      report_id: prev.report.report_id || null,
      generated_at: prev.report.generated_at || null,
    },
    previous_file: prev.file || null,
    previous_report_id: prev.report.report_id || null,
    previous_generated_at: prev.report.generated_at || null,
    vulnerabilities, secrets, misconfigs, counts,
    compliance: { frameworks: complianceFrameworks, includes_secrets: true },
  };
}

/** Writes report.mobile.json / .html: latest copies under .ubel/reports and a timestamped bundle in the history. */
async function resolveDependencies(scan, notes, args) {
  const log = args.quiet ? () => {} : m => console.log(m);
  const dependencyScan = await scanMobileDependencies(scan.dependencies || [], { log });
  scan.dependencies = dependencyScan.dependencies;
  scan.dependencySummary = dependencyScan.summary;
  // A failed advisory lookup is a coverage gap, not a clean result (same fail-closed rule as the rest of UBEL).
  if (dependencyScan.lookup_error) gap(notes, `Mobile dependency OSV lookup was incomplete: ${dependencyScan.lookup_error}`);
  if (dependencyScan.summary.lookup_errors) gap(notes, `${dependencyScan.summary.lookup_errors} mobile dependency record(s) could not be fully checked against OSV.dev; see the Dependencies tab.`);

  // Components bundled inside the native libraries (C/C++ version banners → NVD, Go modules / Rust crates → OSV.dev): looked up exactly like
  // the ones of a standalone `ubel-binary` scan and listed in the same Dependencies tab.
  scan.nativeDependencies = [];
  const nativeRecords = scan.nativeComponents || [];
  // CISA KEV + FIRST EPSS for every advisory found (the app's own dependencies and the native components), once, after both lookups: as in the SCA report
  const addThreatIntel = async () => { const intel = await enrichAdvisories(scan.dependencies, { log }); if (intel) scan.dependencySummary.threat_intel = intel; };
  if (!nativeRecords.length) { await addThreatIntel(); return; }
  const { scanBinaryDependencies } = await import('../binary/lib/deps.js');         // loaded only when there is something to look up (it pulls in the SCA engine)
  const native = await scanBinaryDependencies(nativeRecords, { log });
  if (native.lookup_error) gap(notes, `Native library component lookup was incomplete: ${native.lookup_error}`);
  if (native.summary.lookup_errors) gap(notes, `${native.summary.lookup_errors} component(s) bundled in native libraries could not be fully checked against NVD / OSV.dev; see the Dependencies tab.`);
  scan.nativeDependencies = native.dependencies;
  scan.dependencies = [...scan.dependencies, ...native.dependencies];
  const summary = summarise(scan.dependencies);
  summary.queryable += native.dependencies.filter(d => !d.purl && d.cpe && d.lookup_status !== 'not_queryable').length;     // summarise() counts PURLs only
  scan.dependencySummary = summary;
  await addThreatIntel();
}

// The asset of a mobile scan: the app id (the file name when the package states none).
const appSubject = (scan, file) => [...new Set(scan.apps.map(a => a.package || a.bundle_id).filter(Boolean))].sort().join(', ') || path.basename(file);

async function writeReports(meta, scan, notes, args) {
  const ts = reportTimestamp(new Date());
  const workingDir = args.workingDir ? path.resolve(args.workingDir) : process.cwd();
  const latestDir = path.join(workingDir, '.ubel', 'reports');
  fs.mkdirSync(latestDir, { recursive: true });
  const asset = assetFor(TAG, path.join(workingDir, '.ubel'), undefined, { subject: appSubject(scan, args.file) });
  const zipPath = historyZipPath(ts, TAG, asset.asset_id);
  const jsonName = reportFileName('report', TAG, 'json');

  const base = {
    generated_at: new Date().toISOString(), tool_version: TOOL_VERSION, min_severity: args.minSeverity, hidden_by_filter: meta.hidden, gate: meta.gate,
    report_id: generateReportId(TAG, asset.asset_id), asset_id: asset.asset_id, asset_name: asset.asset_name, asset_type: asset.asset_type, machine_id: asset.machine_id,
  };
  let payload = buildPayload({ meta: base, target: scan.target, apps: scan.apps, findings: scan.findings, dependencies: scan.dependencies, dependencySummary: scan.dependencySummary, notes, diffs: null });
  const previous = await loadPreviousReport(zipPath, TAG, jsonName, r => { const n = restoreNative(r); return !!n && reportIdentity(n) === reportIdentity(payload); });   // zips hold the canonical report
  const nativePrev = nativeBaseline(previous);   // the module's own payload shape, for its native diff logic
  payload = buildPayload({ meta: base, target: scan.target, apps: scan.apps, findings: scan.findings, dependencies: scan.dependencies, dependencySummary: scan.dependencySummary, notes, diffs: diffReports(nativePrev, payload) });

  // The module's own JSON / HTML are not written: the canonical JSON + HTML are the report (latest.<tag>.* and the zip's report.<tag>.*).
  const canonical = await writeCanonical({ payload, tag: TAG, cli: 'ubel-mobile', cwd: workingDir, latestDir, atomicWrite: atomicWriteFile, previous });
  clearGate(meta.gate, canonical.verdict);
  await writeBundle({ zipPath, entries: canonical, atomicWrite: atomicWriteFile, cli: 'ubel-mobile' });
  updateLatestReportZip(zipPath, TAG);
  console.log(`[ubel-mobile] Bundle      : ${zipPath}`);
  return payload;
}

export async function main() {
  const args = parseArgs(process.argv.slice(2));
  const file = path.resolve(args.file);
  if (!fs.existsSync(file)) { console.error(`File not found: ${file}`); process.exitCode = 1; return; }
  const log = args.verbose ? m => console.log(m) : () => {};
  // ubel-binary's component reader, for the libraries inside the package. Loaded here rather than imported at the top: ubel-binary imports this
  // module, and a failure to load it must not stop the scan — it becomes a coverage gap below instead.
  let nativeScanner = null, nativeLoadError = null;
  try { ({ scanEmbeddedComponents: nativeScanner } = await import('../binary/index.js')); }
  catch (e) { nativeLoadError = e.message; }
  let scan;
  try { scan = scanPackage(file, { maxEntryMb: args.maxEntryMb, log, nativeScanner }); }
  catch (e) { console.error(`[ubel-mobile] ${e.message}`); process.exitCode = 1; return; }
  await startScan(TAG, args.workingDir, { subject: appSubject(scan, file) });
  if (nativeLoadError) gap(scan.notes, `ubel-binary's component reader could not be loaded (${nativeLoadError}); components bundled in the native libraries were not looked up.`);

  if (args.online) {
    if (!args.quiet) console.log('[ubel-mobile] --online: contacting hosts named by the app (assetlinks.json, Firebase). Read-only; no credentials are sent.');
    await runOnlineChecks(scan.apps, { findings: scan.findings, notes: scan.notes, newScanner: b => new SecretScanner(scan.findings, b), log });
  }
  // The gate is evaluated on EVERY finding; --min-severity only decides what the report shows.
  const everything = scan.findings.list.slice();
  const rank = SEVERITY_RANK[args.minSeverity];
  scan.findings.list = everything.filter(f => (SEVERITY_RANK[f.severity] ?? 4) <= rank);
  let hidden = everything.length - scan.findings.list.length;
  await resolveDependencies(scan, scan.notes, args);
  // Advisories of the components bundled in native libraries become findings too (counts, risk rating, Vulnerabilities tab, diff against the
  // previous run), exactly as in ubel-binary. They are added AFTER the gate's list was taken: evaluateGate() counts dependency advisories itself,
  // so feeding both would count every advisory twice.
  const only = scan.apps.length === 1 ? (scan.apps[0].package || scan.apps[0].bundle_id) : undefined;
  const advisoryFindings = addAdvisoryFindings(scan.findings, scan.nativeDependencies || [], { app: only });
  if (advisoryFindings.length) {
    scan.findings.list = scan.findings.list.filter(f => (SEVERITY_RANK[f.severity] ?? 4) <= rank);
    hidden = everything.length + advisoryFindings.length - scan.findings.list.length;
  }
  const gate = evaluateGate({ failOn: args.failOnParsed, findings: everything, dependencies: scan.dependencies, gaps: scan.notes.gaps || [], allowPartial: args.allowPartial });
  const payload = await writeReports({ hidden, gate }, scan, scan.notes, args);

  if (!args.quiet) {
    const c = payload.summary.counts;
    console.log(`\n=== Mobile security scan: ${payload.apps.map(a => a.package || a.bundle_id).join(', ')} ===`);
    const bc = payload.summary.by_category;
    console.log(`Issues: ${payload.summary.total}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
    console.log(`  Vulnerabilities: ${bc.vulnerabilities}  ·  Secrets: ${bc.secrets}  ·  Misconfigurations: ${bc.misconfigurations}`);
    const ds = payload.dependency_summary || {};
    console.log(`Dependencies: ${ds.total || 0} detected, ${ds.queryable || 0} queried, ${ds.vulnerable_dependencies || 0} with known vulnerabilities (${ds.vulnerabilities || 0} advisory matches)`);
    const issues = flattenFindings(payload);
    for (const f of issues.filter(x => x.severity !== 'info').slice(0, 40)) console.log(`  [${f.severity.toUpperCase()}] ${f.title} — ${f.artifact}${ignoredTag(f)}`);
    for (const n of payload.analysis_notes) console.log(`  note: ${n}`);
  }
  // One line on stderr whatever --quiet says: a CI log must say why the job went red (or amber).
  if (gate.exit_code === 2) console.error(`[ubel-mobile] gate FAILED: ${gate.hits} issue(s) at or above ${args.failOnParsed.severity}${gate.tolerated ? ` (${gate.tolerated} tolerated)` : ''} (--fail-on ${gate.fail_on})${hidden ? `; ${hidden} lower-severity finding(s) are hidden from the report by --min-severity` : ''}.`);
  else if (gate.exit_code === 3) console.error(`[ubel-mobile] gate INCOMPLETE: nothing tripped --fail-on ${gate.fail_on}, but ${gate.gaps} part(s) of the package could not be analysed, so a clean result is not proof of a clean app (exit 3; --allow-partial accepts this). See analysis_notes in the report.`);
  else if (gate.incomplete && gate.exit_code === 0 && args.failOnParsed.mode !== 'none') console.error(`[ubel-mobile] note: analysis incomplete in ${gate.gaps} place(s); accepted via --allow-partial.`);
  if (gate.unrated_advisories) console.error(`[ubel-mobile] note: ${gate.unrated_advisories} dependency advisor${gate.unrated_advisories === 1 ? 'y has' : 'ies have'} no severity from OSV and only count against --fail-on info.`);
  process.exitCode = gate.exit_code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(err => { console.error('Fatal error:', err.stack || err.message); process.exitCode = 1; });
}
