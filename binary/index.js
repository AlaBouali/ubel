#!/usr/bin/env node
'use strict';
// ubel-binary — static security scan of a native executable or library (ELF, Mach-O, PE), including Go, npm-based (pkg, SEA, Bun) and Python-based (PyInstaller) binaries.
// Build-hardening misconfigurations and hardcoded secrets, reported like ubel-mobile (report.binary.json + report.binary.html).
// Reuses the ELF / Mach-O readers, rules, findings, secret scanner, report and --fail-on gate of ubel-mobile.
// Pure Node built-ins: no third-party libraries and no external binaries. Nothing is executed or loaded.

import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath, pathToFileURL } from 'url';
import { isElf, parseElf } from '../mobile/lib/elf.js';
import { hardeningRecord, evaluateRecords, groupFailures, summarizeHardening, UNSAFE_COPY } from '../mobile/lib/elf_hardening.js';
import { isMachO, parseMachO, sectionBuffers } from '../mobile/lib/macho.js';
import { isPe, parsePe } from './lib/pe.js';
import { elfSections } from './lib/elfsections.js';
import { detectBanners, cargoAuditable, cargoRecords, cratesFromStrings } from './lib/components.js';
import { goBuildInfo, goRecords, goSummary, goNotes } from './lib/go.js';
import { analyzeNpm } from './lib/npm.js';
import { analyzePython } from './lib/python.js';
import { scanBinaryDependencies } from './lib/deps.js';
export { scanBinaryDependencies };           // the lookup of a component list (NVD for CPE records, OSV.dev for PURLs), for callers of scanEmbeddedComponents()
import { addAdvisoryFindings } from './lib/advisories.js';
import { BehaviorBuilder, sourceOwner } from './lib/behavior.js';
import { RemoteHostCollector } from './lib/hosts.js';
import { goFunctionNames } from './lib/gosyms.js';
import { elfCallSites, peCallSites } from './lib/callsites.js';
import { asciiStrings, utf16Strings } from '../mobile/lib/strings.js';
import { SecretScanner } from '../mobile/lib/secrets.js';
import { Findings } from '../mobile/lib/findings.js';
import { Notes, gap } from '../mobile/lib/coverage.js';
import { SEVERITY_RANK, SEVERITIES } from '../mobile/lib/rules.js';
import { ignoredTag } from '../canonical/marks.js';
import { buildPayload, buildHtml, flattenFindings } from '../mobile/lib/report.js';
import { parseFailOn, evaluateGate, diffReports, reportIdentity } from '../mobile/index.js';
import { loadPreviousReport } from '../cloud/lib/previous_report.js';
import { reportTimestamp, reportFileName, historyZipPath, updateLatestReportZip, atomicWriteFile, assetFor, generateReportId } from '../sca/report_naming.js';

import { writeCanonical, writeBundle, restoreNative, nativeBaseline } from '../canonical/index.js';
import { startScan } from '../integrations/minerva/session.js';
import { clearGate } from '../canonical/ignored.js';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TOOL_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8')).version;
const TAG = 'binary';
const MB = 1024 * 1024;

const HELP = `
ubel-binary — static security scan of a native binary (no third-party libraries, no external tools)

Usage:
  ubel-binary <binary> [--working-dir <path>]
              [--min-severity critical|high|medium|low|info]
              [--fail-on critical|high|medium|low|info|none|<count>:<severity>]
              [--allow-partial] [--max-size-mb <n>] [--verbose] [--quiet]

Supported: ELF (Linux, Android), Mach-O (macOS, iOS; thin and fat) and PE (Windows .exe/.dll). The format is detected from the file's magic bytes.

Looks for:
  • missing build hardening — ELF: PIE, NX, W+X segments, RELRO, canary, FORTIFY, text relocations, RPATH, stripped / static ·
    Mach-O: PIE, executable stack, canary, code signature, hardened runtime, dangerous entitlements (get-task-allow …) ·
    PE: ASLR, high-entropy ASLR, DEP, CFG, SafeSEH, /GS cookie, W+X sections, Authenticode presence
  • risky imports (gets, strcpy, system, mktemp, MD5/SHA-1/DES/RC4 …) — heuristics from the import table
  • hardcoded secrets in the binary's strings
  • known-vulnerable components: version banners of C/C++ libraries (OpenSSL, zlib, libcurl, SQLite, libpng, FFmpeg …) are checked
    against NVD; Go build info (1.13+) and cargo-auditable / Rust crate paths against OSV.dev. Only the component names and versions are sent.
  • packaged applications: Go binaries; npm-based ones (pkg, Node.js SEA, Bun --compile) with their bundled npm packages and Node.js runtime;
    Python-based ones (PyInstaller) with their bundled PyPI packages, interpreter and shared libraries — read in memory, nothing is run.

It does NOT look for unknown memory-corruption bugs (that needs disassembly and data-flow analysis). A version banner shows that
library code is in the file, not that the vulnerable function is reachable. Nothing is executed.

Every run writes report.binary.json + report.binary.html into a timestamped zip under
$HOME/.ubel/history/<asset_id>/<timestamp>.binary.zip and always-overwritten copies to
.ubel/reports/latest.binary.json and .ubel/reports/latest.binary.html.

Exit codes: 0 gate passed and analysis complete · 1 scan failed (file missing, unreadable or unsupported format) ·
            2 --fail-on gate tripped, or bad arguments · 3 gate passed but the analysis was incomplete (--allow-partial accepts it)
`;

const VALID_SEVERITIES = new Set(SEVERITIES);

export function parseArgs(argv) {
  const args = { minSeverity: 'info', failOn: 'critical', verbose: false, quiet: false, allowPartial: false, maxSizeMb: 512, file: null };
  const bad = msg => { console.error(`${msg}\n`); console.log(HELP); process.exit(2); };
  const value = (flag, i) => { const v = argv[i + 1]; if (v === undefined || v.startsWith('--')) bad(`${flag} requires a value`); return v; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
    else if (a === '--working-dir') args.workingDir = value(a, i++);
    else if (a === '--min-severity') args.minSeverity = value(a, i++);
    else if (a === '--fail-on') args.failOn = value(a, i++);
    else if (a === '--max-size-mb') args.maxSizeMb = Number(value(a, i++));
    else if (a === '--verbose') args.verbose = true;
    else if (a === '--quiet') args.quiet = true;
    else if (a === '--allow-partial') args.allowPartial = true;
    else if (a.startsWith('--')) bad(`Unknown argument: ${a}`);
    else if (args.file === null) args.file = a;
    else bad(`Unexpected extra argument: ${a}`);
  }
  if (!args.file) bad('A binary to scan is required (ELF or Mach-O)');
  if (!VALID_SEVERITIES.has(args.minSeverity)) bad(`--min-severity must be one of: ${SEVERITIES.join(', ')}`);
  if (!Number.isFinite(args.maxSizeMb) || args.maxSizeMb < 1 || args.maxSizeMb > 2048) bad('--max-size-mb must be a number between 1 and 2048');
  args.failOnParsed = parseFailOn(args.failOn);
  if (!args.failOnParsed) bad(`--fail-on must be "none", one of: ${SEVERITIES.join(', ')}, or "<count>:<severity>" (got "${args.failOn}")`);
  return args;
}

/** 'elf' | 'macho' | 'pe' | null, from the magic bytes only (the extension is never trusted). */
export function sniffFormat(buf) {
  if (isElf(buf)) return 'elf';
  if (isMachO(buf)) return 'macho';
  if (isPe(buf)) return 'pe';
  return null;
}

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
const STR_OPTS = { min: 8, max: 2048, limit: 400000 };

// ── risky imports: heuristics from the import table (presence of a call is not proof of an exploitable call site) ──────────────
const RISKY = [
  ['binary.risky.gets',           'gets() cannot be used safely: it has no length limit.',                                  'high',   n => n === 'gets' || n === '_getws'],
  ['binary.risky.unbounded_copy', 'Unbounded string copy / format functions are imported; each call site must be checked.',  'medium', n => /^(strcpy|strcat|stpcpy|sprintf|vsprintf|wcscpy|wcscat|_mbscpy|_mbscat|(lstrcpy|lstrcat|wsprintf|StrCpy|StrCat)[AW]?)$/.test(n)],
  ['binary.risky.cmd_exec',       'Functions that hand a string to a shell are imported.',                                   'medium', n => /^(system|popen|_popen|_wsystem|_wpopen|WinExec)$/.test(n)],
  ['binary.risky.insecure_tmp',   'Predictable temporary-file name functions are imported (race / symlink attacks).',        'medium', n => /^(mktemp|tmpnam|tempnam|_mktemp|_wmktemp)$/.test(n)],
  ['binary.risky.weak_crypto',    'Broken or weak cryptographic primitives are imported.',                                   'medium', n => /^(MD4|MD4_Init|MD5|MD5_Init|MD5_Update|MD5_Final|SHA1|SHA1_Init|SHA1_Update|SHA1_Final|DES_\w+|RC4|RC4_set_key|RC2_\w+|BF_\w+|EVP_(md4|md5|sha1|rc4|rc2|des_\w+|bf_\w+)|CC_MD5|CC_MD5_Init|CC_SHA1|CC_SHA1_Init)$/.test(n)],
];
function riskyImports(importNames, { findings, base, name, stripUnderscore = false }) {
  const names = [...new Set([...importNames].map(n => (stripUnderscore ? n.replace(/^_/, '') : n)))];
  for (const [rule, text, confidence, test] of RISKY) {
    const hit = names.filter(test).sort();
    if (hit.length) findings.add(rule, { ...base, artifact: name, key: rule, description: text, confidence, evidence: hit.slice(0, 12).map(h => `imports ${h}`) });
  }
}

// ── behavior: what the file can do (see lib/behavior.js; an inventory of what is linked or referenced, not of call sites) ──────────
// Imports are added by each format's analyzer; Go function names, Rust paths and packaged-application text are added where those are read.
// `ctx.behavior` is turned into `app.behavior` once the whole file has been analysed (scanBinary).
function addBehavior(ctx, imports, { readable = true, windows = false, macho = false, providers = null, sites = null, extra = [] }) {
  const { notes, name } = ctx;
  const list = [...imports];
  const hit = ctx.behavior.addImports(list, { windows, macho, providers, sites });
  ctx.importCount = (ctx.importCount || 0) + list.length;
  if (hit && !sites && (windows || !macho)) notes.push(`${name}: call sites were not counted (unsupported architecture, no section headers, a static or packed file, or no direct calls found); the import entries show presence only.`);
  if (!readable) notes.push(`${name}: no readable import table, so its imports are not in the behavior inventory.`);
  for (const x of extra) notes.push(x);
  return hit;
}

// ── components (version banners, Go build info, Rust crates, packaged npm / Python applications) ────────────────
// The same CPE can be found twice (the runtime image and a bundled library both carry an OpenSSL banner): NVD answers by CPE, so a
// CPE is looked up once and keeps every place it was seen.
function dedupeRecords(records) {
  const byCpe = new Map(), out = [];
  for (const r of records) {
    if (r.cpe && !r.purl) {
      const seen = byCpe.get(r.cpe);
      if (seen) { for (const x of r.sources || []) if (!seen.sources.includes(x)) seen.sources.push(x); continue; }
      byCpe.set(r.cpe, r);
    }
    out.push(r);
  }
  return out;
}

function componentRecords(buf, strings, { notes, name, dep0, app, behavior, extra = [] }) {
  const records = [...detectBanners(strings)];
  const go = goBuildInfo(buf);
  if (go && go.unsupported) gap(notes, `${name}: ${go.unsupported}`);
  else if (go) {
    records.push(...goRecords(go));
    app.go = goSummary(go);
    for (const n of goNotes(go, name)) notes.push(n);
  }
  const exact = dep0 ? cargoAuditable(dep0) : null;
  if (dep0 && !exact) gap(notes, `${name}: the cargo-auditable data (.dep-v0) could not be decoded; Rust crates are taken from embedded paths instead.`);
  const pathCrates = cratesFromStrings(strings);
  const crates = exact || pathCrates;
  records.push(...cargoRecords(crates, { exact: Boolean(exact) }));
  // behavior: Go imports nothing, so its pclntab is read; Rust leaves std and crate paths in panic messages (only crates seen in a path count: a
  // cargo-auditable dependency list names what was built in, not what survived the linker)
  const gofn = goFunctionNames(buf);
  if (gofn) behavior.addGoFunctions(gofn.names, go && !go.unsupported ? go : {});
  behavior.addRust(strings, pathCrates);
  records.push(...extra);
  return dedupeRecords(records);
}

// ── packaged applications: Node.js (pkg, SEA, Bun, nexe) and Python (PyInstaller …) ──────────────────────────
// The payload of such a file is compressed or embedded in a format of its own, so it is read structurally here; the byte ranges that were read
// are returned in `regions` and left out of the plain strings pass (they would only be scanned twice, and compressed ones are noise).
function runPackagers(buf, { name, notes, app, scanner, behavior, hosts }) {
  const merged = { records: [], regions: [] };
  const packaging = [];
  for (const [part, lang] of [[analyzeNpm(buf, { name }), 'js'], [analyzePython(buf, { name }), 'py']]) {
    merged.records.push(...part.records);
    merged.regions.push(...part.regions);
    for (const src of part.sources) {
      scanner.add(src.path, src.lines);
      const so = sourceOwner(src.path, lang);
      behavior.addBundleText({ ...so, lines: src.lines, tokens: src.tokens || [] });          // owner = the node_modules package / PYZ top-level module
      // source text of the application: URLs and IP:port only (a bare `req.id` or `1.2.3.4` in code is not a host)
      if (hosts && !so.skip) hosts.addStrings(src.lines, so.owner ? `bundled ${lang === 'py' ? 'module' : 'package'}: ${so.owner}` : 'bundled application', { bare: 'ip-port' });
    }
    for (const g of part.gaps) gap(notes, g);
    for (const n of part.notes || []) notes.push(n);
    packaging.push(...part.info);
    if (part.runtimes && part.runtimes.length) (app.runtimes ||= []).push(...part.runtimes);
  }
  if (packaging.length) app.packaging = packaging;
  merged.regions.sort((x, y) => x.start - y.start);
  return merged;
}

/** Printable strings of the file without the byte ranges `regions`. A runtime image (Node, Bun) can hold millions of strings, so the budget is larger when a payload was split off. */
function imageStrings(buf, regions, { notes, name }) {
  const limit = regions.length ? 2000000 : STR_OPTS.limit;
  let out;
  if (!regions.length) out = asciiStrings(buf, STR_OPTS);
  else {
    out = [];
    let at = 0;
    for (const r of [...regions, { start: buf.length, end: buf.length }]) {
      if (r.start > at && out.length < limit) {
        for (const x of asciiStrings(buf.subarray(at, Math.min(r.start, buf.length)), { ...STR_OPTS, limit: limit - out.length })) out.push(x);
      }
      at = Math.max(at, r.end);
    }
  }
  if (out.length >= limit) gap(notes, `${name}: more than ${limit} strings; the rest were neither scanned for secrets nor for component versions.`);
  return out;
}

/** Secrets are looked for in the application's own bytes. The Node / Bun runtime image around a payload is not the application, and is too large for the secret scanner's line budget. */
function addImageStrings(scanner, name, strings, packaged, notes) {
  if (!packaged || strings.length <= 200000) { scanner.add(name, strings); return; }
  notes.push(`${name}: the runtime image around the packaged application (${strings.length} strings) was checked for component versions but not for secrets; the application's own files were.`);
}

/**
 * Remote hosts (lib/hosts.js): URLs, IP addresses and domain names in the file's own strings. The runtime image around a packaged Node / Bun
 * application is the runtime, not the application: its strings are not listed (same rule as the secret scan above).
 */
function addHostStrings(ctx, strings, packaged) {
  if (packaged && strings.length > 200000) { ctx.notes.push(`${ctx.name}: the runtime image around the packaged application was not searched for remote hosts; the application's own files were.`); return; }
  ctx.hosts.addStrings(strings, ctx.name);
}

// ── ELF ──────────────────────────────────────────────────────────────────────────────────────────
function analyzeElf(buf, ctx) {
  const { name, findings, base, notes, scanner, app } = ctx;
  const elf = parseElf(buf);
  const record = hardeningRecord(elf, { abi: elf.arch, library: name, path: name, size: buf.length });
  const evaluated = evaluateRecords([record]);
  const secs = elfSections(buf);
  const isStatic = elf.kind === 'executable' && !elf.interp && elf.needed.length === 0;
  Object.assign(app, { format: 'elf', arch: elf.arch, bits: elf.bits, kind: elf.kind, needed: elf.needed.slice(0, 200), symbols: elf.symbols, static: isStatic, stripped: !secs.hasSymtab });
  app.native_hardening = summarizeHardening([record], evaluated);
  for (const g of groupFailures(evaluated)) {
    findings.add(g.rule.replace(/^android\.native\./, 'binary.'), {
      ...base, artifact: name, key: g.rule, description: g.text, evidence: g.entries, ...(g.confidence ? { confidence: g.confidence } : {}),
    });
  }
  if (secs.hasSymtab || secs.hasDebug) findings.add('binary.not_stripped', { ...base, artifact: name, key: 'not_stripped', description: 'The file still carries its full symbol table and/or DWARF debug sections, which eases reverse engineering.', evidence: [secs.hasSymtab && '.symtab present', secs.hasDebug && '.debug_* sections present'].filter(Boolean) });
  if (isStatic) findings.add('binary.static_linked', { ...base, artifact: name, key: 'static_linked', description: 'The executable has no dynamic dependencies, so every library it uses is compiled in and only a rebuild picks up security fixes.', evidence: ['no PT_INTERP and no DT_NEEDED'] });
  if (!elf.symbolsReadable) notes.push(`${name}: no readable dynamic symbol table (statically linked or stripped); stack canary and FORTIFY indicators were not assessed.`);
  riskyImports(elf.imports || [], { findings, base, name });
  addBehavior(ctx, elf.imports || [], { readable: elf.symbolsReadable, providers: elf.importProviders, sites: elfCallSites(buf),
    extra: isStatic ? [`${name}: statically linked; the import table shows only part of what this file does, most of it is compiled in.`] : [] });
  const pk = runPackagers(buf, { name, notes, app, scanner, behavior: ctx.behavior, hosts: ctx.hosts });
  const strings = imageStrings(buf, pk.regions, { notes, name });
  addImageStrings(scanner, name, strings, pk.regions.length > 0, notes);
  addHostStrings(ctx, strings, pk.regions.length > 0);
  const dep = secs.sections.find(x => x.name === '.dep-v0' && x.size > 0 && x.off + x.size <= buf.length);
  return componentRecords(buf, strings, { notes, name, app, behavior: ctx.behavior, extra: pk.records, dep0: dep ? buf.subarray(dep.off, dep.off + dep.size) : null });
}

// ── Mach-O ───────────────────────────────────────────────────────────────────────────────────────
const MACHO_RISKY_ENTITLEMENTS = [
  'com.apple.security.cs.disable-library-validation', 'com.apple.security.cs.allow-dyld-environment-variables', 'com.apple.security.cs.allow-unsigned-executable-memory',
  'com.apple.security.cs.disable-executable-page-protection', 'com.apple.security.cs.debugger',
];
function analyzeMachO(buf, ctx) {
  const { name, findings, base, notes, scanner, app } = ctx;
  const { slices, preferred } = parseMachO(buf);
  Object.assign(app, { format: 'macho', arch: preferred.arch, bits: preferred.is64 ? 64 : 32, kind: ({ 2: 'executable', 6: 'shared', 8: 'bundle' })[preferred.filetype] || `filetype_${preferred.filetype}`,
    architectures: slices.map(s => s.arch), needed: preferred.dylibs.slice(0, 200), signed: preferred.signed, min_os: preferred.minOS, macos: preferred.platform === 1 });
  const hits = {};
  const hit = (rule, line) => (hits[rule] ||= []).push(line);
  const FILETYPE = { 2: 'executable', 6: 'shared', 8: 'bundle' };
  const failing = { no_pie: 0, exec_stack: 0, no_canary: 0, unsigned: 0, adhoc_signed: 0, no_hardened_runtime: 0, get_task_allow: 0, dangerous_entitlement: 0 };
  const rows = [];
  for (const s of slices) {
    const failed = [];
    const fail = (key, rule, line) => { hit(rule, line); failed.push(key); failing[key]++; };
    if (s.filetype === 2 && !s.pie) fail('no_pie', 'binary.no_pie', `${s.arch}: MH_PIE not set`);
    if (s.allowStackExec) fail('exec_stack', 'binary.exec_stack', `${s.arch}: MH_ALLOW_STACK_EXECUTION`);
    const hasCanary = s.imports.has('___stack_chk_fail') || s.imports.has('___stack_chk_guard');
    const unsafe = [...s.imports].map(i => i.replace(/^_/, '')).filter(i => UNSAFE_COPY.has(i));
    const noCanary = unsafe.length > 0 && !hasCanary;
    if (noCanary) fail('no_canary', 'binary.no_canary', `${s.arch}: imports ${[...new Set(unsafe)].slice(0, 4).join(', ')}`);
    if (!s.signed) fail('unsigned', 'binary.unsigned', `${s.arch}: no LC_CODE_SIGNATURE`);
    const runtimeApplies = s.signed && s.filetype === 2 && s.platform === 1 && s.cdFlags !== null;
    const runtimeOn = runtimeApplies && (s.cdFlags & 0x10000) !== 0;
    if (runtimeApplies && !runtimeOn) fail('no_hardened_runtime', 'binary.macho.no_hardened_runtime', `${s.arch}: code-directory flags 0x${s.cdFlags.toString(16)} (CS_RUNTIME not set)`);
    if (s.signed && s.adhoc) fail('adhoc_signed', 'binary.macho.adhoc_signed', `${s.arch}: ad-hoc code signature`);
    const ent = s.entitlements && typeof s.entitlements === 'object' ? s.entitlements : null;
    const riskyEnt = [];
    if (ent) {
      for (const k of ['com.apple.security.get-task-allow', 'get-task-allow']) if (ent[k] === true) { fail('get_task_allow', 'binary.macho.get_task_allow', `${s.arch}: ${k} = true`); riskyEnt.push(k); }
      for (const k of MACHO_RISKY_ENTITLEMENTS) if (ent[k] === true) { fail('dangerous_entitlement', 'binary.macho.dangerous_entitlement', `${s.arch}: ${k} = true`); riskyEnt.push(k); }
    }
    rows.push({
      library: name, arch: s.arch, bits: s.is64 ? 64 : 32, kind: FILETYPE[s.filetype] || `filetype_${s.filetype}`, pie: s.pie, stack_exec: s.allowStackExec,
      canary: hasCanary ? 'yes' : noCanary ? 'no' : 'none', signature: !s.signed ? 'none' : s.adhoc ? 'adhoc' : 'signed',
      hardened_runtime: !runtimeApplies ? 'n/a' : runtimeOn ? 'yes' : 'no', entitlements: riskyEnt, min_os: s.minOS || null, failed,
    });
  }
  app.native_hardening = { format: 'macho', total: rows.length, libraries: 1, abis: [...new Set(slices.map(s => s.arch))].sort(), unknown_symbols: 0, failing, binaries: rows };
  const text = {
    'binary.no_pie': 'The executable loads at a fixed address, which defeats ASLR.',
    'binary.exec_stack': 'The binary allows code to run from the stack.',
    'binary.no_canary': 'The binary imports unbounded copy functions but no stack-protector runtime hook, which suggests it was built without stack canaries.',
    'binary.unsigned': 'The binary has no LC_CODE_SIGNATURE.',
    'binary.macho.no_hardened_runtime': 'The macOS executable is signed without the hardened-runtime flag, so the OS does not enforce library validation or block code injection and DYLD_* environment variables.',
    'binary.macho.adhoc_signed': 'The signature is ad-hoc: it is not tied to a signing identity.',
    'binary.macho.get_task_allow': 'Another process of the same user can attach to this binary and read or alter its memory.',
    'binary.macho.dangerous_entitlement': 'The signature grants an entitlement that lifts a hardened-runtime protection.',
  };
  for (const [rule, evidence] of Object.entries(hits)) findings.add(rule, { ...base, artifact: name, key: rule, description: text[rule], evidence, ...(rule === 'binary.no_canary' ? { confidence: 'medium' } : {}) });
  riskyImports(preferred.imports, { findings, base, name, stripUnderscore: true });
  addBehavior(ctx, preferred.imports, { macho: true, providers: preferred.importProviders });
  if (preferred.encrypted) { gap(notes, `${name}: FairPlay-encrypted — secrets and component scans were skipped. Scan a decrypted build for full coverage.`); return []; }
  // Secrets: the string sections of the preferred slice (the whole slice when it has none, see sectionBuffers). Remote hosts and component
  // banners: the whole file, as for ELF and PE — a Go build keeps its text in __rodata, and a banner can sit in any data section.
  const lines = [], utf16 = [];
  for (const part of sectionBuffers(buf, preferred)) {
    const isU = part.name === '__ustring';
    const list = isU ? utf16Strings(part.data, { min: 6 }) : asciiStrings(part.data, { min: 6, max: 2048, limit: 200000 });
    for (const x of list) if (x.length >= 8) { lines.push(x); if (isU) utf16.push(x); }
  }
  if (lines.length) scanner.add(name, lines);
  const pk = runPackagers(buf, { name, notes, app, scanner, behavior: ctx.behavior, hosts: ctx.hosts });
  const strings = imageStrings(buf, pk.regions, { notes, name });
  addHostStrings(ctx, strings, pk.regions.length > 0);
  if (utf16.length) ctx.hosts.addStrings(utf16, `${name} (UTF-16)`);                      // the ASCII pass above does not see UTF-16 text
  const dep = preferred.sections.find(x => x.name === '.dep-v0' && x.size > 0 && x.off + x.size <= buf.length);
  return componentRecords(buf, strings, { notes, name, app, behavior: ctx.behavior, extra: pk.records, dep0: dep ? buf.subarray(dep.off, dep.off + dep.size) : null });
}

// ── PE ───────────────────────────────────────────────────────────────────────────────────────────
function analyzePe(buf, ctx) {
  const { name, findings, base, notes, scanner, app } = ctx;
  const pe = parsePe(buf);
  Object.assign(app, { format: 'pe', arch: pe.arch, bits: pe.bits, kind: pe.kind, needed: pe.needed.slice(0, 200), signed: pe.signed, managed: pe.managed, subsystem: pe.subsystem });
  const failedKeys = [];
  const add = (rule, description, evidence, extra = {}) => { failedKeys.push(rule.replace(/^binary\.(pe\.)?/, '')); return findings.add(rule, { ...base, artifact: name, key: rule, description, evidence, ...extra }); };
  if (!pe.aslr) add('binary.pe.no_aslr', 'The image does not set IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, so it always loads at its preferred base address.', ['DllCharacteristics: DYNAMIC_BASE not set']);
  else if (pe.relocsStripped) add('binary.pe.relocs_stripped', 'DYNAMIC_BASE is set but the file header says relocations were stripped, so the loader cannot move the image.', ['IMAGE_FILE_RELOCS_STRIPPED']);
  if (pe.bits === 64 && pe.aslr && !pe.highEntropyVa && !pe.managed) add('binary.pe.no_high_entropy_va', 'A 64-bit image without HIGH_ENTROPY_VA is randomised within a much smaller address range.', ['DllCharacteristics: HIGH_ENTROPY_VA not set']);
  if (!pe.nx) add('binary.pe.no_nx', 'The image does not declare DEP / NX compatibility, so the loader may leave its stack and heap executable.', ['DllCharacteristics: NX_COMPAT not set']);
  if (!pe.managed) {
    if (!pe.cfg && ['x86', 'x86_64', 'arm64'].includes(pe.arch)) add('binary.pe.no_cfg', 'Control Flow Guard is not enabled, so indirect calls are not checked against the set of valid targets.', ['DllCharacteristics: GUARD_CF not set']);
    if (pe.arch === 'x86' && !pe.noSeh && pe.safeSeh !== true) add('binary.pe.no_safeseh', 'The 32-bit image has no SafeSEH handler table and is not flagged NO_SEH, so SEH handler addresses are not validated.', [pe.loadConfig ? 'load configuration has no SE handler table' : 'no load configuration directory']);
    if (!pe.loadConfig || pe.securityCookie === false) add('binary.pe.no_gs', 'No /GS security cookie was found in the load configuration, which suggests the code was built without stack buffer checks.', [pe.loadConfig ? 'SecurityCookie is 0' : 'no load configuration directory'], { confidence: 'medium' });
  } else notes.push(`${name}: managed (.NET) assembly. Only the native header flags were assessed; the IL code was not analysed.`);
  if (pe.wxSections.length) add('binary.wx_segment', 'A section is both writable and executable.', pe.wxSections.map(n => `section ${n}: IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`));
  if (!pe.signed) add('binary.unsigned', 'The file has no Authenticode signature (only the presence of a signature is checked, never its validity).', []);
  if (!pe.importsReadable && pe.kind === 'executable') notes.push(`${name}: the import table could not be read; risky-import checks were skipped.`);
  // Hardening table (Native Binaries / Hardening tab): one row, the flags the findings above were derived from.
  const cfgApplies = !pe.managed && ['x86', 'x86_64', 'arm64'].includes(pe.arch);
  const yn = (applies, ok) => (!applies ? 'n/a' : ok ? 'yes' : 'no');
  const failing = {};
  for (const k of failedKeys) failing[k] = (failing[k] || 0) + 1;
  app.native_hardening = {
    format: 'pe', total: 1, libraries: 1, abis: [pe.arch], unknown_symbols: 0, failing,
    binaries: [{
      library: name, arch: pe.arch, bits: pe.bits, kind: pe.kind, managed: pe.managed,
      aslr: yn(true, pe.aslr && !pe.relocsStripped), high_entropy_va: yn(pe.bits === 64 && !pe.managed, pe.highEntropyVa),
      nx: yn(true, pe.nx), cfg: yn(cfgApplies, pe.cfg),
      safeseh: pe.arch !== 'x86' || pe.managed ? 'n/a' : pe.noSeh ? 'not needed' : yn(true, pe.safeSeh === true),
      gs: yn(!pe.managed, pe.loadConfig && pe.securityCookie !== false),
      wx_sections: pe.wxSections.slice(0, 8), signed: yn(true, pe.signed), failed: [...new Set(failedKeys)],
    }],
  };
  riskyImports(pe.imports, { findings, base, name });
  if (!pe.managed) addBehavior(ctx, pe.imports, { readable: pe.importsReadable, windows: true, providers: pe.importProviders, sites: peCallSites(buf),
    extra: pe.ordinalImports ? [`${name}: ${pe.ordinalImports} function(s) are imported by ordinal; they have no name to classify and are not in the behavior inventory.`] : [] });
  const pk = runPackagers(buf, { name, notes, app, scanner, behavior: ctx.behavior, hosts: ctx.hosts });
  const strings = imageStrings(buf, pk.regions, { notes, name });
  addImageStrings(scanner, name, strings, pk.regions.length > 0, notes);
  addHostStrings(ctx, strings, pk.regions.length > 0);
  // Windows programs keep most of their text as UTF-16 (L"https://…"; .NET user strings), which the ASCII pass above does not see.
  if (pk.regions.length === 0 && buf.length <= 256 * MB) ctx.hosts.addStrings(utf16Strings(buf, { min: 8, max: 512, limit: 200000 }), `${name} (UTF-16)`);
  const dep = pe.sections.find(x => x.name === '.dep-v0' && x.size > 0 && x.off + x.size <= buf.length);
  return componentRecords(buf, strings, { notes, name, app, behavior: ctx.behavior, extra: pk.records, dep0: dep ? buf.subarray(dep.off, dep.off + dep.size) : null });
}

const ANALYZERS = { elf: analyzeElf, macho: analyzeMachO, pe: analyzePe };

/**
 * The components (version banners → NVD CPEs, Go modules, Rust crates, packaged npm / Python apps → OSV PURLs) inside ONE native binary that
 * is part of something bigger — a .so / .dylib / framework of an APK or IPA. This is ubel-binary's own component detection, run over a buffer
 * the caller already read; secrets, hardening and behavior are not collected (ubel-mobile has its own pass over those) and nothing is looked up
 * here: the records go to scanBinaryDependencies() like a standalone scan's.
 *
 * @param {Buffer} buf
 * @param {string} name  file name, used in messages
 * @returns {{format: string, records: object[], gaps: string[]} | null}  null when the buffer is not ELF / Mach-O / PE; THROWS when the format is recognised but unreadable
 */
export function scanEmbeddedComponents(buf, name) {
  const format = sniffFormat(buf);
  if (!format) return null;
  const findings = new Findings();
  const notes = new Notes();
  const base = { app: name };
  const scanner = new SecretScanner(findings, base);       // the analyzers feed it strings; it is never run here
  const app = { platform: 'binary', name, size_bytes: buf.length };
  const ctx = { name, findings, base, notes, scanner, app, behavior: new BehaviorBuilder(), hosts: new RemoteHostCollector(), importCount: 0 };
  let records;
  try { records = ANALYZERS[format](buf, ctx); }
  catch (err) { throw new Error(`${FORMAT_LABEL[format]} not readable: ${err.message}`); }
  return { format, records, gaps: [...notes.gaps] };
}
const FORMAT_LABEL = { elf: 'ELF', macho: 'Mach-O', pe: 'PE' };

/** Scans one binary. Never writes reports and never touches the network (component records are looked up later). */
export function scanBinary(file, opts = {}) {
  const st = fs.statSync(file);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  const maxBytes = (opts.maxSizeMb || 512) * MB;
  if (st.size > maxBytes) throw new Error(`file is ${Math.round(st.size / MB)} MB, over the ${Math.round(maxBytes / MB)} MB limit (--max-size-mb)`);
  return scanBinaryBuffer(fs.readFileSync(file), path.basename(file));
}

/**
 * Scans one binary that is already in memory (ubel-package scans the native files of a package this way). Same result as scanBinary();
 * `name` is the label used in findings, notes and the behavior origin. Throws when the buffer is not ELF / Mach-O / PE or cannot be read.
 */
export function scanBinaryBuffer(buf, name) {
  const format = sniffFormat(buf);
  if (!format) throw new Error('unsupported format: not ELF, Mach-O or PE (checked by magic bytes)');
  const findings = new Findings();
  const notes = new Notes();
  const base = { app: name };
  const scanner = new SecretScanner(findings, base);
  const app = { platform: 'binary', name, size_bytes: buf.length };
  const ctx = { name, findings, base, notes, scanner, app, behavior: new BehaviorBuilder(), hosts: new RemoteHostCollector(), importCount: 0 };
  let records;
  try { records = ANALYZERS[format](buf, ctx); }
  catch (err) { throw new Error(`${FORMAT_LABEL[format]} not readable: ${err.message}`); }
  const behavior = ctx.behavior.summary();
  if (behavior) app.behavior = behavior;
  else if (ctx.importCount) notes.push(`${name}: none of the ${ctx.importCount} imported function(s) fall in a behavior category, so no behavior inventory was built.`);
  const remoteHosts = ctx.hosts.summary();
  if (remoteHosts) app.remote_hosts = remoteHosts;
  scanner.run();
  if (scanner.truncated) gap(notes, `${name}: more strings than the secret scanner's line budget; the rest were not scanned.`);
  notes.push('Scope: build hardening, imported-API use, hardcoded secrets and known-vulnerable components. Unknown memory-corruption bugs are not detected, and a component version banner shows the code is present, not that the vulnerable function is reachable.');
  return { findings, apps: [app], dependencies: records, dependencySummary: null, notes, target: { file: name, kind: format, size_bytes: buf.length, sha256: sha256(buf) } };
}

async function resolveDependencies(scan, notes, args) {
  const result = await scanBinaryDependencies(scan.dependencies || [], { log: args.quiet ? () => {} : m => console.log(m), threatIntel: true });
  scan.dependencies = result.dependencies;
  scan.dependencySummary = result.summary;
  // A failed advisory lookup is a coverage gap, not a clean result (same fail-closed rule as the rest of UBEL).
  if (result.lookup_error) gap(notes, `Binary component advisory lookup was incomplete: ${result.lookup_error}`);
  if (result.summary.lookup_errors) gap(notes, `${result.summary.lookup_errors} component(s) could not be fully checked against NVD / OSV.dev; see the Dependencies tab.`);
}

async function writeReports(meta, scan, notes, args) {
  const ts = reportTimestamp(new Date());
  const workingDir = args.workingDir ? path.resolve(args.workingDir) : process.cwd();
  const latestDir = path.join(workingDir, '.ubel', 'reports');
  fs.mkdirSync(latestDir, { recursive: true });
  const asset = assetFor(TAG, path.join(workingDir, '.ubel'), undefined, { subject: path.basename(args.file) });
  const zipPath = historyZipPath(ts, TAG, asset.asset_id);
  const jsonName = reportFileName('report', TAG, 'json');
  const base = {
    schema: 'ubel-binary/1', tool: 'ubel-binary',
    generated_at: new Date().toISOString(), tool_version: TOOL_VERSION, min_severity: args.minSeverity, hidden_by_filter: meta.hidden, gate: meta.gate,
    report_id: generateReportId(TAG, asset.asset_id), asset_id: asset.asset_id, asset_name: asset.asset_name, asset_type: asset.asset_type, machine_id: asset.machine_id,
  };
  const build = diffs => buildPayload({ meta: base, target: scan.target, apps: scan.apps, findings: scan.findings, dependencies: scan.dependencies, dependencySummary: scan.dependencySummary, notes, diffs });
  let payload = build(null);
  const previous = await loadPreviousReport(zipPath, TAG, jsonName, r => { const n = restoreNative(r); return !!n && reportIdentity(n) === reportIdentity(payload); });   // zips hold the canonical report
  const nativePrev = nativeBaseline(previous);   // the module's own payload shape, for its native diff logic
  payload = build(diffReports(nativePrev, payload));
  // The module's own JSON / HTML are not written: the canonical JSON + HTML are the report (latest.<tag>.* and the zip's report.<tag>.*).
  const canonical = await writeCanonical({ payload, tag: TAG, cli: 'ubel-binary', cwd: workingDir, latestDir, atomicWrite: atomicWriteFile, previous });
  clearGate(meta.gate, canonical.verdict);
  await writeBundle({ zipPath, entries: canonical, atomicWrite: atomicWriteFile, cli: 'ubel-binary' });
  updateLatestReportZip(zipPath, TAG);
  console.log(`[ubel-binary] Bundle      : ${zipPath}`);
  return payload;
}

export async function main() {
  const args = parseArgs(process.argv.slice(2));
  const file = path.resolve(args.file);
  if (!fs.existsSync(file)) { console.error(`File not found: ${file}`); process.exitCode = 1; return; }
  await startScan(TAG, args.workingDir, { subject: path.basename(file) });
  let scan;
  try { scan = scanBinary(file, { maxSizeMb: args.maxSizeMb }); }
  catch (e) { console.error(`[ubel-binary] ${e.message}`); process.exitCode = 1; return; }
  if (args.verbose) console.log(`[ubel-binary] ${FORMAT_LABEL[scan.target.kind]} detected: ${scan.target.file}; ${scan.dependencies.length} component(s) identified`);

  // The gate is evaluated on EVERY finding; --min-severity only decides what the report shows.
  const everything = scan.findings.list.slice();
  const rank = SEVERITY_RANK[args.minSeverity];
  scan.findings.list = everything.filter(f => (SEVERITY_RANK[f.severity] ?? 4) <= rank);
  let hidden = everything.length - scan.findings.list.length;
  await resolveDependencies(scan, scan.notes, args);
  // Advisories of the bundled components become findings of the report (counts, risk rating, Vulnerabilities tab, diffs). They are added AFTER the
  // gate's list was taken: the gate counts dependency advisories itself, so feeding both would count every advisory twice.
  const advisoryFindings = addAdvisoryFindings(scan.findings, scan.dependencies, { app: scan.target.file });
  scan.findings.list = scan.findings.list.filter(f => (SEVERITY_RANK[f.severity] ?? 4) <= rank);
  hidden = everything.length + advisoryFindings.length - scan.findings.list.length;
  const gate = evaluateGate({ failOn: args.failOnParsed, findings: everything, dependencies: scan.dependencies, gaps: scan.notes.gaps || [], allowPartial: args.allowPartial });
  const payload = await writeReports({ hidden, gate }, scan, scan.notes, args);

  if (!args.quiet) {
    const c = payload.summary.counts, bc = payload.summary.by_category;
    console.log(`\n=== Binary security scan: ${scan.target.file} ===`);
    console.log(`Issues: ${payload.summary.total}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
    console.log(`  Vulnerabilities: ${bc.vulnerabilities}  ·  Secrets: ${bc.secrets}  ·  Misconfigurations: ${bc.misconfigurations}`);
    const ds = payload.dependency_summary || {};
    console.log(`Components: ${ds.total || 0} detected, ${ds.queryable || 0} queried, ${ds.vulnerable_dependencies || 0} with known vulnerabilities (${ds.vulnerabilities || 0} advisory matches)`);
    for (const f of flattenFindings(payload).filter(x => x.severity !== 'info').slice(0, 40)) console.log(`  [${f.severity.toUpperCase()}] ${f.title} -- ${f.artifact}${ignoredTag(f)}`);
    for (const n of payload.analysis_notes) console.log(`  note: ${n}`);
  }
  if (gate.exit_code === 2) console.error(`[ubel-binary] gate FAILED: ${gate.hits} issue(s) at or above ${args.failOnParsed.severity}${gate.tolerated ? ` (${gate.tolerated} tolerated)` : ''} (--fail-on ${gate.fail_on})${hidden ? `; ${hidden} lower-severity finding(s) are hidden from the report by --min-severity` : ''}.`);
  else if (gate.exit_code === 3) console.error(`[ubel-binary] gate INCOMPLETE: nothing tripped --fail-on ${gate.fail_on}, but ${gate.gaps} part(s) could not be analysed, so a clean result is not proof of a clean binary (exit 3; --allow-partial accepts this).`);
  else if (gate.incomplete && gate.exit_code === 0 && args.failOnParsed.mode !== 'none') console.error(`[ubel-binary] note: analysis incomplete in ${gate.gaps} place(s); accepted via --allow-partial.`);
  if (gate.unrated_advisories) console.error(`[ubel-binary] note: ${gate.unrated_advisories} component advisor${gate.unrated_advisories === 1 ? 'y has' : 'ies have'} no severity and only count against --fail-on info.`);
  process.exitCode = gate.exit_code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(err => { console.error('Fatal error:', err.stack || err.message); process.exitCode = 1; });
}
