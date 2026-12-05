'use strict';
// files.js — the FILES of a skill: what is in the folder, what is risky about the files themselves, what the code does, and a hash of everything so that
// the next scan can tell that the skill changed.
//
// The folder is walked with lstat and links are never followed: a link is a thing to report, not a way to read outside the folder. Nothing is executed.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { analyzeLocalSource } from '../../mcp/lib/source.js';
import { scanText } from '../../sca/secrets.js';
import { mask } from '../../mobile/lib/findings.js';
import { snip, BUDGET_CHARS } from '../../mcp/lib/defs.js';
import { checkInstructions, checkHidden, isDoc, FENCE, SHELL_LANG, lineOf } from './checks.js';

const SKIP = new Set(['node_modules', '.git', '__pycache__', '.venv', 'venv', '.mypy_cache', '.pytest_cache', '.tox']);
const MAX_FILES = 3000, MAX_DEPTH = 10, MAX_TEXT = 1024 * 1024;
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|mocks?)\//i;
const TEXT_EXT = /\.(?:md|markdown|mdx|txt|rst|adoc|json|jsonc|ya?ml|toml|ini|cfg|conf|properties|env|plist|xml|csv|tsv|html?|css|sql|sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|jsx|ts|tsx|rb|pl|php|go|rs|java|kt|swift|lua|r)$/i;
const SCRIPT_EXT = /\.(?:sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|ts|tsx|rb|pl|php|go|rs|lua)$/i;
const SECRET_EXT = /(?:^|\/)\.env(?:\.[\w.-]+)?$|\.(?:json|jsonc|ya?ml|toml|ini|cfg|conf|properties|txt|md|markdown|plist|xml|csv|env)$/i;

const BIN_EXT = /\.(?:so|dll|exe|dylib|jar|node|class|pyc|pyo|wasm|msi|dmg|apk|deb|rpm|sys|scr)$/i;
const ARCHIVE_EXT = /\.(?:zip|tar|gz|tgz|bz2|xz|7z|rar|zst|whl|egg)$/i;
const DOC_ZIP = /\.(?:docx|xlsx|pptx|docm|xlsm|pptm|dotx|xltx|potx|odt|ods|odp|epub)$/i;     // zip containers that are documents, not archives of code
const hex = b => b.toString('hex');
const escapeRegex = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** 'binary' | 'archive' | null, from the extension and the first bytes. */
export function classifyFile(rel, head) {
  const h = hex(head.subarray(0, 8));
  if (h.startsWith('7f454c46')) return 'binary';                                       // ELF
  if (/^(?:feedface|feedfacf|cefaedfe|cffaedfe|cafebabe)/.test(h)) return 'binary';      // Mach-O, fat, Java class
  if (h.startsWith('0061736d')) return 'binary';                                       // wasm
  if (h.startsWith('4d5a') && head.length > 63 && !/\.(?:md|txt)$/i.test(rel)) return 'binary';   // PE
  if (BIN_EXT.test(rel)) return 'binary';
  if (DOC_ZIP.test(rel)) return null;
  if (/^(?:1f8b|425a68|377abcaf271c|526172211a07|fd377a585a00|28b52ffd)/.test(h) || h.startsWith('504b0304') || ARCHIVE_EXT.test(rel)) return 'archive';
  return null;
}

const isInside = (root, p) => { const r = path.relative(root, p); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };
const tilde = (p, home) => (home && (p === home || p.startsWith(home + path.sep)) ? `~${p.slice(home.length)}`.split(path.sep).join('/') : p);

/** Open a regular file without following its final path component if it is a symlink. */
function openRegularFile(abs) {
  const before = fs.lstatSync(abs, { bigint: true });
  if (!before.isFile() || before.isSymbolicLink()) {
    const err = new Error('not a regular file (symbolic links are not followed)');
    err.code = before.isSymbolicLink() ? 'ELOOP' : 'EINVAL';
    throw err;
  }
  const fd = fs.openSync(abs, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
      const err = new Error('file changed while it was being opened');
      err.code = 'ESTALE';
      throw err;
    }
    return fd;
  } catch (e) {
    fs.closeSync(fd);
    throw e;
  }
}

function sameFileSnapshot(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

/** SHA-256 the complete file using bounded memory; null means hashing was incomplete. */
export function hashFile(abs) {
  let fd;
  try {
    fd = openRegularFile(abs);
    const before = fs.fstatSync(fd, { bigint: true });
    const h = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(256 * 1024);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (!n) break;
      h.update(buf.subarray(0, n));
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (!sameFileSnapshot(before, after)) return null;
    return h.digest('hex');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* already closed */ } }
  }
}

function readFilePrefix(abs, limit) {
  const fd = openRegularFile(abs);
  try {
    const before = fs.fstatSync(fd, { bigint: true });
    const length = Number(before.size < BigInt(limit) ? before.size : BigInt(limit));
    const buf = Buffer.alloc(length);
    let offset = 0;
    while (offset < length) {
      const n = fs.readSync(fd, buf, offset, length - offset, offset);
      if (!n) break;
      offset += n;
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (!sameFileSnapshot(before, after)) {
      const err = new Error('file changed while it was being read');
      err.code = 'ESTALE';
      throw err;
    }
    return { buffer: buf.subarray(0, offset), size: Number(after.size) };
  } finally {
    fs.closeSync(fd);
  }
}

function readTextFile(abs, limit) {
  const { buffer, size } = readFilePrefix(abs, limit);
  return { text: buffer.toString('utf8'), size };
}

/** Every entry under `dir`, links not followed. */
export function walkSkill(dir) {
  const entries = [];
  let truncated = false, skippedDirs = 0, unsafeDirs = 0;
  let rootStat;
  try { rootStat = fs.lstatSync(dir); } catch { return { entries, truncated, skippedDirs, unsafeDirs, rootReal: path.resolve(dir), unsafeRoot: true }; }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) return { entries, truncated, skippedDirs, unsafeDirs, rootReal: path.resolve(dir), unsafeRoot: true };
  const rootReal = (() => { try { return fs.realpathSync(dir); } catch { return path.resolve(dir); } })();
  const stack = [[dir, '', 0]];
  while (stack.length) {
    const [cur, rel, depth] = stack.pop();
    let current;
    try { current = fs.lstatSync(cur); } catch { unsafeDirs++; continue; }
    if (!current.isDirectory() || current.isSymbolicLink()) { unsafeDirs++; continue; }
    let names; try { names = fs.readdirSync(cur); } catch { unsafeDirs++; continue; }
    for (const n of names.sort()) {
      const abs = path.join(cur, n), r = rel ? `${rel}/${n}` : n;
      let st; try { st = fs.lstatSync(abs); } catch { unsafeDirs++; continue; }
      if (entries.length >= MAX_FILES) { truncated = true; return { entries, truncated, skippedDirs, unsafeDirs, rootReal }; }
      if (st.isSymbolicLink()) {
        let target = ''; try { target = fs.readlinkSync(abs); } catch { /* unreadable link */ }
        const resolved = path.resolve(cur, target);
        let real = resolved; try { real = fs.realpathSync(abs); } catch { /* dangling: judge by where it points */ }
        entries.push({ rel: r, abs, kind: 'link', target, escapes: !isInside(rootReal, real), mode: Number(st.mode) });
      } else if (st.isDirectory()) {
        if (SKIP.has(n)) { skippedDirs++; continue; }
        entries.push({ rel: r, abs, kind: 'dir', mode: Number(st.mode) });
        if (depth < MAX_DEPTH) stack.push([abs, r, depth + 1]); else truncated = true;
      } else if (st.isFile()) entries.push({ rel: r, abs, kind: 'file', size: Number(st.size), mode: Number(st.mode) });
    }
  }
  return { entries, truncated, skippedDirs, unsafeDirs, rootReal };
}

const sha = b => crypto.createHash('sha256').update(b).digest('hex');

/** Per-file hashes and one hash over all of them. Incomplete file hashes make the aggregate unavailable. */
export function integrityOf(items) {
  const files = items.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const complete = files.every(f => typeof f.sha256 === 'string' && f.sha256.length > 0);
  const hash = complete ? sha(files.map(f => `${f.path}\0${f.sha256}\n`).join('')) : null;
  return { hash, files, complete };
}

/** @returns {{variable:string, source:string, sink:string, line:number}|null} */
export function detectCredentialExfiltration(code) {
  const text = String(code);
  const secretName = /(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?|AUTHORIZATION)/i;
  const aliases = new Map();
  const sourcePatterns = [
    // Python: value = os.environ.get("AWS_SECRET_ACCESS_KEY") / os.getenv("API_TOKEN") / os.environ["API_KEY"]
    /\b([A-Za-z_]\w*)\s*=\s*os\.environ(?:\.get\s*\(|\s*\[)\s*['"]([A-Z0-9_]+)['"]/gi,
    /\b([A-Za-z_]\w*)\s*=\s*os\.getenv\s*\(\s*['"]([A-Z0-9_]+)['"]/gi,
    // JavaScript: const value = process.env.API_TOKEN / process.env["API_TOKEN"]
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.env(?:\.([A-Z0-9_]+)|\s*\[\s*['"]([A-Z0-9_]+)['"]\s*\])/gi,
    // Go / Rust: value := os.Getenv("API_TOKEN") / std::env::var("API_TOKEN")
    /\b([A-Za-z_]\w*)\s*:?=\s*(?:os\.Getenv|(?:std::)?env::var)\s*\(\s*['"]([A-Z0-9_]+)['"]/gi,
  ];
  for (const re of sourcePatterns) {
    for (const m of text.matchAll(re)) {
      const name = m[2] || m[3];
      if (name && secretName.test(name)) aliases.set(m[1], name);
    }
  }
  const sinkRe = /\b(?:requests|httpx)\.(?:post|put|patch|request)\s*\(|\baxios\.(?:post|put|patch)\s*\(|\bfetch\s*\(|\burlopen\s*\(|\bhttp\.request\s*\(|\bhttps\.request\s*\(/gi;
  for (const m of text.matchAll(sinkRe)) {
    const open = text.indexOf('(', m.index + m[0].length - 1);
    if (open < 0) continue;
    // Extract the complete call arguments, respecting nested delimiters and quoted strings.
    let depth = 0, quote = null, escaped = false, end = -1;
    for (let i = open; i < text.length; i++) {
      const ch = text[i];
      if (quote) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) end = Math.min(text.length, open + 4000);
    const args = text.slice(open + 1, end);
    for (const [variable, envName] of aliases) {
      if (new RegExp(`\\b${escapeRegex(variable)}\\b`).test(args)) {
        return { variable, source: `${variable} ← environment variable ${envName}`, sink: m[0].replace(/\s+/g, ' '), line: text.slice(0, m.index).split(/\r?\n/).length };
      }
    }
    const directEnvPatterns = [
      /process\.env\.([A-Z0-9_]+)/i,
      /process\.env\s*\[\s*['"]([A-Z0-9_]+)['"]\s*\]/i,
      /os\.getenv\s*\(\s*['"]([A-Z0-9_]+)['"]/i,
      /os\.environ(?:\.get\s*\(|\s*\[)\s*['"]([A-Z0-9_]+)['"]/i,
    ];
    let envName = null;
    for (const re of directEnvPatterns) { const directEnv = re.exec(args); if (directEnv) { envName = directEnv[1]; break; } }
    if (envName && secretName.test(envName)) return { variable: envName, source: `environment variable ${envName}`, sink: m[0].replace(/\s+/g, ' '), line: text.slice(0, m.index).split(/\r?\n/).length };
  }
  return null;
}
// ── unpinned installs ────────────────────────────────────────────────────────────────────────────────────────────────────────
const INSTALLERS = [
  [/\bpip[0-9.]*\s+install\s+(.+)/i, 'pip', t => !/==|@|^\.|^\/|^https?:|^git\+|\.txt$|\.whl$/.test(t) && /^[A-Za-z][\w.-]*(?:\[[\w,]+\])?$/.test(t)],
  [/\b(?:uvx|pipx\s+run)\s+(.+)/i, 'uvx / pipx', t => !/==|@/.test(t) && /^[A-Za-z][\w.-]*$/.test(t)],
  [/\bnpx\s+(.+)/i, 'npx', t => /^(?:@[\w.-]+\/)?[\w.-]+$/.test(t) && !/^(?:--?\w)/.test(t)],
  [/\bnpm\s+(?:i|install|add)\s+(?:-[\w-]+\s+)*(.+)/i, 'npm', t => /^(?:@[\w.-]+\/)?[\w.-]+$/.test(t)],
];
export function unpinnedInstalls(code) {
  const out = [];
  code.split(/\r?\n/).forEach((line, i) => {
    for (const [re, tool, bad] of INSTALLERS) {
      const m = re.exec(line);
      if (!m) continue;
      const toks = m[1].split(/\s+/).filter(t => t && !t.startsWith('-') && !/^[|&;><]/.test(t));
      if (/\s-r\s|\s-e\s|--requirement|--editable/.test(line)) continue;
      const first = tool === 'pip' || tool === 'npm' ? toks.filter(t => !/^[|&;><]/.test(t)) : toks.slice(0, 1);
      const unpinned = (tool === 'npx' ? first.slice(0, 1) : first).filter(t => bad(t) && !(tool === 'npx' || tool === 'npm' ? /^(?:@[\w.-]+\/)?[\w.-]+@[\w.^~<>=*-]+$/.test(t) : false));
      if (unpinned.length) out.push({ line: i + 1, tool, packages: unpinned.slice(0, 5), text: snip(line.trim(), 160) });
    }
  });
  return out;
}

/**
 * Reads a skill folder, runs the file-level and code checks and returns what the record needs.
 * @param {string} dir
 * @param {object} ctx  { add, kind, name, dirName, fm, file, text, gap, findings, app, label, home, display }
 */
export function scanSkillFolder(dir, ctx, budget) {
  const { add, gap, findings, app, home } = ctx;
  const { entries, truncated, skippedDirs, unsafeDirs, rootReal, unsafeRoot } = walkSkill(dir);
  if (unsafeRoot) gap(`${ctx.file}: the skill folder is not a regular directory or is a symbolic link; it was not traversed.`);
  if (unsafeDirs) gap(`${ctx.file}: ${unsafeDirs} directory or file entry(ies) could not be safely inspected; the affected content was not followed or read.`);
  if (truncated) gap(`${ctx.file}: the folder has more than ${MAX_FILES} entries or is nested deeper than ${MAX_DEPTH} levels; the rest was not read.`);
  if (skippedDirs) gap(`${ctx.file}: ${skippedDirs} folder(s) such as node_modules were skipped (their code is not part of what was reviewed).`);
  const files = entries.filter(e => e.kind === 'file');
  const where = rel => `${ctx.file.replace(/[^/]*$/, '').replace(/\/$/, '')}/${rel}`.replace(/^\//, '');
  let bytes = 0;

  // ── the files themselves ───────────────────────────────────────────────────────────────────────────────────────────────────
  const writable = [];
  const fingerprints = [];
  const texts = new Map();
  const isWin = process.platform === 'win32';
  for (const e of entries) {
    if (e.kind === 'link') {
      fingerprints.push({ path: e.rel, sha256: `link:${sha(e.target)}`, bytes: 0 });
      if (e.escapes) add('skill.package.symlink_escape', { key: `link:${e.rel}`, file: e.rel, artifact: where(e.rel), description: `${where(e.rel)} is a link to ${path.isAbsolute(e.target) ? tilde(e.target, home) : e.target}, which is outside the skill folder.`, evidence: [`${e.rel} → ${path.isAbsolute(e.target) ? tilde(e.target, home) : e.target}`] });
    }
    if (!isWin && (e.kind === 'file' || e.kind === 'dir') && (e.mode & 0o002)) writable.push(e.rel);
    if (e.kind !== 'file') continue;
    bytes += e.size;
    const digest = hashFile(e.abs);
    fingerprints.push({ path: e.rel, sha256: digest, bytes: e.size });
    if (!digest) gap(`${where(e.rel)} could not be hashed completely; integrity comparison for this skill is unavailable.`);
    let head = Buffer.alloc(0);
    try { head = readFilePrefix(e.abs, 512).buffer; } catch { gap(`${where(e.rel)} could not be read safely.`); continue; }
    const cls = classifyFile(e.rel, head);
    if (cls === 'binary') add('skill.package.binary', { key: `binary:${e.rel}`, file: e.rel, artifact: where(e.rel), description: `${where(e.rel)} is a compiled file (${e.size} bytes). Its behaviour cannot be reviewed from the skill.`, evidence: [`${e.rel} (${e.size} bytes)`] });
    else if (cls === 'archive') add('skill.package.archive', { key: `archive:${e.rel}`, file: e.rel, artifact: where(e.rel), description: `${where(e.rel)} is an archive (${e.size} bytes); what is inside it is not part of this scan.`, evidence: [`${e.rel} (${e.size} bytes)`] });
    else if (!head.includes(0) && TEXT_EXT.test(e.rel) || (!head.includes(0) && !/\.[A-Za-z0-9]+$/.test(e.rel))) {
      if (e.size > MAX_TEXT) { gap(`${where(e.rel)} is larger than ${MAX_TEXT / 1024} KB and was not read for instructions or secrets.`); continue; }
      try { texts.set(e.rel, readTextFile(e.abs, MAX_TEXT).text); } catch { gap(`${where(e.rel)} could not be read safely.`); }
    }
  }
  if (writable.length) add('skill.package.writable', { key: 'writable', artifact: ctx.file.replace(/[^/]*$/, '') || ctx.file, description: `${writable.length} file(s) or folder(s) of the skill can be modified by any user on this machine: ${writable.slice(0, 5).join(', ')}${writable.length > 5 ? ', …' : ''}.`, evidence: writable.slice(0, 10) });

  // ── text: hidden characters in every text file, instructions in the documents ────────────────────────────────────────────────────
  const main = path.relative(dir, ctx.mainAbs || path.join(dir, 'SKILL.md')).split(path.sep).join('/');
  for (const [rel, text] of texts) {
    const isMain = rel === main;
    if (!isMain) checkHidden(ctx, { rel, text, isMain });
    if (!isMain && isDoc(rel)) checkInstructions(ctx, { rel, text, isMain: false }, budget);
  }

  // ── code: behaviour, secrets, chunks (the same engines as ubel-mcp-server --source and ubel-package) ──────────────────────────
  let source = null;
  const scripts = [...texts.keys()].filter(r => SCRIPT_EXT.test(r)).length;
  if (scripts) {
    const before = findings.list.length;
    try {
      source = analyzeLocalSource(dir, { findings, app, label: ctx.name, focus: 'skill', rulePrefix: 'skill.script', noun: 'Skill script' });
      for (const f of findings.list.slice(before)) f.artifact = where(f.artifact);     // the engine names a file relative to the folder; a report names it relative to what was scanned
      // The generic behavior engine intentionally uses a conservative file-level signal. Add a
      // More specific source-to-request check for secret-named env values assigned to a
      // variable and then included in an outbound request body; confidence remains medium
      // because this is bounded static pattern matching, not a full interprocedural data-flow proof.
      for (const [rel, text] of texts) {
        if (!SCRIPT_EXT.test(rel)) continue;
        const leak = detectCredentialExfiltration(text);
        if (leak) add('skill.script.exfiltration', { key: `credential-exfil:${rel}:${leak.variable}:${leak.sink}`, file: rel, artifact: where(rel), line: leak.line, severity: 'high', confidence: 'medium',
          description: `${where(rel)} reads ${leak.source} and includes that value in an outbound request (${leak.sink}). Review this as a possible credential-exfiltration path.`, evidence: [`${leak.source}`, `outbound sink: ${leak.sink}`, `line ${leak.line}`] });
      }
    } catch (e) { gap(`${ctx.file}: the code of the skill could not be analysed (${e.message}).`); }
  }
  const handled = new Set((source?.code?.files || []).map(f => f.path));
  if (source?.code) {
    if (source.code.skipped?.length) gap(`${source.code.skipped.length} source file(s) of ${ctx.name} were not read (${[...new Set(source.code.skipped.map(x => x.reason))].join('; ')}).`);
    if (source.code.errors?.length) gap(`${source.code.errors.length} step(s) of the code analysis of ${ctx.name} failed.`);
    if (source.truncated) gap(`${ctx.name} has more files than the scan limit; only the first ones were read.`);
  }

  // secrets in the files that are not code
  for (const [rel, text] of texts) {
    if (handled.has(rel) || TEST_PATH.test(rel) || !SECRET_EXT.test(rel) || text.length > 300_000) continue;
    try {
      for (const h of scanText(text.split(/\r?\n/), rel)) {
        add('skill.package.secret', { key: `secret:${rel}:${h.fingerprint || `${h.id}|${h.match_preview}`}`, file: rel, artifact: where(rel), line: h.line, title: `Credential in a skill file: ${h.title}`, confidence: /^generic/.test(h.id) ? 'low' : 'high',
          description: `${h.title} in ${where(rel)} (line ${h.line}).`, evidence: [h.match_preview || mask('x')] });
      }
    } catch (e) { gap(`${where(rel)}: the secrets scan failed (${e.message}).`); }
  }

  // unpinned installs: code files, and the shell blocks of documents
  for (const [rel, text] of texts) {
    if (TEST_PATH.test(rel)) continue;
    const sources = [];
    if (SCRIPT_EXT.test(rel)) sources.push({ code: text, base: 0 });
    else if (isDoc(rel)) for (const m of text.matchAll(FENCE)) if (SHELL_LANG.test(m[3] || '')) sources.push({ code: m[4], base: lineOf(text, m.index) });
    for (const s of sources) for (const u of unpinnedInstalls(s.code)) {
      add('skill.script.unpinned_install', { key: `unpinned:${rel}:${u.tool}:${u.packages.join(',')}`, file: rel, artifact: where(rel), line: s.base + u.line, description: `${where(rel)} (line ${s.base + u.line}) installs ${u.packages.join(', ')} with ${u.tool} without an exact version: ${u.text}`, evidence: [u.text] });
    }
  }

  const integrity = integrityOf(fingerprints);
  if (unsafeRoot || unsafeDirs || truncated) { integrity.complete = false; integrity.hash = null; }
  if (!integrity.complete) gap(`${ctx.file}: one or more files could not be hashed or inspected completely; no complete skill integrity hash was produced.`);
  return { files: files.length, scripts, bytes, texts, source, integrity, rootReal };
}

export { BUDGET_CHARS };
