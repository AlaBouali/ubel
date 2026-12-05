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
const MAX_FILES = 3000, MAX_DEPTH = 10, MAX_TEXT = 1024 * 1024, MAX_HASH = 32 * 1024 * 1024;
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|mocks?)\//i;
const TEXT_EXT = /\.(?:md|markdown|mdx|txt|rst|adoc|json|jsonc|ya?ml|toml|ini|cfg|conf|properties|env|plist|xml|csv|tsv|html?|css|sql|sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|jsx|ts|tsx|rb|pl|php|go|rs|java|kt|swift|lua|r)$/i;
const SCRIPT_EXT = /\.(?:sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyw|js|mjs|cjs|ts|tsx|rb|pl|php|go|rs|lua)$/i;
const SECRET_EXT = /(?:^|\/)\.env(?:\.[\w.-]+)?$|\.(?:json|jsonc|ya?ml|toml|ini|cfg|conf|properties|txt|md|markdown|plist|xml|csv|env)$/i;

const BIN_EXT = /\.(?:so|dll|exe|dylib|jar|node|class|pyc|pyo|wasm|msi|dmg|apk|deb|rpm|sys|scr)$/i;
const ARCHIVE_EXT = /\.(?:zip|tar|gz|tgz|bz2|xz|7z|rar|zst|whl|egg)$/i;
const DOC_ZIP = /\.(?:docx|xlsx|pptx|docm|xlsm|pptm|dotx|xltx|potx|odt|ods|odp|epub)$/i;     // zip containers that are documents, not archives of code
const hex = b => b.toString('hex');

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

/** Every entry under `dir`, links not followed. */
export function walkSkill(dir) {
  const entries = [];
  let truncated = false, skippedDirs = 0;
  const rootReal = (() => { try { return fs.realpathSync(dir); } catch { return path.resolve(dir); } })();
  const stack = [[dir, '', 0]];
  while (stack.length) {
    const [cur, rel, depth] = stack.pop();
    let names; try { names = fs.readdirSync(cur); } catch { continue; }
    for (const n of names.sort()) {
      const abs = path.join(cur, n), r = rel ? `${rel}/${n}` : n;
      let st; try { st = fs.lstatSync(abs); } catch { continue; }
      if (entries.length >= MAX_FILES) { truncated = true; return { entries, truncated, skippedDirs, rootReal }; }
      if (st.isSymbolicLink()) {
        let target = ''; try { target = fs.readlinkSync(abs); } catch { /* unreadable link */ }
        const resolved = path.resolve(cur, target);
        let real = resolved; try { real = fs.realpathSync(abs); } catch { /* dangling: judge by where it points */ }
        entries.push({ rel: r, abs, kind: 'link', target, escapes: !isInside(rootReal, real), mode: st.mode });
      } else if (st.isDirectory()) {
        if (SKIP.has(n)) { skippedDirs++; continue; }
        entries.push({ rel: r, abs, kind: 'dir', mode: st.mode });
        if (depth < MAX_DEPTH) stack.push([abs, r, depth + 1]); else truncated = true;
      } else if (st.isFile()) entries.push({ rel: r, abs, kind: 'file', size: st.size, mode: st.mode });
    }
  }
  return { entries, truncated, skippedDirs, rootReal };
}

const sha = b => crypto.createHash('sha256').update(b).digest('hex');
function hashFile(abs, size) {
  if (size > MAX_HASH) return `big:${size}`;
  try { return sha(fs.readFileSync(abs)); } catch { return 'unreadable'; }
}

/** Per-file hashes and one hash over all of them: what the next scan compares against. */
export function integrityOf(items) {
  const files = items.slice().sort((a, b) => (a.path < b.path ? -1 : 1));
  const hash = sha(files.map(f => `${f.path}\0${f.sha256}\n`).join(''));
  return { hash, files };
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
  const { entries, truncated, skippedDirs, rootReal } = walkSkill(dir);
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
    fingerprints.push({ path: e.rel, sha256: hashFile(e.abs, e.size), bytes: e.size });
    let head = Buffer.alloc(0);
    try { const fd = fs.openSync(e.abs, 'r'); try { head = Buffer.alloc(Math.min(512, e.size)); fs.readSync(fd, head, 0, head.length, 0); } finally { fs.closeSync(fd); } } catch { gap(`${where(e.rel)} could not be read.`); continue; }
    const cls = classifyFile(e.rel, head);
    if (cls === 'binary') add('skill.package.binary', { key: `binary:${e.rel}`, file: e.rel, artifact: where(e.rel), description: `${where(e.rel)} is a compiled file (${e.size} bytes). Its behaviour cannot be reviewed from the skill.`, evidence: [`${e.rel} (${e.size} bytes)`] });
    else if (cls === 'archive') add('skill.package.archive', { key: `archive:${e.rel}`, file: e.rel, artifact: where(e.rel), description: `${where(e.rel)} is an archive (${e.size} bytes); what is inside it is not part of this scan.`, evidence: [`${e.rel} (${e.size} bytes)`] });
    else if (!head.includes(0) && TEXT_EXT.test(e.rel) || (!head.includes(0) && !/\.[A-Za-z0-9]+$/.test(e.rel))) {
      if (e.size > MAX_TEXT) { gap(`${where(e.rel)} is larger than ${MAX_TEXT / 1024} KB and was not read for instructions or secrets.`); continue; }
      try { texts.set(e.rel, fs.readFileSync(e.abs, 'utf8')); } catch { gap(`${where(e.rel)} could not be read.`); }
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

  return { files: files.length, scripts, bytes, texts, source, integrity: integrityOf(fingerprints), rootReal };
}

export { BUDGET_CHARS };
