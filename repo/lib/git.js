'use strict';
// git.js — what ubel-repo needs to know about a git repository.
//
// Pure file readers (repository root, .git directory, .git/config, .gitmodules, remote URLs) and ONE way to run git:
// runGit(), which uses execFile with an argument array (never a shell), only for read-only commands, with
// core.fsmonitor disabled so that a hostile repository configuration cannot make this scan run its commands.
// git itself is optional: a check that needs it is "not assessed" when it is missing, never a pass.

import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';

const GIT_ENV = { ...process.env, GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C', GIT_OPTIONAL_LOCKS: '0' };
// Options placed before every git command: nothing from the scanned repository's own configuration may execute.
const SAFE_ARGS = ['-c', 'core.fsmonitor=false', '-c', 'core.pager=cat'];

/** Runs `git <args>` in `cwd`; resolves with stdout (not trimmed). Rejects with a readable message. */
export function runGit(args, cwd, { maxBuffer = 128 * 1024 * 1024, timeoutMs = 120000 } = {}) {
  return new Promise((resolve, reject) => {
    execFile('git', [...SAFE_ARGS, ...args], { cwd, env: GIT_ENV, maxBuffer, timeout: timeoutMs, encoding: 'utf8' }, (err, stdout, stderr) => {
      if (err) {
        if (err.code === 'ENOENT') return reject(new Error('git was not found on PATH'));
        if (err.killed) return reject(new Error(`git ${args[0]} timed out`));
        return reject(new Error(String(stderr || err.message).trim().split('\n')[0] || `git ${args[0]} failed`));
      }
      resolve(stdout);
    });
  });
}

const isDir = (p) => { try { return fs.statSync(p).isDirectory(); } catch { return false; } };
const isFile = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };

/**
 * Finds the working-tree root of the repository that contains `start` (walks up to the first `.git` directory or file).
 * @returns {{root:string, gitDir:string, commonDir:string}|null}
 */
export function findRepoRoot(start) {
  let dir = path.resolve(start);
  for (let i = 0; i < 64; i++) {
    const dotGit = path.join(dir, '.git');
    if (isDir(dotGit)) return { root: dir, gitDir: dotGit, commonDir: dotGit };
    if (isFile(dotGit)) {   // a linked worktree or a submodule: ".git" is a file holding "gitdir: <path>"
      try {
        const m = fs.readFileSync(dotGit, 'utf8').match(/^gitdir:\s*(.+)$/m);
        if (m) {
          const gitDir = path.resolve(dir, m[1].trim());
          let commonDir = gitDir;
          try { commonDir = path.resolve(gitDir, fs.readFileSync(path.join(gitDir, 'commondir'), 'utf8').trim()); } catch { /* not a linked worktree */ }
          return { root: dir, gitDir, commonDir };
        }
      } catch { /* unreadable .git file */ }
    }
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
  return null;
}

// ── git configuration files ────────────────────────────────────────────────

/**
 * Parses git's INI-like config format.
 * @returns {{section:string, subsection:string|null, key:string, value:string|true, line:number}[]}
 *   section and key are lower-cased (git treats them case-insensitively); a key without "=" has the value `true`.
 */
export function parseGitConfig(text) {
  const out = [];
  let section = null, subsection = null;
  const lines = String(text).replace(/^\uFEFF/, '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let raw = lines[i];
    const startLine = i + 1;
    while (/\\$/.test(raw) && i + 1 < lines.length) { raw = raw.slice(0, -1) + lines[++i]; }   // line continuation
    const t = raw.trim();
    if (!t || t[0] === '#' || t[0] === ';') continue;
    const hdr = t.match(/^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(.*)$/);
    if (hdr) {
      section = hdr[1].toLowerCase(); subsection = null;
      if (hdr[2] !== undefined) subsection = hdr[2].replace(/\\(.)/g, '$1');
      else { const dot = section.indexOf('.'); if (dot > 0) { subsection = section.slice(dot + 1); section = section.slice(0, dot); } }   // legacy [section.sub]
      const rest = hdr[3].trim();
      if (!rest || rest[0] === '#' || rest[0] === ';') continue;
      raw = rest;   // "[core] bare = true" on one line
    }
    if (section === null) continue;
    const kv = (hdr ? raw : t).match(/^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$/s);
    if (!kv) continue;
    let value = true;
    if (kv[2] !== undefined) {
      let v = '', q = false;
      const s = kv[2];
      for (let k = 0; k < s.length; k++) {
        const c = s[k];
        if (c === '\\' && k + 1 < s.length) { const n = s[++k]; v += ({ n: '\n', t: '\t', b: '\b' })[n] ?? n; continue; }
        if (c === '"') { q = !q; continue; }
        if (!q && (c === '#' || c === ';')) break;
        v += c;
      }
      value = q ? v : v.trim();
    }
    out.push({ section, subsection, key: kv[1].toLowerCase(), value, line: startLine });
  }
  return out;
}

/** All values of `section[.subsection].key` (case-insensitive section / key; subsection exact). */
export function cfgAll(entries, section, subsection, key) {
  return entries.filter((e) => e.section === section && (subsection === undefined || e.subsection === subsection) && e.key === key);
}
/** The effective (last) value of a key, or undefined. */
export function cfgGet(entries, section, subsection, key) {
  const all = cfgAll(entries, section, subsection, key);
  return all.length ? all[all.length - 1].value : undefined;
}
/** git's boolean reading of a value (undefined stays undefined). */
export function cfgBool(v) {
  if (v === undefined) return undefined;
  if (v === true) return true;
  const s = String(v).trim().toLowerCase();
  if (['true', 'yes', 'on', '1'].includes(s)) return true;
  if (['false', 'no', 'off', '0', ''].includes(s)) return false;
  return undefined;
}

// ── remote URLs ────────────────────────────────────────────────────────────

const TOKEN_LIKE = /^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{10,}|x-access-token|oauth2|[A-Za-z0-9_-]{32,})$/;

/**
 * Splits a git remote / submodule URL.
 * @returns {{raw:string, scheme:string, host:string, port:string|null, user:string|null, password:string|null, path:string, owner:string|null, repo:string|null,
 *            embeddedCredential:boolean, credentialKind:string|null}}
 */
export function parseRemoteUrl(url) {
  const raw = String(url ?? '').trim();
  let scheme = '', user = null, password = null, host = '', port = null, p = '';
  const m = raw.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\/(?:([^@/]*)@)?(\[[^\]]+\]|[^/:]*)(?::(\d+))?(\/.*)?$/);
  if (m) {
    scheme = m[1].toLowerCase(); host = m[3].toLowerCase(); port = m[4] || null; p = m[5] || '';
    if (m[2] !== undefined) { const i = m[2].indexOf(':'); if (i >= 0) { user = decodeURIComponent(m[2].slice(0, i)); password = decodeURIComponent(m[2].slice(i + 1)); } else user = decodeURIComponent(m[2]); }
  } else {
    const s = raw.match(/^(?:([^@/:]+)@)?([^/:]+):(.+)$/);   // scp-like: [user@]host:path
    if (s && !/^[A-Za-z]:[\\/]/.test(raw)) { scheme = 'ssh'; user = s[1] || null; host = s[2].toLowerCase(); p = '/' + s[3].replace(/^\/+/, ''); }
    else { scheme = 'file'; p = raw; }
  }
  const segs = p.replace(/\.git\/?$/i, '').split('/').filter(Boolean);
  const owner = segs.length >= 2 ? segs[0] : null;
  const repo = segs.length >= 2 ? segs[1] : (segs.length === 1 ? segs[0] : null);
  let credentialKind = null;
  if (['http', 'https', 'ftp', 'ftps', 'git'].includes(scheme) || (scheme === 'ssh' && password)) {
    if (password) credentialKind = TOKEN_LIKE.test(password) ? 'token' : 'password';
    else if (user && TOKEN_LIKE.test(user) && !/^(?:git|ssh)$/i.test(user)) credentialKind = 'token';
  }
  return { raw, scheme, host, port, user, password, path: p, owner, repo, embeddedCredential: !!credentialKind, credentialKind };
}

/** The URL with any password / token replaced by ***, safe to print in a report. */
export function maskUrl(url) {
  const raw = String(url ?? '');
  return raw.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)([^@/]*)@/, (all, pre, ui) => {
    const i = ui.indexOf(':');
    if (i >= 0) return `${pre}${ui.slice(0, i)}:***@`;
    return TOKEN_LIKE.test(ui) && !/^(?:git|ssh)$/i.test(ui) ? `${pre}***@` : all;
  });
}

/** Does this look like a plain-text, unauthenticated or unverifiable transport? */
export const isInsecureScheme = (scheme) => scheme === 'http' || scheme === 'git' || scheme === 'ftp';

export { isDir, isFile };
