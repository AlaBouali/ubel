'use strict';
// discover.js — where agent skills, agents and custom commands live, and how to find the ones to scan.
//
// A skill is a folder with a SKILL.md. An agent (subagent) and a custom command are a single Markdown file. Clients read them from fixed places
// under the user's home directory and under a project. The list below is the places the clients document or are known to use; anything else
// is scanned with --path. A place that does not exist is skipped without a word: most machines have only some of them.

import fs from 'node:fs';
import path from 'node:path';

// [client, relative folder, kind]
const USER_PLACES = [
  ['claude', '.claude/skills', 'skill'], ['claude', '.claude/agents', 'agent'], ['claude', '.claude/commands', 'command'],
  ['codex', '.codex/skills', 'skill'], ['agents', '.agents/skills', 'skill'], ['gemini', '.gemini/skills', 'skill'],
];
const PROJECT_PLACES = [
  ['claude', '.claude/skills', 'skill'], ['claude', '.claude/agents', 'agent'], ['claude', '.claude/commands', 'command'],
  ['codex', '.codex/skills', 'skill'], ['agents', '.agents/skills', 'skill'], ['gemini', '.gemini/skills', 'skill'], ['github', '.github/skills', 'skill'],
];
const SKIP_DIRS = new Set(['node_modules', '.git', '__pycache__', '.venv', 'venv', '.tox', 'dist', 'build']);
const MAX_ITEMS = 2000;

// lstat is intentional: discovery must not turn a directory or manifest symlink into a traversal.
const lstat = p => { try { return fs.lstatSync(p); } catch { return null; } };
const isDir = p => !!lstat(p)?.isDirectory();
const isFile = p => !!lstat(p)?.isFile();
const isLink = p => !!lstat(p)?.isSymbolicLink();
const list = p => { try { return fs.readdirSync(p, { withFileTypes: true }); } catch { return []; } };

/** Folders under `root` (at any depth up to `depth`) that hold a SKILL.md. */
function skillDirs(root, depth, out, seen) {
  if (out.length >= MAX_ITEMS) return;
  // A regular SKILL.md is sufficient; a symlinked manifest is also surfaced so the
  // scanner can report it, but the manifest itself is never opened.
  const manifest = lstat(path.join(root, 'SKILL.md'));
  if (manifest?.isFile() || manifest?.isSymbolicLink()) { const real = safeReal(root); if (!seen.has(real)) { seen.add(real); out.push(root); } return; }
  if (depth <= 0) return;
  for (const e of list(root)) {
    // Dirent.isDirectory() is false for symlinks. Never stat() a link to decide
    // whether it is a directory: stat() follows it.
    if (SKIP_DIRS.has(e.name) || !e.isDirectory()) continue;
    const p = path.join(root, e.name);
    if (isDir(p)) skillDirs(p, depth - 1, out, seen);
  }
}
const safeReal = p => { const st = lstat(p); if (st?.isSymbolicLink()) return path.resolve(p); try { return fs.realpathSync(p); } catch { return p; } };

/** Markdown files under `root`, as agents / commands (a command in a sub-folder is named "folder:name"). */
function markdownFiles(root, depth, out, base = root) {
  if (out.length >= MAX_ITEMS) return;
  for (const e of list(root)) {
    if (SKIP_DIRS.has(e.name)) continue;
    const p = path.join(root, e.name);
    if (e.isDirectory() && depth > 0) markdownFiles(p, depth - 1, out, base);
    else if ((e.isFile() || e.isSymbolicLink()) && /\.(?:md|markdown)$/i.test(e.name)) out.push({ file: p, stem: path.relative(base, p).replace(/\.(?:md|markdown)$/i, '').split(path.sep).join(':') });
  }
}

/** Plugin folders hold skills / agents / commands under `skills/`, `agents/`, `commands/`. Found by name, to a bounded depth. */
function pluginParts(root, out, depth = 7) {
  if (out.length >= MAX_ITEMS || depth < 0) return;
  for (const e of list(root)) {
    if (SKIP_DIRS.has(e.name) || !e.isDirectory()) continue;
    const p = path.join(root, e.name);
    if (e.name === 'skills' || e.name === 'agents' || e.name === 'commands') out.push({ dir: p, kind: e.name === 'skills' ? 'skill' : e.name === 'agents' ? 'agent' : 'command' });
    else pluginParts(p, out, depth - 1);
  }
}

/**
 * @param {{home:string, projects:string[], paths:string[], user:boolean, plugins:boolean}} o
 * @returns {{items:object[], gaps:string[], notes:string[]}}
 *   item = { client, scope, kind, dir (skills), file, stem }
 */
export function discover({ home, projects, paths, user = true, plugins = true }) {
  const items = [], gaps = [], notes = [];
  const seen = new Set();
  const addPlace = (client, scope, kind, dir) => {
    if (!isDir(dir)) return;
    if (kind === 'skill') {
      const found = []; skillDirs(dir, 2, found, new Set());
      for (const d of found) { const real = safeReal(d); if (!seen.has(`s:${real}`)) { seen.add(`s:${real}`); items.push({ client, scope, kind, dir: d, file: path.join(d, 'SKILL.md') }); } }
    } else {
      const files = []; markdownFiles(dir, 3, files);
      for (const f of files) { const real = safeReal(f.file); if (!seen.has(`f:${real}`)) { seen.add(`f:${real}`); items.push({ client, scope, kind, dir: null, file: f.file, stem: f.stem }); } }
    }
  };
  if (user && !paths.length) {
    for (const [client, rel, kind] of USER_PLACES) addPlace(client, 'user', kind, path.join(home, rel));
    if (plugins) {
      const parts = []; pluginParts(path.join(home, '.claude', 'plugins'), parts);
      for (const p of parts) addPlace('claude', 'plugin', p.kind, p.dir);
    }
  }
  if (!paths.length) for (const proj of projects) for (const [client, rel, kind] of PROJECT_PLACES) addPlace(client, 'project', kind, path.join(proj, rel));
  for (const raw of paths) {
    const p = path.resolve(raw);
    if (isFile(p)) {
      if (/^SKILL\.md$/i.test(path.basename(p))) { const real = safeReal(path.dirname(p)); if (!seen.has(`s:${real}`)) { seen.add(`s:${real}`); items.push({ client: 'path', scope: 'target', kind: 'skill', dir: path.dirname(p), file: p }); } }
      else if (/\.(?:md|markdown)$/i.test(p)) items.push({ client: 'path', scope: 'target', kind: /[\\/]agents[\\/]/.test(p) ? 'agent' : 'command', dir: null, file: p, stem: path.basename(p).replace(/\.(?:md|markdown)$/i, '') });
      else gaps.push(`--path ${raw}: not a SKILL.md or a Markdown file.`);
    } else if (isLink(p)) {
      gaps.push(`--path ${raw}: symbolic links are not followed; pass the real file or directory if it should be scanned.`);
    } else if (isDir(p)) {
      const before = items.length;
      const dirs = []; skillDirs(p, 6, dirs, new Set());
      for (const d of dirs) { const real = safeReal(d); if (!seen.has(`s:${real}`)) { seen.add(`s:${real}`); items.push({ client: 'path', scope: 'target', kind: 'skill', dir: d, file: path.join(d, 'SKILL.md') }); } }
      const parts = []; if (/^(?:agents|commands)$/.test(path.basename(p))) parts.push({ dir: p, kind: path.basename(p) === 'agents' ? 'agent' : 'command' }); else pluginParts(p, parts, 5);
      for (const part of parts.filter(x => x.kind !== 'skill')) addPlaceTarget(items, seen, part);
      if (items.length === before) gaps.push(`--path ${raw}: no SKILL.md, agent or command definition found under it.`);
    } else gaps.push(`--path ${raw}: no such file or directory.`);
  }
  if (items.length >= MAX_ITEMS) gaps.push(`More than ${MAX_ITEMS} skills, agents and commands were found; only the first ${MAX_ITEMS} are scanned.`);
  return { items: items.slice(0, MAX_ITEMS), gaps, notes };

  function addPlaceTarget(list, seenSet, part) {
    const files = []; markdownFiles(part.dir, 3, files);
    for (const f of files) { const real = safeReal(f.file); if (!seenSet.has(`f:${real}`)) { seenSet.add(`f:${real}`); list.push({ client: 'path', scope: 'target', kind: part.kind, dir: null, file: f.file, stem: f.stem }); } }
  }
}
