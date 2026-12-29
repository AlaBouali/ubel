'use strict';
// skill/index.js — the engine behind ubel-agent-skill (bin/agent-skill.js): security scan of Agent Skills (a folder with a SKILL.md), subagent
// definitions and custom commands — the files a client loads into the model's context and the code a skill ships.
//
// Static and offline: it reads files, follows no link out of a skill's folder, fetches nothing, runs nothing. A skill is treated as what it is: text that
// the model follows, a list of tools it may use without asking, hooks that run commands, and scripts that run with the agent's privileges.
//
//   manifest     name and description against the specification; look-alike and homoglyph names; the same name defined twice; descriptions that claim every task
//   permission   allowed-tools that approve shells / whole MCP servers, permission mode that turns prompts off, hooks that run commands
//   instructions injection, hidden Unicode and comments, commands to run (curl | sh …), credentials read and sent out, config tampering, remote instructions
//   scripts      the code the skill ships (UBEL's behaviour analyser and secrets engine)
//   package      binaries, archives, links that leave the folder, files other users can write, credentials in data files
//   integrity    a SHA-256 over the skill compared with the previous scan: a skill that changed after you reviewed it
//
// Reports go through the same pipeline as the MCP scanners (mcp/lib/report.js): latest.agent_skill.* in .ubel/reports, the history zip, the diff.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import './lib/rules.js';
import { SEVERITY_RANK, SEVERITIES } from '../mobile/lib/rules.js';
import { Findings } from '../mobile/lib/findings.js';
import { Notes, gap } from '../mobile/lib/coverage.js';
import { parseFailOn, evaluateGate } from '../mobile/index.js';
import { provisionAssetAt } from '../sca/report_naming.js';
import { ignoredTag } from '../canonical/marks.js';
import { flattenFindings } from '../mobile/lib/report.js';
import { loadBaseline, writeReports } from '../mcp/lib/report.js';
import { BUDGET_CHARS, snip } from '../mcp/lib/defs.js';
import { discover } from './lib/discover.js';
import { splitFrontmatter, field, toolList } from './lib/frontmatter.js';
import { checkManifest, checkPermissions, checkInstructions, checkHidden, shadowing } from './lib/checks.js';
import { scanSkillFolder, integrityOf, hashFile } from './lib/files.js';
import { startScan } from '../integrations/minerva/session.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TOOL_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8')).version;
const VALID_SEVERITIES = new Set(SEVERITIES);
export const MODE = { tool: 'ubel-agent-skill', tag: 'agent_skill' };
const MAX_DEFINITION = 2 * 1024 * 1024;
const MAX_INTEGRITY_FILES = 400;

export const HELP = `
ubel-agent-skill — security scan of Agent Skills, agents and custom commands (Node standard library only; static: reads files, runs nothing, fetches nothing)

Usage: ubel-agent-skill [options] [path ...]

What is scanned
  (default)                 the skills, agents and commands of this user (~/.claude, ~/.codex, ~/.agents, ~/.gemini, Claude plugins) and of the
                            working directory (.claude/, .agents/, .codex/, .github/skills, .gemini/)
  path ... / --path <p>     a skill folder, a folder of skills, a SKILL.md, an agent or command .md file, or any folder to search; repeatable.
                            When given, the default locations are not read.
  --project <dir>           look for project-scoped skills in this directory; repeatable (default: the working directory)
  --home <dir>              locate user-level skills under this directory (default: the current user's home)
  --no-user                 do not read the user-level locations
  --no-plugins              do not search ~/.claude/plugins

Reported: injection and hidden text in what the model reads, commands that download and run code, credentials read and sent out, tools pre-approved
without asking, hooks, look-alike names, shipped binaries and links that leave the folder, secrets, risky code, and a skill that changed since the
previous scan (SHA-256 per file, compared with .ubel/reports/latest.agent_skill.json).

Output
  --working-dir <dir>       where .ubel/reports is written (default: the current directory)
  --min-severity <s>        hide findings below this severity in the report (${SEVERITIES.join(' | ')}; default info)
  --fail-on <s>             exit 2 when a finding at or above this severity exists: none | ${SEVERITIES.join(' | ')} | <count>:<severity> (default critical)
  --allow-partial           exit 0 even when part of the analysis could not be done (otherwise exit 3)
  --quiet / --verbose

Exit codes: 0 ok · 1 error · 2 gate tripped · 3 analysis incomplete
`;

const ALLOWED = new Set(['--help', '-h', '--working-dir', '--min-severity', '--fail-on', '--allow-partial', '--verbose', '--quiet', '--path', '--project', '--home', '--no-user', '--no-plugins']);

export function parseArgs(argv) {
  const args = { paths: [], projects: [], noUser: false, noPlugins: false, minSeverity: 'info', failOn: 'critical', verbose: false, quiet: false, allowPartial: false };
  const bad = msg => { console.error(`${msg}\n`); console.log(HELP); process.exit(2); };
  const value = (flag, i) => { const v = argv[i + 1]; if (v === undefined || (v.startsWith('--') && v.length > 2)) bad(`${flag} requires a value`); return v; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('-') && !ALLOWED.has(a)) bad(`Unknown argument for ${MODE.tool}: ${a}`);
    if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
    else if (a === '--path') args.paths.push(value(a, i++));
    else if (a === '--project') args.projects.push(value(a, i++));
    else if (a === '--home') args.home = value(a, i++);
    else if (a === '--no-user') args.noUser = true;
    else if (a === '--no-plugins') args.noPlugins = true;
    else if (a === '--working-dir') args.workingDir = value(a, i++);
    else if (a === '--min-severity') args.minSeverity = value(a, i++);
    else if (a === '--fail-on') args.failOn = value(a, i++);
    else if (a === '--allow-partial') args.allowPartial = true;
    else if (a === '--verbose') args.verbose = true;
    else if (a === '--quiet') args.quiet = true;
    else if (!a.startsWith('-')) args.paths.push(a);
  }
  if (!VALID_SEVERITIES.has(args.minSeverity)) bad(`--min-severity must be one of: ${SEVERITIES.join(', ')}`);
  args.failOnParsed = parseFailOn(args.failOn);
  if (!args.failOnParsed) bad(`--fail-on must be "none", one of: ${SEVERITIES.join(', ')}, or "<count>:<severity>" (got "${args.failOn}")`);
  return args;
}

const clean = s => String(s ?? '').replace(/[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁦-⁩﻿]/g, '·');
const inside = (root, p) => { const r = path.relative(root, p); return r !== '' && !r.startsWith('..') && !path.isAbsolute(r); };
const posix = p => p.split(path.sep).join('/');

/** Open a regular file without following a final-component symlink. Verify the opened
 * descriptor still identifies the file observed by lstat, then read at most `limit`. */
function readRegularFile(abs, limit = MAX_DEFINITION) {
  const before = fs.lstatSync(abs);
  if (!before.isFile() || before.isSymbolicLink()) {
    const err = new Error('not a regular file (symbolic links are not followed)');
    err.code = before.isSymbolicLink() ? 'ELOOP' : 'EINVAL';
    throw err;
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(abs, flags);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
      const err = new Error('file changed while it was being opened');
      err.code = 'ESTALE';
      throw err;
    }
    const size = Math.min(opened.size, limit);
    const buf = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
      const n = fs.readSync(fd, buf, offset, size - offset, offset);
      if (!n) break;
      offset += n;
    }
    return { text: buf.subarray(0, offset).toString('utf8'), size: opened.size };
  } finally {
    fs.closeSync(fd);
  }
}

/** Runs the whole scan and returns what the report needs; writes nothing. Exported for use as a library. */
export async function scanSkills(args, { log = () => {} } = {}) {
  const notes = new Notes();
  const findings = new Findings();
  const home = args.home ? path.resolve(args.home) : os.homedir();
  const workingDir = args.workingDir ? path.resolve(args.workingDir) : process.cwd();
  const projects = (args.projects.length ? args.projects : [workingDir]).map(p => path.resolve(p));
  const baseline = loadBaseline(workingDir, MODE.tag);
  const budget = { left: BUDGET_CHARS, exhausted: false };
  const g = m => gap(notes, m);

  // Paths in a report are for people: under the home directory as ~/…, under a project or the working directory relative to it, otherwise the folder name.
  const targets = args.paths.map(p => path.resolve(p));
  const display = (abs, scope) => {
    if (scope === 'target') {
      for (const t of targets) { if (abs === t) return path.basename(abs); if (inside(t, abs)) return `${path.basename(t)}/${posix(path.relative(t, abs))}`; }
    }
    const roots = [...projects, workingDir].sort((a, b) => b.length - a.length);
    const underProject = () => { for (const r of roots) if (inside(r, abs)) return posix(path.relative(r, abs)); return null; };
    const underHome = () => (inside(home, abs) ? `~/${posix(path.relative(home, abs))}` : null);
    const first = (scope === 'user' || scope === 'plugin') ? [underHome, underProject] : [underProject, underHome];
    for (const f of first) { const v = f(); if (v) return v; }
    return `${path.basename(path.dirname(abs))}/${path.basename(abs)}`;
  };

  const found = discover({ home, projects, paths: args.paths, user: !args.noUser, plugins: !args.noPlugins });
  for (const m of found.gaps) g(m);
  log(`Found ${found.items.length} skill(s), agent(s) and command(s).`);

  const records = [];
  const used = new Set();
  const scanned = { skills: 0, agents: 0, commands: 0, files: 0, scripts: 0 };
  for (const item of found.items) {
    let text;
    try {
      const read = readRegularFile(item.file, MAX_DEFINITION);
      if (read.size > MAX_DEFINITION) g(`${display(item.file, item.scope)} is larger than ${MAX_DEFINITION / 1048576} MB; only its first part was read.`);
      text = read.text;
    } catch (e) {
      g(`${display(item.file, item.scope)} could not be read (${e.code || e.message}); symbolic links are never followed.`);
      // Keep a skill folder with a symlinked SKILL.md in the scan so walkSkill can
      // report the link itself; never parse or read its target.
      if (item.dir && item.kind === 'skill') text = '';
      else continue;
    }

    const fileShown = display(item.file, item.scope);
    const dirName = item.dir ? path.basename(item.dir) : null;
    const fm = splitFrontmatter(text);
    const rawName = field(fm.data, 'name');
    const name = (typeof rawName === 'string' && rawName.trim()) || dirName || item.stem || path.basename(item.file, path.extname(item.file));
    let id = `${item.client}:${item.scope}:${item.kind}:${name}`, n = 1;
    while (used.has(id)) id = `${item.client}:${item.scope}:${item.kind}:${name}~${++n}`;
    used.add(id);
    const mainRel = path.basename(item.file);
    const add = (rule, f) => findings.add(rule, { app: id, origin: 'app', artifact: fileShown, file: mainRel, ...f });
    const ctx = { add, gap: g, findings, app: id, home, kind: item.kind, name, dirName, fm, file: fileShown, text, mainAbs: item.file };

    checkManifest(ctx);
    checkPermissions(ctx);
    checkHidden(ctx, { rel: mainRel, text, isMain: true });
    checkInstructions(ctx, { rel: mainRel, text, isMain: true }, budget);
    if (budget.exhausted) g('The scan budget for text was used up; part of the skills was not checked for instructions to the model.');

    let pkg = null;
    if (item.dir) pkg = scanSkillFolder(item.dir, ctx, budget);
    const integrity = pkg ? pkg.integrity : integrityOf([{ path: mainRel, sha256: hashFile(item.file), bytes: fs.lstatSync(item.file).size }]);
    if (!integrity.complete) g(`${fileShown}: integrity could not be established with a complete SHA-256; it will not be treated as unchanged.`);

    const description = field(fm.data, 'description');
    const hooks = field(fm.data, 'hooks');
    const allowed = toolList(field(fm.data, 'allowed-tools', 'allowedTools', 'tools', 'allowed_tools'));
    const rec = {
      id, key: `skill|${fileShown}`, name, client: item.client, scope: item.scope, file: fileShown, transport: 'skill', target: fileShown,
      skill: {
        name, kind: item.kind, description: typeof description === 'string' ? snip(description, 300) : null, allowed_tools: allowed,
        model: typeof field(fm.data, 'model') === 'string' ? field(fm.data, 'model') : null, hooks: hooks && typeof hooks === 'object' ? Object.values(hooks).flat().length : 0,
        files: pkg ? pkg.files : 1, scripts: pkg ? pkg.scripts : 0, bytes: pkg ? pkg.bytes : Buffer.byteLength(text),
      },
      integrity: { algorithm: 'sha256-stream-v1', complete: integrity.complete, hash: integrity.hash, files: integrity.files.length > MAX_INTEGRITY_FILES ? [] : integrity.files, file_count: integrity.files.length },
    };
    if (pkg?.source) rec.source = { root: item.dir ? `${fileShown.replace(/[^/]*$/, '').replace(/\/$/, '') || '.'}` : fileShown, files: pkg.source.files, analysed: pkg.source.analysed, tools: [], code: pkg.source.code };
    scanned[item.kind === 'skill' ? 'skills' : item.kind === 'agent' ? 'agents' : 'commands']++;
    scanned.files += rec.skill.files; scanned.scripts += rec.skill.scripts;
    records.push(rec);
  }

  shadowing(records.filter(r => r.scope !== 'plugin'), (rec, rule, f) => findings.add(rule, { app: rec.id, origin: 'app', file: path.basename(rec.file), ...f }));

  // ── integrity against the previous scan ────────────────────────────────────────────────────────────────────────────────────
  let compared = 0;
  for (const rec of records) {
    const prev = baseline.get(rec.key)?.skill;
    if (!rec.integrity.complete || !rec.integrity.hash) {
      g(`${rec.file}: integrity comparison was skipped because one or more files could not be hashed completely.`);
      continue;
    }
    if (!prev) { if (baseline.size) findings.add('skill.integrity.added', { app: rec.id, origin: 'app', artifact: rec.file, file: path.basename(rec.file), key: 'added', description: `${rec.skill.kind} "${rec.name}" (${rec.file}) was not in the previous scan.`, evidence: [rec.file] }); continue; }
    const previousHashesComplete = prev.algorithm === 'sha256-stream-v1' && prev.complete !== false && !!prev.hash && !(prev.files || []).some(f => f.sha256 == null || f.sha256 === 'unreadable' || String(f.sha256).startsWith('big:'));
    if (!previousHashesComplete) {
      g(`${rec.file}: the previous integrity baseline used an incomplete file hash; this scan establishes a complete baseline, but cannot compare changes against that older baseline.`);
      continue;
    }
    compared++;
    if (prev.hash === rec.integrity.hash) continue;
    const before = new Map((prev.files || []).map(f => [f.path, f.sha256])), after = new Map(rec.integrity.files.map(f => [f.path, f.sha256]));
    const changed = [], added = [], removed = [];
    if (before.size && after.size) {
      for (const [p, h] of after) { if (!before.has(p)) added.push(p); else if (before.get(p) !== h) changed.push(p); }
      for (const p of before.keys()) if (!after.has(p)) removed.push(p);
    }
    const parts = [changed.length && `changed: ${changed.slice(0, 8).join(', ')}`, added.length && `added: ${added.slice(0, 8).join(', ')}`, removed.length && `removed: ${removed.slice(0, 8).join(', ')}`].filter(Boolean);
    findings.add('skill.integrity.changed', { app: rec.id, origin: 'app', artifact: rec.file, file: path.basename(rec.file), key: `changed:${rec.integrity.hash.slice(0, 16)}`,
      description: `${rec.skill.kind} "${rec.name}" (${rec.file}) is not what it was at the previous scan${parts.length ? ` (${parts.join('; ')})` : ''}. Review the change before using it again.`, evidence: parts.length ? parts : [`hash ${prev.hash.slice(0, 12)}… → ${rec.integrity.hash.slice(0, 12)}…`] });
  }
  const previousCount = baseline.size;
  if (previousCount && !compared && records.length && !notes.some(n => /integrity baseline|integrity comparison was skipped/.test(n))) notes.push('None of the skills of this scan was in the previous report, so none could be compared (a different set of folders was scanned).');
  if (!baseline.size) notes.push('No previous scan of skills was found in this working directory, so changes to skills cannot be reported yet; the next scan will compare against this one.');
  if (!records.length) notes.push('No skill, agent or command was found. Use --path <dir> to point at a folder.');
  notes.push('Static scan: skills were read, not run, and nothing was fetched. Names are checked against a short curated list of well-known skills, not a registry.');

  const uniq = a => [...new Set(a)];
  const keptGaps = uniq(notes.gaps || []), keptNotes = uniq([...notes]);
  notes.length = 0; notes.push(...keptNotes); notes.gaps.length = 0; notes.gaps.push(...keptGaps);
  return { servers: records, findings, notes, files: [], scanned, packages: [] };
}

/** The command line behind bin/agent-skill.js. */
export async function runCli() {
  const args = parseArgs(process.argv.slice(2));
  const workingDir = args.workingDir ? path.resolve(args.workingDir) : process.cwd();
  provisionAssetAt(workingDir);
  await startScan(MODE.tag, workingDir);
  const log = args.quiet || !args.verbose ? () => {} : m => console.log(m);
  let scan;
  try { scan = await scanSkills(args, { log }); }
  catch (e) { console.error(`[${MODE.tool}] ${e.message}`); process.exitCode = 1; return; }

  const rank = SEVERITY_RANK[args.minSeverity];
  const everything = scan.findings.list.slice();
  const shown = everything.filter(f => (SEVERITY_RANK[f.severity] ?? 4) <= rank);
  const gate = evaluateGate({ failOn: args.failOnParsed, findings: everything, dependencies: [], gaps: scan.notes.gaps || [], allowPartial: args.allowPartial });
  scan.findings.list = shown;
  const identity = args.paths.length ? crypto.createHash('sha256').update(JSON.stringify(args.paths.map(x => path.resolve(x)).sort())).digest('hex').slice(0, 12) : '';
  const payload = await writeReports({
    tag: MODE.tag, tool: MODE.tool,
    meta: { generated_at: new Date().toISOString(), tool_version: TOOL_VERSION, min_severity: args.minSeverity, hidden_by_filter: everything.length - shown.length, gate },
    scan, identity, workingDir, quiet: args.quiet,
  });

  if (!args.quiet) {
    const c = payload.summary.counts, s = scan.scanned;
    console.log(`\n=== Agent skill security scan: ${s.skills} skill(s), ${s.agents} agent(s), ${s.commands} command(s) ===`);
    console.log(`Issues: ${payload.summary.total}  (critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info})`);
    for (const f of flattenFindings(payload).filter(x => x.severity !== 'info').slice(0, 40)) console.log(`  [${f.severity.toUpperCase()}] ${clean(f.title)} -- ${clean(f.artifact)}${ignoredTag(f)}`);
    for (const n of payload.analysis_notes) console.log(`  note: ${clean(n)}`);
    if (payload.diffs) console.log(`  diff vs previous scan: ${payload.diffs.summary ? JSON.stringify(payload.diffs.summary) : 'see the Diffs tab'}`);
  }
  if (gate.exit_code === 2) console.error(`[${MODE.tool}] gate FAILED: ${gate.hits} issue(s) at or above ${args.failOnParsed.severity}${gate.tolerated ? ` (${gate.tolerated} tolerated)` : ''} (--fail-on ${gate.fail_on}).`);
  else if (gate.exit_code === 3) console.error(`[${MODE.tool}] gate INCOMPLETE: nothing tripped --fail-on ${gate.fail_on}, but ${gate.gaps} part(s) could not be analysed, so a clean result is not proof that everything is clean (exit 3; --allow-partial accepts this).`);
  process.exitCode = gate.exit_code;
}
