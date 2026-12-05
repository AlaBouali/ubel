'use strict';
// workflows.js — reads GitHub Actions workflow files (.github/workflows/*.yml) and composite actions (action.yml) from a working
// tree and turns them into a small model the checks share. Node built-ins plus UBEL's own block-YAML reader only.
//
// Line numbers are best effort: the YAML reader keeps no positions, so a line is found by searching the file text for the
// construct, in document order. A finding says "line 42", never a column.

import fs from 'node:fs';
import path from 'node:path';
import { parseYaml } from '../../package/lib/yaml.js';

const MAX_FILE = 2 * 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', 'vendor', '.terraform']);
const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
const arr = (v) => (Array.isArray(v) ? v : []);

class SourceFile {
  constructor(rel, abs, text, kind) {
    this.rel = rel; this.abs = abs; this.text = text; this.kind = kind;
    this.lines = text.split(/\r?\n/);
    this.doc = null; this.parseError = null;
    try { this.doc = parseYaml(text); } catch (e) { this.parseError = e.message || String(e); }
    if (this.parseError === null && !isObj(this.doc)) this.parseError = 'the file is not a YAML mapping';
  }
  /** 1-based number of the first line at or after `from` (1-based) for which `pred(line)` is true; 0 when none. */
  findLine(pred, from = 1) {
    for (let i = Math.max(0, from - 1); i < this.lines.length; i++) if (pred(this.lines[i])) return i + 1;
    return 0;
  }
  /** Line of the first occurrence of `needle` (a string) at or after `from`; falls back to a search from the top. */
  find(needle, from = 1) {
    const n = String(needle);
    const first = n.split('\n').find((s) => s.trim()) ?? n;
    return this.findLine((l) => l.includes(first.trim()), from) || this.findLine((l) => l.includes(first.trim()), 1);
  }
}

function collect(dir, rel, out, depth, matcher, kind) {
  if (depth > 6) return;
  let names;
  try { names = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const d of names.sort((a, b) => a.name.localeCompare(b.name))) {
    if (SKIP_DIRS.has(d.name)) continue;
    const abs = path.join(dir, d.name), r = rel ? `${rel}/${d.name}` : d.name;
    if (d.isDirectory()) collect(abs, r, out, depth + 1, matcher, kind);
    else if (d.isFile() && matcher(d.name)) out.push({ abs, rel: r, kind });
  }
}

/**
 * @returns {{files: SourceFile[], parseErrors: {file:string, message:string}[], skipped: {file:string, reason:string}[]}}
 */
export function loadWorkflowFiles(root) {
  const found = [];
  // GitHub reads only the top level of .github/workflows
  try {
    const wfDir = path.join(root, '.github', 'workflows');
    for (const d of fs.readdirSync(wfDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (d.isFile() && /\.ya?ml$/i.test(d.name)) found.push({ abs: path.join(wfDir, d.name), rel: `.github/workflows/${d.name}`, kind: 'workflow' });
    }
  } catch { /* no workflows directory */ }
  // composite / local actions
  collect(path.join(root, '.github', 'actions'), '.github/actions', found, 0, (n) => /^action\.ya?ml$/i.test(n), 'action');
  for (const n of ['action.yml', 'action.yaml']) if (fs.existsSync(path.join(root, n))) found.push({ abs: path.join(root, n), rel: n, kind: 'action' });

  const files = [], parseErrors = [], skipped = [];
  for (const f of found) {
    let st; try { st = fs.statSync(f.abs); } catch { continue; }
    if (st.size > MAX_FILE) { skipped.push({ file: f.rel, reason: `larger than ${MAX_FILE / 1024 / 1024} MB` }); continue; }
    let text; try { text = fs.readFileSync(f.abs, 'utf8'); } catch (e) { skipped.push({ file: f.rel, reason: e.message }); continue; }
    const sf = new SourceFile(f.rel, f.abs, text, f.kind);
    if (sf.parseError) parseErrors.push({ file: f.rel, message: sf.parseError });
    files.push(sf);
  }
  return { files, parseErrors, skipped };
}

// ── `uses:` references ─────────────────────────────────────────────────────

const SHA_RE = /^[0-9a-f]{40}$/i;
const SEMVER_FULL = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const SEMVER_PARTIAL = /^v?\d+(?:\.\d+)?$/;
const FIRST_PARTY = new Set(['actions', 'github']);

/**
 * Parses the value of `uses:`.
 * @returns {{raw:string, kind:'local'|'docker'|'action', name:string|null, owner:string|null, repo:string|null, subpath:string, ref:string|null,
 *            refKind:'sha'|'semver'|'semver-partial'|'branch'|'digest'|'none', reusableWorkflow:boolean, firstParty:boolean}}
 */
export function parseUses(value) {
  const raw = String(value ?? '').trim().replace(/^["']|["']$/g, '');
  if (raw.startsWith('./') || raw.startsWith('../')) return { raw, kind: 'local', name: null, owner: null, repo: null, subpath: raw, ref: null, refKind: 'none', reusableWorkflow: /\.github\/workflows\//.test(raw), firstParty: true };
  if (raw.startsWith('docker://')) {
    const digest = /@sha256:[0-9a-f]{64}$/i.test(raw);
    return { raw, kind: 'docker', name: raw.slice('docker://'.length), owner: null, repo: null, subpath: '', ref: null, refKind: digest ? 'digest' : 'none', reusableWorkflow: false, firstParty: false };
  }
  const at = raw.lastIndexOf('@');
  const target = at >= 0 ? raw.slice(0, at) : raw;
  const ref = at >= 0 ? raw.slice(at + 1) : null;
  const segs = target.split('/');
  const owner = segs[0] || null, repo = segs[1] || null;
  const subpath = segs.slice(2).join('/');
  let refKind = 'none';
  if (ref) refKind = SHA_RE.test(ref) ? 'sha' : SEMVER_FULL.test(ref) ? 'semver' : SEMVER_PARTIAL.test(ref) ? 'semver-partial' : 'branch';
  return {
    raw, kind: 'action', name: owner && repo ? `${owner}/${repo}` : target, owner, repo, subpath, ref, refKind,
    reusableWorkflow: /^\.github\/workflows\//.test(subpath), firstParty: !!owner && FIRST_PARTY.has(owner.toLowerCase()),
  };
}

const VERSION_IN_COMMENT = /(?:^|[\s(@:=])v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?=$|[\s),;])/;

// ── workflow model ─────────────────────────────────────────────────────────

function triggersOf(on) {
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.map(String);
  if (isObj(on)) return Object.keys(on);
  return [];
}

function stepOf(s, i) {
  const o = isObj(s) ? s : {};
  return {
    index: i, id: o.id ? String(o.id) : null, name: o.name ? String(o.name) : null,
    uses: typeof o.uses === 'string' ? o.uses : null,
    run: typeof o.run === 'string' ? o.run : (o.run == null ? null : String(o.run)),
    shell: o.shell ? String(o.shell) : null,
    with: isObj(o.with) ? o.with : {}, env: isObj(o.env) ? o.env : {},
  };
}

/**
 * @returns {{file:SourceFile, kind:string, name:string|null, triggers:string[], permissions:any, hasPermissions:boolean, env:object,
 *            jobs:{id:string, name:string|null, permissions:any, hasPermissions:boolean, runsOn:string[], uses:string|null, secrets:any, env:object, steps:object[]}[]}}
 */
export function modelOf(file) {
  const d = isObj(file.doc) ? file.doc : {};
  if (file.kind === 'action') {
    const runs = isObj(d.runs) ? d.runs : {};
    const steps = arr(runs.steps).map(stepOf);
    return { file, kind: 'action', name: d.name ? String(d.name) : null, triggers: [], permissions: undefined, hasPermissions: false, env: {},
      jobs: runs.using === 'composite' ? [{ id: '(composite action)', name: null, permissions: undefined, hasPermissions: false, runsOn: [], uses: null, secrets: undefined, env: {}, steps }] : [] };
  }
  const jobs = [];
  for (const [id, j] of Object.entries(isObj(d.jobs) ? d.jobs : {})) {
    const o = isObj(j) ? j : {};
    const ro = o['runs-on'];
    const runsOn = typeof ro === 'string' ? [ro] : Array.isArray(ro) ? ro.map(String) : isObj(ro) ? [...arr(ro.labels).map(String), ...(ro.group ? [`group:${ro.group}`] : [])] : [];
    jobs.push({
      id, name: o.name ? String(o.name) : null, permissions: o.permissions, hasPermissions: Object.prototype.hasOwnProperty.call(o, 'permissions'),
      runsOn, uses: typeof o.uses === 'string' ? o.uses : null, secrets: o.secrets, env: isObj(o.env) ? o.env : {}, steps: arr(o.steps).map(stepOf),
    });
  }
  return { file, kind: 'workflow', name: d.name ? String(d.name) : null, triggers: triggersOf(d.on), permissions: d.permissions,
    hasPermissions: Object.prototype.hasOwnProperty.call(d, 'permissions'), env: isObj(d.env) ? d.env : {}, jobs };
}

/**
 * Every `uses:` reference of a model, in document order, with its line and any trailing version comment.
 * @returns {object[]} parseUses() fields plus { file, line, jobId, stepName, comment, versionHint }
 */
export function usesOf(model) {
  const out = [];
  const f = model.file;
  let cursor = 1;
  const locate = (value) => {
    const needle = String(value);
    const line = f.findLine((l) => /\buses\s*:/.test(l) && l.includes(needle), cursor);
    if (line) cursor = line + 1;
    return line || 0;
  };
  for (const job of model.jobs) {
    const items = [];
    if (job.uses) items.push({ value: job.uses, stepName: null });
    for (const s of job.steps) if (s.uses) items.push({ value: s.uses, stepName: s.name || s.id || `step ${s.index + 1}` });
    for (const it of items) {
      const p = parseUses(it.value);
      const line = locate(it.value);
      let comment = null, versionHint = null;
      if (line) {
        const m = f.lines[line - 1].match(/\buses\s*:\s*(?:"[^"]*"|'[^']*'|[^\s#]+)\s*#\s*(.*)$/);
        if (m) { comment = m[1].trim(); const v = comment.match(VERSION_IN_COMMENT); if (v) versionHint = v[1]; }
      }
      out.push({ ...p, file: f.rel, line, jobId: job.id, stepName: it.stepName, comment, versionHint });
    }
  }
  return out;
}

// ── expressions ────────────────────────────────────────────────────────────

/** Every `${{ … }}` in a string: [{ expr, index }]. */
export function expressionsIn(text) {
  const out = [];
  const re = /\$\{\{([\s\S]*?)\}\}/g;
  let m;
  while ((m = re.exec(String(text ?? '')))) out.push({ expr: m[1].trim(), index: m.index, whole: m[0] });
  return out;
}

// Contexts whose value an outsider controls (GitHub Security Lab, "Keeping your GitHub Actions and workflows secure").
const TAINTED = new RegExp('(?:' + [
  'github\\.event\\.issue\\.(?:title|body)',
  'github\\.event\\.pull_request\\.(?:title|body|head\\.(?:ref|label)|head\\.repo\\.(?:default_branch|description|homepage))',
  'github\\.event\\.comment\\.body',
  'github\\.event\\.review\\.body',
  'github\\.event\\.review_comment\\.body',
  'github\\.event\\.pages\\.[^\\s}]*\\.page_name',
  'github\\.event\\.commits\\.[^\\s}]*\\.(?:message|author\\.(?:email|name))',
  'github\\.event\\.head_commit\\.(?:message|author\\.(?:email|name)|committer\\.(?:email|name))',
  'github\\.event\\.workflow_run\\.(?:head_branch|display_title|head_commit\\.(?:message|author\\.(?:email|name)|committer\\.(?:email|name))|head_repository\\.(?:description|homepage))',
  'github\\.event\\.discussion\\.(?:title|body)',
  'github\\.event\\.client_payload\\.[^\\s}]*',
  'github\\.head_ref',
].join('|') + ')(?![\\w-])', 'i');
const INPUT_CTX = /(?:^|[^\w.])(?:github\.event\.inputs|inputs)\.[\w-]+/i;

/** 'untrusted' (an outsider controls it), 'input' (a workflow input: controlled by whoever can start the workflow) or null. */
export function taintOf(expr) {
  if (TAINTED.test(expr)) return 'untrusted';
  if (INPUT_CTX.test(expr)) return 'input';
  return null;
}

export const PR_TRIGGERS = new Set(['pull_request_target', 'workflow_run']);
export const OUTSIDER_TRIGGERS = new Set(['pull_request', 'pull_request_target', 'pull_request_review', 'pull_request_review_comment', 'issue_comment', 'issues', 'discussion', 'discussion_comment', 'workflow_run', 'fork']);
export { isObj, arr, SHA_RE };
