'use strict';
// canonical/common.js — helpers shared by every adapter and by the canonical HTML.
// The canonical report (schema: SCHEMA_VERSION below) is produced by translating each module's EXISTING payload;
// nothing here re-implements a scanner or changes the original JSON.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getOSMetadata } from '../sca/os_metadata.js';
import { TYPES, TYPE_QUESTIONS, isFindingType } from './types.js';
import { STATUS, buildCounts, inventoryState } from './counts.js';
import { getLinux } from '../sca/os_metadata.js';

// 0.2.0: 0.1.0 (the first published contract, ../schemas/0.1.0.json, kept unchanged) plus the `identity` scan family (ubel-ad, ubel-eid) and its
// inventory types. Nothing was removed or renamed. (./SCHEMA.md, ../schemas/0.2.0.json). normalizeReport() guarantees it for every family: finding_id /
// observation on every finding; state, finding_count, parent_component_id on every inventory entry; scopes as { scope_id, type, name, status,
// details }; policy always { gate, decision, flags, … }.
// 0.3.0: every finding carries is_ignored / ignoring_reason (../schemas/0.3.0.json).
export const SCHEMA_VERSION = '0.3.0';

const ROOT_PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
let _pkg = null;
export function readPkg() {
  if (_pkg) return _pkg;
  try { _pkg = JSON.parse(fs.readFileSync(ROOT_PKG, 'utf8')); } catch { _pkg = {}; }
  return _pkg;
}

// ── small utils ──────────────────────────────────────────────────────────────
export const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export const arr = (v) => (Array.isArray(v) ? v : []);
export const first = (...vals) => { for (const v of vals) if (v !== undefined && v !== null && v !== '') return v; return null; };
export const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
export const sha = (...parts) => crypto.createHash('sha256').update(parts.map((p) => String(p ?? '')).join('\u0000')).digest('hex').slice(0, 32);
export const slug = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80);
export const uniq = (a) => [...new Set(a.filter((x) => x !== undefined && x !== null && x !== ''))];

export const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5, none: 6 };
export function sev(s) {
  const v = String(s ?? 'unknown').toLowerCase();
  return v in SEV_RANK ? v : (v === 'moderate' ? 'medium' : v === 'informational' ? 'info' : 'unknown');
}

// ── path relativisation ─────────────────────────────────────────────────────
// Filesystem paths become relative to the scanned directory (environment.cwd). A root of "/" (a VM scanned
// from its own root) is left alone: every path there is already root-relative and stripping the slash would
// make "etc/passwd" ambiguous with a package or resource name.
export function makeRel(root) {
  const base = root ? String(root).replace(/[\\/]+$/, '') : '';
  const usable = base.length > 1;
  const fwd = base.split(path.sep).join('/');
  const rel = (p) => {
    if (!usable || typeof p !== 'string') return p;
    for (const b of new Set([base, fwd])) {
      if (p === b) return '.';
      if (p.startsWith(b + '/') || p.startsWith(b + '\\')) return p.slice(b.length + 1);
    }
    return p;
  };
  const text = (s) => {
    if (!usable || typeof s !== 'string' || !s) return s;
    let out = s;
    for (const b of new Set([base, fwd])) out = out.split(b + '/').join('').split(b + '\\').join('').split(b).join('.');
    return out;
  };
  const deep = (v) => {
    if (typeof v === 'string') return text(v);
    if (Array.isArray(v)) return v.map(deep);
    if (isObj(v)) { const o = {}; for (const k of Object.keys(v)) o[k] = deep(v[k]); return o; }
    return v;
  };
  return { rel, text, deep, usable };
}

// ── finding types (short names) ─────────────────────────────────────────────
// One vocabulary for every module, defined in ./types.js (dependency-free, so rule catalogs can use it). A finding's `type` says what
// KIND of thing it is, not which scanner produced it; each type answers one question (TYPE_QUESTIONS in ./types.js):
//   vuln        weakness in code a developer could fix (SAST; the app scanners' crypto, unsafe-call, storage and logging rules)
//   mal         something only hostile code does (ubel-mal; the malware pass of ubel-package; install-time reverse shells, miners,
//               credential theft, download-and-run; tool poisoning)
//   secret      credential or key that ships in the artifact
//   behavior    capability that is not a defect in itself (what the software does or runs: capabilities, processes, tools, install hooks)
//   misconfig   setting, or file that should not ship (cloud, k8s, manifests, headers, debug builds, bundled backups …)
//   hardening   protection that is missing or present (PIE, RELRO, ASLR, hardened runtime, pinning; passed checks too)
//   integrity   the artifact or its metadata is not what the publisher declared, or changed unapproved (digest / manifest mismatch)
//   sc_vuln / sc_infection   known advisory / known-malicious state of a third-party dependency (SCA, EASM, and the package / binary / mobile
//               app scans); `infection` is only read for canonical files written earlier, and so is `vuln` for a package advisory
//   exposure    reachable network surface (open ports, listeners, remote hosts)
//   license     license obligation / risk of a component
//   coverage    part of the scan that could not be (fully) assessed
//   code        retired: the fallback for an app-scanner rule no catalog knows, and what canonical files written earlier hold
export { TYPES, TYPE_QUESTIONS, isFindingType };

// ── finding status ───────────────────────────────────────────────────────────
// `status` (root of every finding) replaces the old `reachable` boolean. One of "reachable" | "non reachable" | "false positive"
// (what each means: STATUS in ./counts.js, where the counts that use it live too).
export { STATUS };

export function reachableOf(d) {
  if (!isObj(d)) return null;
  const r = isObj(d.reachability) ? d.reachability.reachable : undefined;
  const t = isObj(d.taint) ? d.taint : null;
  if (r === true || (t && (t.exploitable === true || t.reachable === true))) return true;
  if (r === false || (t && (t.reachable === false || t.exploitable === false))) return false;
  return null;
}

export function statusOf(d) {
  if (!isObj(d)) return STATUS.REACHABLE;
  if (d.is_valid === false || d.false_positive === true) return STATUS.FALSE_POSITIVE;
  return reachableOf(d) === false ? STATUS.NON_REACHABLE : STATUS.REACHABLE;
}

// ── network exposure ─────────────────────────────────────────────────────────
// Severity of a reachable TCP port, by what normally listens there: web and mail are the normal case (info), remote-administration and
// database ports facing a network are worth a look (low / medium), clear-text or unauthenticated-by-default services are not (high).
const PORTS = {
  21: ['FTP', 'medium'], 22: ['SSH', 'low'], 23: ['Telnet', 'high'], 25: ['SMTP', 'info'], 53: ['DNS', 'info'], 80: ['HTTP', 'info'], 110: ['POP3', 'low'],
  111: ['rpcbind', 'medium'], 135: ['MSRPC', 'medium'], 139: ['NetBIOS', 'medium'], 143: ['IMAP', 'low'], 443: ['HTTPS', 'info'], 445: ['SMB', 'high'],
  465: ['SMTPS', 'info'], 587: ['SMTP submission', 'info'], 993: ['IMAPS', 'info'], 995: ['POP3S', 'info'], 1433: ['MS SQL Server', 'medium'], 1521: ['Oracle DB', 'medium'],
  2375: ['Docker API (no TLS)', 'high'], 2376: ['Docker API', 'medium'], 3306: ['MySQL', 'medium'], 3389: ['RDP', 'high'], 5432: ['PostgreSQL', 'medium'],
  5900: ['VNC', 'high'], 5984: ['CouchDB', 'medium'], 6379: ['Redis', 'medium'], 8080: ['HTTP (alt)', 'info'], 8443: ['HTTPS (alt)', 'info'],
  9200: ['Elasticsearch', 'medium'], 11211: ['Memcached', 'medium'], 27017: ['MongoDB', 'medium'],
};
export function portRisk(port) {
  const e = PORTS[Number(port)];
  return e ? { service: e[0], severity: e[1] } : { service: null, severity: 'info' };
}

// A socket bound to loopback is not reachable from the network: whatever listens there is the normal case (info), whatever the port.
const LOOPBACK = /^(127\.|::1$|localhost)/i;
export const isLoopback = (address) => LOOPBACK.test(String(address ?? ''));
export function listenerRisk(address, port) {
  const r = portRisk(port);
  return isLoopback(address) ? { service: r.service, severity: 'info', loopback: true } : { ...r, loopback: false };
}

// ── finding / inventory builders ────────────────────────────────────────────
// Every adapter gives each finding a finding_id derived from what the finding is and what it is about (never a line number, a pid, a count or
// a position), so the same finding has the same id in the next scan. normalizeReport() (below) makes it unique within the report and fills
// one in for a finding that has none.
// An *observation* (observe() below) is a finding for something that is normal or merely informative: a passed check, a capability,
// a running process, an open port. It never makes its component 'vulnerable' and never violates the policy.
/**
 * Report text that can be translated. title / description / remediation of a finding are `{ "<lang>": "<text>" }` objects (BCP 47 tags);
 * `en` is always there, more keys are added as languages are. A plain string is read as the default language (`en`), so a report written
 * before this existed still loads. Never hash or compare the text: ids come from rule_id / component / location, not from a title.
 */
export const DEFAULT_LANG = 'en';
export function L(v, lang = DEFAULT_LANG) {
  if (v == null || v === '') return null;
  if (isObj(v)) {
    const o = {};
    for (const [k, x] of Object.entries(v)) if (typeof x === 'string' && x !== '') o[k] = x;
    return Object.keys(o).length ? o : null;
  }
  return { [lang]: String(v) };
}
/** The text of a string or a language object in one language (default `en`, then any); '' when there is none. Use it wherever the text goes into a hash or a comparison. */
export function textOf(v, lang = DEFAULT_LANG) {
  if (v == null) return '';
  if (!isObj(v)) return String(v);
  if (typeof v[lang] === 'string') return v[lang];
  if (typeof v[DEFAULT_LANG] === 'string') return v[DEFAULT_LANG];
  const k = Object.keys(v).find((x) => typeof v[x] === 'string');
  return k ? v[k] : '';
}
/** The keys of a finding's `details` that hold translatable prose, when the module's record has them (as strings). */
export const TEXT_KEYS = ['title', 'description', 'remediation', 'fix'];
/** `details` with its translatable keys as language objects (a missing, empty or non-string value is left as it is). The module's other keys are untouched. */
export function translatable(details) {
  if (!isObj(details)) return details ?? {};
  const o = { ...details };
  for (const k of TEXT_KEYS) if (typeof o[k] === 'string' && o[k] !== '') o[k] = L(o[k]);
  return o;
}
/** The reverse, for code that needs the module's own record back (restore(), a native diff): language objects become plain text in the default language. */
export function plainText(details) {
  if (!isObj(details)) return details;
  const o = { ...details };
  for (const k of TEXT_KEYS) if (isObj(o[k])) o[k] = textOf(o[k]);
  return o;
}
const LANG_TAG = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/;
/** True for a language object, `{ "en": "…", "fr": "…" }`: an `en` text and nothing else but BCP 47 tags with text. A plain data object is never one. */
export function isLangMap(v) {
  if (!isObj(v) || typeof v.en !== 'string') return false;
  return Object.keys(v).every((k) => LANG_TAG.test(k) && typeof v[k] === 'string');
}
/** A copy of any value with every language object replaced by its text in one language (default `en`): for server code that renders, hashes or compares the report's text. */
export function plainDeep(v, lang = DEFAULT_LANG) {
  if (isLangMap(v)) return textOf(v, lang);
  if (Array.isArray(v)) return v.map((x) => plainDeep(x, lang));
  if (isObj(v)) { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = plainDeep(x, lang); return o; }
  return v;
}
const txt = (v) => (typeof v === 'string' && v.trim() !== '' ? v : null);
const firstTxt = (...vs) => { for (const v of vs) { const t = txt(v); if (t) return t; } return null; };
const ADVISORY_TYPES = new Set([TYPES.SC_VULN, TYPES.SC_INFECTION]);
const CODE_TYPES = new Set([TYPES.VULN, TYPES.MAL]);
/** The finding's prose description, from the module's record (the same field its own modal shows); null when it has none. */
export function descriptionOf(f) {
  const d = isObj(f?.details) ? f.details : null;
  if (!d) return null;
  return ADVISORY_TYPES.has(f.type) ? firstTxt(d.summary, d.details, d.description) : firstTxt(d.description, d.summary);
}
/** The finding's prose remediation, from the module's record; null when it has none (an advisory's fixed versions are data, not prose). */
export function remediationOf(f) {
  const d = isObj(f?.details) ? f.details : null;
  if (!d || ADVISORY_TYPES.has(f.type)) return null;
  return CODE_TYPES.has(f.type) ? firstTxt(d.fix, d.remediation) : firstTxt(d.remediation, d.fix);
}

export function mkFinding(o) {
  const f = {};
  if (o.finding_id) f.finding_id = o.finding_id;
  f.rule_id = o.rule_id ?? null;
  f.title = o.title ?? o.rule_id ?? null;
  f.affected_component_id = o.component_id ?? null;
  f.affected_component_name = o.component_name ?? o.component_id ?? null;
  f.affected_component_type = o.component_type ?? null;
  f.severity = sev(o.severity);
  f.confidence = o.confidence == null ? null : String(o.confidence).toLowerCase();
  f.violate_policy = o.violate_policy === undefined ? null : (o.violate_policy === null ? null : !!o.violate_policy);
  f.status = o.status ?? statusOf(o.details);
  f.type = o.type;
  f.details = o.details ?? {};
  // id_discriminator: what tells two findings of one rule at one place apart (see normalizeReport); never written to the report
  if (typeof o.id_discriminator === 'string' && o.id_discriminator !== '') f.id_discriminator = o.id_discriminator;
  return f;
}

export function observe(o) {
  return mkFinding({
    ...o,
    violate_policy: false,
    severity: o.severity ?? 'info',
    confidence: o.confidence ?? 'high',
    details: { ...(o.details ?? {}), observation: true, category: 'observation' },
  });
}

function getAssetName(git_url, cwd){
  if(git_url) return git_url.split('/').filter(Boolean).slice(-2).join('/').replace(/\.git$/, '');
  if(cwd) return path.basename(cwd);
}

export const isObservation = (f) => !!(f && f.details && f.details.observation === true);

/**
 * Observations for the checks of a baseline scan (ubel-vm / ubel-k8s / ubel-runtime): a check that PASSED is the normal case (info,
 * same type as its failed counterpart); one that applies but could not be evaluated is a coverage gap (low). Checks that do not apply
 * (n/a) are not findings. Details use the posture finding shape, so the module's own modal renders them.
 */
export function checkObservations(checks, { passType, component_id, component_name, component_type, resource }) {
  const out = [];
  for (const k of arr(checks)) {
    if (!isObj(k) || (k.status !== 'pass' && k.status !== 'unassessed')) continue;
    const pass = k.status === 'pass';
    out.push(observe({
      rule_id: k.check, finding_id: sha('check', k.check, component_id ?? component_name ?? resource ?? ''),
      title: pass ? `${k.title ?? k.check}: passed` : `${k.title ?? k.check}: could not be assessed`,
      component_id: component_id ?? null, component_name: component_name ?? null, component_type: component_type ?? null,
      severity: pass ? 'info' : 'low', type: pass ? passType : TYPES.COVERAGE,
      details: {
        check: k.check, area: k.area ?? '', scope: '', resource: resource ?? component_name ?? '', severity: pass ? 'info' : 'low', rule_severity: k.severity ?? null,
        title: k.title ?? k.check, outcome: k.status, frameworks: arr(k.frameworks), compliance: null,
        description: pass ? 'The check ran and found nothing to report: this part of the baseline is in the expected state.' : `The check applies here but could not be evaluated${k.reason ? `: ${k.reason}` : ''}. A violation, if any, is not in this report.`,
        remediation: pass ? '' : 'Run the scan with the access the check needs (see the reason above), then scan again.',
      },
    }));
  }
  return out;
}

// parent_component_id: the inventory entry this one belongs to (an API → its app, a socket → its process or host, a cloud resource → its
// region / account / provider, a code chunk → its file …), null when it belongs to none. normalizeReport() drops a parent that is not in the inventory.
export function mkInventory(o) {
  return {
    component_id: o.component_id ?? null,
    component_name: o.component_name ?? null,
    status: o.status ?? 'unknown',
    violate_policy: o.violate_policy === undefined ? null : (o.violate_policy === null ? null : !!o.violate_policy),
    type: o.type,
    parent_component_id: o.parent_component_id ?? null,
    details: o.details ?? {},
  };
}

// A package advisory found by vm / runtime / k8s (a finding carrying the SCA `vuln` record): the same rule id, finding id and dependency
// component the SCA report gives it, so the same advisory on the same package has the same id in every family.
export function advisoryOf(f) {
  const v = f && isObj(f.vuln) ? f.vuln : null;
  if (!v) return null;
  const rule_id = `${v.id}-${v.ecosystem ?? 'unknown'}-${v.affected_dependency ?? 'unknown'}@${v.affected_dependency_version ?? ''}`;
  const name = depName(v.affected_dependency, v.ecosystem, v.affected_dependency_version);
  return {
    v, rule_id, finding_id: sha(rule_id), name,
    component_id: first(v.affected_package_id, `${v.affected_dependency ?? 'unknown'}@${v.affected_dependency_version ?? ''}`),
    type: v.is_infection ? TYPES.SC_INFECTION : TYPES.SC_VULN,
  };
}

export const depName = (name, eco, ver) => `${name ?? 'unknown'} (${eco || 'unknown'}) : ${ver ?? 'unknown'}`;

// fail-on threshold ("critical", "high", "N:sev", "none") → predicate on a severity
export function failOnPredicate(failOn) {
  if (failOn == null) return () => null;
  if (isObj(failOn)) failOn = failOn.mode === 'none' ? 'none' : failOn.severity;   // parsed --fail-on of vm / k8s / cloud
  if (failOn == null) return () => null;
  const s = String(failOn).toLowerCase();
  if (s === 'none') return () => false;
  const m = s.match(/^(?:\d+:)?(critical|high|medium|low|info)$/);
  if (!m) return () => null;
  const lim = SEV_RANK[m[1]];
  return (sv) => (SEV_RANK[sev(sv)] ?? 9) <= lim;
}

// ── metadata ────────────────────────────────────────────────────────────────
// Whether the scan's policy blocks it (what a CI gate would fail on). The rule the HTML report already uses for "Status: Blocked": the
// decision of the payload when it has one (SCA: policy.decision.allowed), otherwise any finding that violates the run's gate (fail_on).
export function isBlocked(policy, findings) {
  const dec = policy?.decision;
  if (isObj(dec)) return dec.allowed === false;
  return arr(findings).some((f) => f.violate_policy === true);
}

export function buildMetadata({ payload, opts = {}, scan, os_meta = null, git = null, runtime = {} }) {
  const osm = getOSMetadata();   // returns the metadata object itself (it is not a factory)
  const machine_name = `${osm.os_name ?? 'unknown'}: ${osm.os_version ?? 'unknown'}`
  if (scan.scan_type === 'runtime' || scan.scan_scope === 'developer_platform') {
    scan.asset_id||=scan.machine_id;   // the scan's own id is the machine id, or the one given with --asset-id
    scan.asset_name=machine_name;
  }
  const pkg = readPkg();
  const live = !!opts.live;
  const g = git || {};
  if (live && !osm.os_id && os.platform() === 'linux') {
    const lm = getLinux();   // returns the metadata object itself (it is not a factory)
    osm.os_id = lm.id ?? null;
    osm.os_name = lm.name ?? null;
    osm.os_version = lm.version ?? null;
    osm.os_release = lm.release ?? null;
  }
  const cwd = opts.cwd ? path.resolve(opts.cwd) : (live ? process.cwd() : null);
  return {
    scan_info: {
      generated_at: scan.generated_at ?? null,
      status: scan.status ?? 'completed',
      is_blocked: scan.is_blocked ?? null,   // a placeholder that keeps the key next to status: toCanonical() sets it once the findings are known
      called_via: opts.called_via || scan.called_via || 'cli',
      scan_type: scan.scan_type ?? null,
      scan_scope: scan.scan_scope ?? null,
      ecosystems: scan.ecosystems ?? [],
      vulnerability_scan: scan.vulnerability_scan ?? null,
      report_id: scan.report_id ?? null,
      asset_id: scan.asset_id ?? null,
      // the scan's own name first: a name-based asset_id is the hash of it
      asset_name: scan.asset_name ?? getAssetName(first(g.url, g.remote_url, g.remote, g.origin), cwd) ?? null,
      asset_type: scan.asset_type ?? null,
      machine_id: scan.machine_id ?? null,
      machine_name: machine_name ?? null,
    },
    tool_info: {
      tool_name: pkg.name ?? '@arcane-spark/ubel-node',
      tool_version: scan.tool_version ?? pkg.version ?? null,
      tool_cli: opts.cli || scan.tool_cli || null,
      license: pkg.license ?? null,
      author: typeof pkg.author === 'string' ? pkg.author.replace(/\s*<[^>]*>\s*/, '').trim() : (pkg.author?.name ?? null),
    },
    environment: {
      os_id: first(osm.os_id, live ? process.platform : null),
      os_name: first(osm.os_name, live ? os.type() : null),
      os_version: first(osm.os_version, live ? os.version() : null),
      os_arch: first(runtime.arch, payload?.arch, live ? process.arch : null),
      os_release: first(osm.os_release, live ? os.release() : null),
      cwd,
      node_version: first(runtime.node_version, live ? process.version : null),
    },
    git_metadata: {
      version: first(g.version),
      url: first(g.url, g.remote_url, g.remote, g.origin),
      branch: first(g.branch),
      latest_commit: first(g.latest_commit, g.commit),
    },
  };
}

// ── stats ───────────────────────────────────────────────────────────────────
// Every count of the canonical report comes from buildCounts() (./counts.js): severity, status, verification, policy, KEV, finding type and
// confidence of the findings; state, policy and type of the inventory. `source` is the module's own statistics, kept as the module wrote them.
export function buildStats(findings, inventory, source) {
  const { findings: f, inventory: i } = buildCounts(findings, inventory);
  return { findings: f, inventory: i, source: source ?? null };
}

// Mark inventory components with the worst status of the findings that reference them.
export function applyFindingStatus(inventory, findings, { vulnerable = 'vulnerable', clean = 'clean', infected = 'infected' } = {}) {
  const by = new Map();
  for (const f of findings) {
    const id = f.affected_component_id;
    if (id == null || isObservation(f) || f.status === STATUS.FALSE_POSITIVE) continue;   // normal behaviour / dismissed: not a reason to mark a component
    if (!by.has(id)) by.set(id, []);
    by.get(id).push(f);
  }
  for (const c of inventory) {
    const fs_ = by.get(c.component_id);
    if (!fs_ || !fs_.length) { if (c.status === 'unknown' || c.status === undefined) c.status = clean; continue; }
    c.status = fs_.some((f) => f.type === TYPES.INFECTION || f.type === TYPES.SC_INFECTION || f.type === TYPES.MAL) ? infected : vulnerable;
    c.violate_policy = fs_.some((f) => f.violate_policy === true) ? true : (fs_.every((f) => f.violate_policy === false) ? false : c.violate_policy);
  }
  return inventory;
}

// Merge identical inventory components (same id + type), keeping the first.
export function dedupeInventory(list) {
  const seen = new Map();
  for (const c of list) { const k = `${c.type}\u0000${c.component_id}`; if (!seen.has(k)) seen.set(k, c); }
  return [...seen.values()];
}

// ── normalization (every report, every family) ──────────────────────────────
// What a consumer of the canonical JSON (an API, the dashboard) can rely on without reading any `details`. toCanonical() runs this on what
// each adapter returns, so the contract holds for every family whatever the adapter forgot. The contract is written down in ./SCHEMA.md.
//
//   finding    finding_id (unique in the report, stable across scans), rule_id, title, affected_component_id / _name / _type (never null; the
//              id + type is always an inventory entry), severity, confidence (high | medium | low | null), violate_policy (true | false | null;
//              always false for an observation), status, type, observation (bool), details
//   inventory  component_id (unique in the report), component_name, type, status (the module's own word, unchanged), state (see
//              INVENTORY_NORMAL_STATES in ./counts.js), violate_policy, finding_count, parent_component_id (an inventory id or null), details
//   scope      scope_id, type, name, status (string | null), details
//   policy     gate ({ fail_on (text), severity_threshold, … } | null), decision ({ allowed, reason, source }), flags ({}), then whatever else the family records

const CONFIDENCE_WORDS = {
  certain: 'high', confirmed: 'high', 'very high': 'high', very_high: 'high', high: 'high',
  firm: 'medium', medium: 'medium', moderate: 'medium',
  tentative: 'low', low: 'low', weak: 'low', 'very low': 'low', very_low: 'low',
};
/** Any confidence a module writes (a word, a 0–1 or 0–100 score, { level }) → high | medium | low, or null when it says nothing usable. */
export function normConfidence(v) {
  if (v == null || v === '') return null;
  if (isObj(v)) return normConfidence(first(v.level, v.value, v.score));
  const s = String(v).trim().toLowerCase();
  if (/^\d+(\.\d+)?%?$/.test(s)) {
    let n = parseFloat(s);
    if (s.endsWith('%') || n > 1) n /= 100;
    return n >= 0.75 ? 'high' : n >= 0.4 ? 'medium' : 'low';
  }
  return CONFIDENCE_WORDS[s] ?? null;
}

const fmtFailOn = (g) => (isObj(g) ? (g.mode === 'none' ? 'none' : `${g.count != null && g.mode === 'threshold' ? `${g.count}:` : ''}${g.severity ?? ''}`) : String(g));

/**
 * @param {object} t      what an adapter's translate() returned ({ findings, inventory, scopes, policy, root? … })
 * @param {object} opts   { fail_on (the run's --fail-on, when the payload does not record it), scan_info }
 * `t.root` ({ component_id, component_name, type, status, details }) is the component a finding about the scan as a whole points at; without one it
 * is the scanned asset (scan_target).
 */
export function normalizeReport(t, opts = {}) {
  const inventory = arr(t.inventory);
  const findings = arr(t.findings);

  // ── inventory ids: one entry per id. An id used by two types (a container and a process of the same name …) keeps the first; the others
  // become "<type>:<id>" and the findings that point at them (same id AND type) follow.
  const byKey = new Map();      // `${type}\0${original id}` → entry
  const firstOfId = new Map();  // original id → first entry
  const ids = new Set();
  const addEntry = (c) => {
    const orig = c.component_id == null || c.component_id === '' ? `${c.type ?? 'component'}:${c.component_name ?? 'unknown'}` : String(c.component_id);
    const key = `${c.type}\u0000${orig}`;
    if (byKey.has(key)) return byKey.get(key);
    let id = orig;
    if (ids.has(id)) { id = `${c.type}:${orig}`; let n = 2; while (ids.has(id)) id = `${c.type}:${orig}#${n++}`; }
    c.component_id = id;
    ids.add(id);
    byKey.set(key, c);
    if (!firstOfId.has(orig)) firstOfId.set(orig, c);
    return c;
  };
  const kept = [];
  for (const c of inventory) { if (!isObj(c)) continue; const before = byKey.size; const e = addEntry(c); if (byKey.size > before) kept.push(e); }

  // ── the component every finding is about: always an inventory entry
  const si = opts.scan_info || {};
  const r = isObj(t.root) ? t.root : {};
  const rootId = String(first(r.component_id, si.asset_name, si.asset_id, 'scan'));
  const rootType = r.type ?? 'scan_target';
  const rootEntry = () => byKey.get(`${rootType}\u0000${rootId}`) ?? firstOfId.get(rootId) ?? (() => {
    const e = addEntry(mkInventory({ component_id: rootId, component_name: first(r.component_name, rootId), type: rootType, status: r.status ?? 'scanned', details: r.details ?? {} }));
    kept.unshift(e);
    return e;
  })();
  for (const f of findings) {
    let e;
    if (f.affected_component_id == null || f.affected_component_id === '') {
      e = rootEntry();
      f.affected_component_name = e.component_name;
    } else {
      const id = String(f.affected_component_id);
      e = byKey.get(`${f.affected_component_type}\u0000${id}`) ?? firstOfId.get(id);
      if (!e) { e = addEntry(mkInventory({ component_id: id, component_name: f.affected_component_name ?? id, type: f.affected_component_type ?? 'component', status: 'unknown' })); kept.push(e); }
      if (f.affected_component_name == null) f.affected_component_name = e.component_name;
    }
    f.affected_component_id = e.component_id;
    f.affected_component_type = e.type;
  }

  // ── findings: unique finding_id, root-level observation flag, one confidence scale, a boolean-or-null policy verdict
  // finding_id: the adapter's id (or a fallback from what the finding is), made unique within the report.
  //  - Findings that share an id and carry an `id_discriminator` (the adapter's record of WHAT was found, e.g. the quoted code of a SAST finding) are
  //    told apart by it, never by their position: fixing one of two findings of a rule in one function must not hand its id to the other, because
  //    triage state is keyed on finding_id. Only the findings that collide pay for it; a finding alone keeps the plain id.
  //  - Findings that still share an id (same discriminator, or none) are numbered in report order, the first keeping the plain id.
  const baseOf = (f) => f.finding_id || sha('finding', f.type, f.rule_id, f.affected_component_id, textOf(f.title));
  const bases = findings.map(baseOf);
  const sharing = new Map();
  for (const b of bases) sharing.set(b, (sharing.get(b) ?? 0) + 1);
  const seenId = new Map();
  const takeId = (key) => { const n = seenId.get(key) ?? 0; seenId.set(key, n + 1); return n ? sha(key, n) : key; };
  const outFindings = findings.map((f, i) => {
    const observation = isObservation(f);
    const base = bases[i];
    const disc = typeof f.id_discriminator === 'string' ? f.id_discriminator : '';
    const finding_id = sharing.get(base) > 1 && disc ? takeId(sha(base, disc)) : takeId(base);
    return {
      finding_id,
      rule_id: f.rule_id ?? null,
      title: L(f.title ?? f.rule_id ?? null),
      description: L(f.description ?? descriptionOf(f)),
      remediation: L(f.remediation ?? remediationOf(f)),
      affected_component_id: f.affected_component_id,
      affected_component_name: f.affected_component_name ?? f.affected_component_id,
      affected_component_type: f.affected_component_type,
      severity: sev(f.severity),
      confidence: normConfidence(f.confidence),
      violate_policy: observation ? false : (f.violate_policy == null ? null : !!f.violate_policy),
      status: f.status ?? STATUS.REACHABLE,
      type: f.type,
      observation,
      is_ignored: f.is_ignored === true,
      ignoring_reason: f.is_ignored === true ? f.ignoring_reason ?? null : null,
      details: translatable(f.details),   // the module's record; its title / description / remediation, where it has them, are language objects like the top-level ones
    };
  });

  // ── inventory: normalized state, policy verdict, finding count, a parent that exists
  const linked = new Map();
  for (const f of outFindings) {
    if (f.observation || f.status === STATUS.FALSE_POSITIVE) continue;
    if (!linked.has(f.affected_component_id)) linked.set(f.affected_component_id, []);
    linked.get(f.affected_component_id).push(f);
  }
  const outInventory = kept.map((c) => {
    const fs_ = linked.get(c.component_id) || [];
    const infected = fs_.some((f) => f.type === TYPES.INFECTION || f.type === TYPES.SC_INFECTION || f.type === TYPES.MAL);
    let status = c.status ?? 'unknown';
    if (status === 'unknown' && fs_.length) status = infected ? 'infected' : 'vulnerable';
    const state = fs_.length ? (infected ? 'infected' : 'affected') : inventoryState(status);
    let vp;
    if (fs_.some((f) => f.violate_policy === true) || c.violate_policy === true) vp = true;   // a component's own true stays (SCA: inherited through the dependency graph)
    else if (fs_.length) vp = fs_.every((f) => f.violate_policy === false) ? false : (c.violate_policy ?? null);
    else vp = c.violate_policy ?? (state === 'clean' || state === 'present' ? false : null);
    let parent = c.parent_component_id == null ? null : String(c.parent_component_id);
    if (parent != null) { const pe = ids.has(parent) ? parent : firstOfId.get(parent)?.component_id; parent = pe && pe !== c.component_id ? pe : null; }
    return {
      component_id: c.component_id, component_name: c.component_name ?? c.component_id, type: c.type ?? 'component',
      status, state, violate_policy: vp, finding_count: fs_.length, parent_component_id: parent, details: c.details ?? {},
    };
  });

  // ── scopes: { scope_id, type, name, status, details }
  const seenScope = new Map();
  const outScopes = arr(t.scopes).filter(isObj).map((s) => {
    const { scope_id: _sid, type, name, status, details, ...rest } = s;
    const d = { ...(isObj(details) ? details : {}), ...rest };
    let st = status;
    if (isObj(st)) { d.status_detail = st; st = first(st.status, st.state, st.ok === false ? 'error' : null); }
    const base = sha('scope', type ?? 'scope', name ?? '');
    const n = seenScope.get(base) ?? 0;
    seenScope.set(base, n + 1);
    return { scope_id: n ? sha(base, n) : base, type: type ?? 'scope', name: name == null ? null : String(name), status: st == null || st === '' ? null : String(st), details: d };
  });

  // ── policy: { gate, decision, flags, … }
  // gate.fail_on is always the threshold as text ("high", "3:high", "none", or a SAST / malware mode: "any", "valid", "exploitable", "confirmed"),
  // whether the run recorded a string or the parsed --fail-on object ({ mode, severity, count }: vm / k8s / cloud / EASM); gate.severity_threshold
  // is the severity it blocks at, or null when the gate is not a severity (a SAST mode, "none").
  const p = isObj(t.policy) ? { ...t.policy } : {};
  let gate = p.gate;
  if (isObj(gate)) gate = 'fail_on' in gate ? { ...gate } : { fail_on: opts.fail_on ?? null, ...gate };
  else if (gate != null && gate !== '') gate = { fail_on: gate };
  else gate = opts.fail_on != null ? { fail_on: opts.fail_on } : null;
  if (gate) {
    const raw = gate.fail_on;
    const text = raw == null || raw === '' ? null : String(fmtFailOn(raw)).toLowerCase();
    const m = text && text.match(/^(?:\d+:)?(critical|high|medium|low|info)$/);
    const { fail_on: _f, severity_threshold: st, ...restGate } = gate;
    const parsed = isObj(raw) ? (({ severity: _s, ...r }) => r)(raw) : {};
    gate = { fail_on: text, severity_threshold: st != null ? sev(st) : (m ? m[1] : null), ...parsed, ...restGate };
  }
  let decision = p.decision;
  if (isObj(decision)) decision = { source: 'engine', ...decision };   // the scanner's own verdict (SCA)
  else {
    const n = outFindings.filter((f) => f.violate_policy === true).length;
    const g = gate && gate.fail_on != null ? ` (fail on ${fmtFailOn(gate.fail_on)})` : '';
    decision = {
      allowed: n === 0,
      reason: n ? `${n} finding(s) violate the policy${g}.` : (gate ? `No finding violates the policy${g}.` : 'No policy gate was set for this scan.'),
      source: 'findings',
    };
  }
  const { gate: _g, decision: _d, flags, ...restPolicy } = p;
  const policy = { gate, decision, flags: isObj(flags) ? flags : {}, ...restPolicy };

  const { root: _root, ...others } = t;
  return { ...others, policy, findings: outFindings, inventory: outInventory, scopes: outScopes };
}
