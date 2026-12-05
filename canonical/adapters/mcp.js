'use strict';
// MCP family → canonical: ubel-mcp-client, ubel-mcp-server, ubel-agent-skill.
// Original keys used: schema (ubel-mcp/2), tool, target, apps[] (platform "mcp"), vulnerabilities[] / secrets[] / misconfigurations[],
// packages[], analysis, summary, stats, compliance_summary, executive_summary, diffs.
//
// There are exactly THREE kinds of component in an MCP report, and every finding is about one of them. Nothing else is an inventory entry.
// (An ubel-agent-skill report is the same shape with one difference: what a server is here is an `agent_skill` — a skill, agent or command definition
// found on disk, id "<client>:<scope>:<kind>:<name>". It has no tools of its own and no URL; the findings of its text, manifest, scripts and files are on it,
// the chunks of its scripts are `code_mcp_component` exactly as a server's source is.)
//
//   remote_mpc_server   id = the server's URL (origin + path: never credentials, never a query).
//                       A server that has no URL (a local, stdio server declared by a client configuration) keeps the id the configuration gave it
//                       ("<client>:<scope>:<name>"). Everything a configuration, a launch command, an endpoint probe, a TLS / Origin / CORS / session
//                       check, a process or a listener says about a server is a finding on it.
//   remote_mpc_tool     what a LIVE server tells the model, under the server that offers it.
//                       id = "<server url>:<tool name>", or "<server url>:<tool name>/<parameter>" for a finding about one parameter of a tool.
//                       A resource is "<server url>:resource:<name>", a prompt "<server url>:prompt:<name>", the server instructions "<server url>:instructions".
//   code_mcp_component  a chunk of CODE, cut by the SAST chunker (imports, function, method, class, module_code), exactly as ubel-sast / ubel-mal file it:
//                       id = chunk id ("<path inside the source>:<function>", "#partN" for a long function split in parts), flat, no file entry above it.
//                       Everything found in code is a finding on the chunk it is in, TOOL ISSUES INCLUDED: a tool, resource or prompt the code registers,
//                       and a sink in its handler, is a finding / observation on the chunk (details.unit, details.tool …), never an entry of its own.
//                       The same holds for the code of a package a launcher fetches (id "<package>::<chunk id>"), and for the package itself
//                       (id "<ecosystem>:<name>@<version>"), where its advisories and its package-level findings sit. A source file that could not be
//                       read or cut into chunks is one whole-file entry (details.whole_file) so the gap has a place.
//
// What is NOT a component any more: client configuration files (they are scopes), environment variables, headers, arguments, URLs, commands,
// approval entries, container images / mounts / flags, paths, processes, sockets. Each is a finding on the server it belongs to; `details` says
// which one (unit, artifact, file, pid, address …).
//
// No absolute path appears in an id or a name: a source chunk is "<path inside the source>:<function>" (prefixed with the source's short name only when
// the report holds more than one source), a source target is named by its folder.
//
// finding_id: sha256(rule, app, component [, the definition], key). `app` is the declared / probed server record (so the same URL declared by two clients
//             is one component with two sets of findings), `key` is what makes the finding this one (what was found there, never its line, a pid or a
//             count); two findings that share all of it are numbered in report order by common.js normalizeReport.
// type:       from the rule's own catalog entry (mcp/lib/rules.js), as for every app scanner.
import path from 'node:path';
import { arr, isObj, first, mkFinding, observe, mkInventory, makeRel, uniq, applyFindingStatus, dedupeInventory, failOnPredicate, listenerRisk, isLoopback, depName, sha, TYPES, plainText } from '../common.js';
import { resolveType, isDepAdvisory } from './appscan.js';
import '../../package/lib/rules.js';   // the package and MCP catalogs register their rules in the shared table (mobile/lib/rules.js) when imported
import '../../mcp/lib/rules.js';
import '../../skill/lib/rules.js';

export const family = 'mcp';

// the three component types of an MCP report
export const MCP_COMPONENT = { SERVER: 'remote_mpc_server', TOOL: 'remote_mpc_tool', CODE: 'code_mcp_component', SKILL: 'agent_skill' };
const { SERVER, TOOL, CODE, SKILL } = MCP_COMPONENT;

const ordinalLess = (s) => String(s).replace(/#\d+$/, '');                         // "process:node#4121" → "process:node": a pid is not part of an identity
const splitUnit = (u) => { const i = String(u).indexOf(':'); return i < 0 ? ['unit', String(u)] : [String(u).slice(0, i), String(u).slice(i + 1)]; };
// the URL a server is known by: origin + path, so credentials and query strings never reach an id
const urlKey = (raw) => { try { const u = new URL(String(raw)); return `${u.origin}${u.pathname}`; } catch { return null; } };
const NO_URL = new Set(['stdio', 'source', 'package', 'skill']);                           // transports of a record that is not reached over HTTP / SSE

const BEHAVIOR_SEV = {
  file_io: 'info', network: 'info', ipc: 'info', crypto: 'info', system_info: 'info', reflection: 'info',
  process: 'low', device_access: 'low', native_code: 'low', dynamic_loading: 'low',
  privilege: 'medium', persistence: 'medium', input_capture: 'medium', anti_analysis: 'medium', credentials: 'medium', obfuscation: 'medium', injection: 'high',
};
const BEHAVIOR_TITLE = {
  file_io: 'File access', network: 'Network', ipc: 'Inter-process communication', process: 'Process execution', reflection: 'Reflection / dynamic lookup', native_code: 'Native code loading',
  device_access: 'Sensitive device APIs', dynamic_loading: 'Dynamic loading / resolution', injection: 'Debugging / process injection', anti_analysis: 'Anti-analysis', privilege: 'Privilege',
  persistence: 'Persistence', input_capture: 'Input capture / sensitive devices', crypto: 'Cryptography', system_info: 'System fingerprinting', credentials: 'Credential / environment access', obfuscation: 'Obfuscation',
};
const TOOL_CAP_SEV = (c) => (c === 'exec' ? 'medium' : ['file_write', 'sql', 'secrets', 'messaging'].includes(c) ? 'low' : 'info');
const DEFINITION_KINDS = new Set(['tool', 'resource', 'prompt', 'instructions']);

// One advisory on one component: advisory-ecosystem-pkgname@version (as in the SCA report), so the same advisory has the same finding_id here and there.
const advisoryRule = (adv, d) => `${adv}-${d.ecosystem ?? 'unknown'}-${d.name ?? 'unknown'}@${d.version ?? ''}`;

export function translate(p, opts, H) {
  const R = makeRel(opts.cwd);
  const gate = p.gate || {};
  const violates = failOnPredicate(first(gate.fail_on, null));
  const apps = arr(p.apps);
  const packages = arr(p.packages);
  const out = { findings: [], inventory: [], scopes: [] };

  // ── inventory, built on demand: an entry exists once, whoever points at it ────────────────────────────────────────────────
  const inv = new Map();
  const entry = (e) => {
    const k = `${e.type}\u0000${e.component_id}`;
    if (!inv.has(k)) { const x = mkInventory(e); inv.set(k, x); out.inventory.push(x); }
    return inv.get(k);
  };
  const has = (type, id) => inv.has(`${type}\u0000${id}`);

  const sid = (a) => R.rel(String(a.id));                                // the record of a declared / probed server, a source or a package given on the command line
  const appFor = (ref) => apps.find((a) => a.id === ref || a.key === ref || a.name === ref) || null;
  const nameOf = (a) => R.text(String(first(a.name, a.id)));
  const typeOf = (a) => (a && a.transport === 'skill' ? SKILL : SERVER);          // what a record that is read from disk as a skill stands for
  // where a source was read from, for people: its place under the working directory, or its folder name. Never an absolute path.
  const shortRoot = (r) => { const x = R.rel(String(r ?? '')); return path.isAbsolute(x) || /^[A-Za-z]:[\\/]/.test(x) ? (path.basename(x) || x) : x; };

  // ── remote_mpc_server ────────────────────────────────────────────────────────────────────────────────────────────────────────
  const serverUrl = (a) => (NO_URL.has(a.transport) ? null : urlKey(first(a.remote?.declaredUrl, a.remote?.url, a.target)));
  const serverId = (a) => serverUrl(a) ?? sid(a);
  const serverEntry = (a) => {
    const id = serverId(a);
    const { source, definitions, observed, remote, launch, ...rest } = a;
    return entry({
      component_id: id, component_name: serverUrl(a) ?? nameOf(a), status: 'unknown', type: typeOf(a),
      details: R.deep({ ...rest, platform: 'mcp', kind: a.transport === 'skill' ? 'skill' : serverUrl(a) ? 'remote' : 'local', url: serverUrl(a), transport: a.transport, target: a.target, launch: launch ?? null, remote: remote ?? null, server_info: a.server_info ?? null,
        source: source ? { root: shortRoot(source.root), files: source.files, analysed: source.analysed, tools: arr(source.tools).length, chunks: arr(source.code?.chunks).length } : null,
        definitions: definitions ? { tools: arr(definitions.tools).length, resources: arr(definitions.resources).length, prompts: arr(definitions.prompts).length, summary: definitions.summary ?? null } : null }),
    });
  };
  const serverRef = (a) => { const e = serverEntry(a); return { id: e.component_id, name: e.component_name, type: typeOf(a) }; };
  // a source or a package given on the command line is only code: it has no server entry unless a finding needs one
  for (const a of apps) if (a.transport !== 'source' && a.transport !== 'package') serverEntry(a);
  const ownerServer = (a) => (a && a.transport !== 'source' && a.transport !== 'package' ? serverId(a) : null);

  // ── code_mcp_component ───────────────────────────────────────────────────────────────────────────────────────────────────────
  const owners = new Map();                                          // code entry id → the server entry whose source / launcher it belongs to (for the server's status)
  const chunkLabel = (c) => `${path.basename(c.file || '') || c.file}: ${c.class ? `${c.class}.` : ''}${c.name ?? ''}${c.part ? ` (part ${c.part})` : ''}`;

  // packages a launcher fetches: one code component per analysed release (advisories and package-level findings sit on it), its chunks under it
  const pkgByKey = new Map(), pkgByName = new Map();
  for (const k of packages) {
    const id = `${k.ecosystem}:${k.name ?? k.key}@${k.version ?? 'latest'}`;
    const launched = arr(k.launched_by).map((x) => R.rel(String(x)));
    const launcher = apps.find((a) => a.id === arr(k.launched_by)[0]);
    pkgByKey.set(k.key, { id, k });
    pkgByName.set(`${k.ecosystem}:${k.name}`, id);
    entry({ component_id: id, component_name: depName(k.name ?? k.key, k.ecosystem, k.version), status: k.error ? 'error' : 'unknown', type: CODE,
      details: R.deep({ kind: 'package', ecosystem: k.ecosystem, name: k.name, version: k.version, registry: k.registry ?? null, launched_by: launched, findings: k.findings, error: k.error ?? null, chunks: arr(k.chunks).length }) });
    if (ownerServer(launcher)) owners.set(id, ownerServer(launcher));
  }
  const pkgChunkComp = new Map();                                    // `${package id}\0${chunk id as the packager wrote it}` → component id
  for (const { id: pid, k } of pkgByKey.values()) {
    for (const c of arr(k.chunks)) {
      if (!isObj(c) || c.id == null) continue;
      const file = R.rel(String(c.file ?? ''));
      const id = `${pid}::${R.text(String(c.id))}`; pkgChunkComp.set(`${pid}\u0000${c.id}`, id);
      const label = chunkLabel({ file, class: c.class, name: c.name, part: String(c.id).match(/#part(\d+)$/)?.[1] });
      entry({ component_id: id, component_name: label, status: c.error ? 'error' : 'unknown', type: CODE, parent_component_id: pid,
        details: R.deep({ id: R.text(String(c.id)), file, type: c.type, class: c.class, name: c.name, language: c.language, startLine: c.startLine, endLine: c.endLine, error: c.error ?? null, package: pid }) });
    }
  }

  // source: chunks, and only chunks. Each is a flat component as ubel-sast files it (id "<path>:<function>", name "<file name>: <function>"): no file entry,
  // no parent, nothing under it. The tools / resources / prompts the code registers and the capabilities it refers to are findings and observations on the
  // chunk they are in. The one other thing a source can hold is a file that was not read or not cut: a whole-file entry.
  const srcApps = apps.filter((a) => a.source?.code);
  const srcLabel = new Map();                                       // app → the short, unique name of its source
  { const seen = new Map(); for (const a of srcApps) { const b = shortRoot(a.source.root) || 'source'; const n = (seen.get(b) || 0) + 1; seen.set(b, n); srcLabel.set(a, n > 1 ? `${b}~${n}` : b); } }
  const prefixOf = (a) => (srcApps.length > 1 ? `${srcLabel.get(a)}/` : '');   // two sources in one report: told apart by their name, one source: the plain id
  const chunkComp = new Map();                                       // `${sid}\0${chunk id as the scanner wrote it}` → component id
  const srcFiles = new Set();                                        // `${sid}\0${path}` of every source file the scan met
  const wholeFile = (a, file, status = 'unknown', extra = {}) => {  // a source file that has no chunks to stand for it
    const s = sid(a), id = `${prefixOf(a)}${file}`;
    if (ownerServer(a)) owners.set(id, ownerServer(a));
    return entry({ component_id: id, component_name: path.basename(file) || file, status, type: CODE, details: R.deep({ id, file, whole_file: true, app: s, application: nameOf(a), ...extra }) }).component_id;
  };
  for (const a of srcApps) {
    const code = a.source.code, s = sid(a);
    for (const f of arr(code.files)) srcFiles.add(`${s}\u0000${f.path}`);
    for (const sk of arr(code.skipped)) {
      srcFiles.add(`${s}\u0000${sk.file}`);
      wholeFile(a, sk.file, 'not_analysed', { skipped: sk.reason, bytes: sk.bytes ?? null, analysed: false });
    }
    for (const c of arr(code.chunks)) {
      const id = `${prefixOf(a)}${c.id}`; chunkComp.set(`${s}\u0000${c.id}`, id);
      if (ownerServer(a)) owners.set(id, ownerServer(a));
      entry({ component_id: id, component_name: chunkLabel(c), status: 'unknown', type: CODE, details: R.deep({ ...c, id, app: s, application: nameOf(a) }) });
    }
  }
  // the entry a source observation or coverage gap sits on: the chunk when there is one, else the whole file
  const ownerOf = (a, chunkId, file) => {
    const cc = chunkId != null ? chunkComp.get(`${sid(a)}\u0000${chunkId}`) : null;
    const id = cc ?? wholeFile(a, file);
    return { id, name: inv.get(`${CODE}\u0000${id}`).component_name, type: CODE };
  };

  // ── remote_mpc_tool: what a live server tells the model ──────────────────────────────────────────────────────────────────────
  const toolId = (a, kind, name, param) => {
    const base = serverId(a);
    if (kind === 'tool') return `${base}:${name}${param ? `/${param}` : ''}`;
    if (kind === 'instructions') return `${base}:instructions`;
    return `${base}:${kind}:${name}`;
  };
  const toolEntry = (a, kind, name, extra = {}, param = null) => {
    const s = sid(a), base = serverId(a);
    const parent = param ? toolEntry(a, kind, name, extra) : null;
    return entry({
      component_id: toolId(a, kind, name, param), component_name: param ? `${name}/${param}` : String(name), status: 'unknown', type: TOOL,
      parent_component_id: parent ? parent.component_id : base,
      details: R.deep({ kind: param ? 'parameter' : kind, server: base, app: s, application: nameOf(a), ...(param ? { tool: name, parameter: param } : {}), ...extra }),
    });
  };
  for (const a of apps) {
    for (const tl of arr(a.definitions?.tools)) toolEntry(a, 'tool', String(tl.name ?? 'unnamed'), tl);
    for (const r of arr(a.definitions?.resources)) toolEntry(a, 'resource', String(r.name ?? r.uri ?? 'unnamed'), r);
    for (const r of arr(a.definitions?.prompts)) toolEntry(a, 'prompt', String(r.name ?? 'unnamed'), r);
  }

  // running processes: not components, but the observation on the server says which one (the id keeps a pid out of the finding_id)
  const procOf = new Map();                                          // `${sid}\0${pid}` → { key, o, cmd }
  for (const a of apps) {
    const s = sid(a), nth = new Map();
    for (const o of arr(a.observed)) {
      const cmd = Array.isArray(o.cmdline) ? o.cmdline.join(' ') : String(o.cmdline ?? '');
      const key = sha(cmd).slice(0, 12), i = nth.get(key) ?? 0;
      nth.set(key, i + 1);
      procOf.set(`${s}\u0000${o.pid}`, { key: `${s}::process::${key}${i ? `#${i}` : ''}`, o, cmd });
    }
  }

  // ── where a finding sits ──────────────────────────────────────────────────────────────────────────────────────────────────
  // a unit ("kind:name") of a LIVE finding → the tool / resource / prompt / instructions it is about; any other unit (a configuration item, a launch command,
  // an endpoint, a process, a listener …) is about the server itself. A unit of a source finding is on its chunk (place() never gets here for one).
  const unitTarget = (f, a) => {
    const [kind, name0] = splitUnit(f.unit);
    if (DEFINITION_KINDS.has(kind)) {
      const name = ordinalLess(name0);
      const e = toolEntry(a, kind, name, {}, kind === 'tool' && f.param ? String(f.param) : null);
      return { id: e.component_id, name: e.component_name, type: TOOL };
    }
    return serverRef(a);
  };

  const place = (f) => {
    const a = appFor(f.app);
    if (f.package && pkgByKey.has(f.package)) {                      // a finding of the package engines: on the chunk, else on the package
      const { id: pid } = pkgByKey.get(f.package);
      const cc = f.chunk_id != null ? pkgChunkComp.get(`${pid}\u0000${f.chunk_id}`) : null;
      const id = cc ?? pid;
      return { id, name: inv.get(`${CODE}\u0000${id}`).component_name, type: CODE, app: a, s: pid };
    }
    if (!a) {                                                        // about something that is no record of this report (a client's settings): a server of its own
      const w = first(f.app, f.artifact);
      const id = w == null ? null : R.rel(String(w));
      if (id == null) { const any = out.inventory.find((c) => c.type === SERVER); return { id: any ? any.component_id : null, name: any ? any.component_name : null, type: SERVER, app: null, s: '' }; }
      entry({ component_id: id, component_name: id, status: 'unknown', type: SERVER, details: R.deep({ kind: 'client_settings', id, file: f.artifact ?? null }) });
      return { id, name: id, type: SERVER, app: null, s: id };
    }
    const s = sid(a);
    if (f.chunk_id != null) { const cc = chunkComp.get(`${s}\u0000${f.chunk_id}`); if (cc) return { id: cc, name: inv.get(`${CODE}\u0000${cc}`).component_name, type: CODE, app: a, s }; }
    if (f.file && srcFiles.has(`${s}\u0000${f.file}`)) { const o = ownerOf(a, null, f.file); return { ...o, app: a, s }; }   // in a file the scan met but could not cut into chunks
    if (f.unit) return { ...unitTarget(f, a), app: a, s };
    return { ...serverRef(a), app: a, s };
  };

  // finding_id: what it is (rule), who it is about (the record), where (component, definition) and what was found (key), never a line / pid / count
  const findingId = (f, at) => sha('mcp', String(f.rule ?? ''), at.s ?? '', at.id ?? '', ordinalLess(String(f.unit ?? '')), f.key_id ?? R.rel(String(first(f.artifact, f.file) ?? '')), f.key_id ? '' : String(arr(f.evidence)[0] ?? '').slice(0, 80));

  const push = (f, list) => {
    const at = place(f);
    const type = resolveType(f, list).type;
    out.findings.push(mkFinding({
      finding_id: findingId(f, at),
      rule_id: f.rule,
      title: f.title,
      component_id: at.id,
      component_name: at.name == null ? null : R.text(String(at.name)),
      component_type: at.id == null ? null : at.type,
      severity: f.severity,
      confidence: f.confidence,
      violate_policy: violates(f.severity),
      type,
      details: R.deep({ ...f, ...(f.file ? { file_path: f.file } : {}) }),
    }));
  };

  // advisories on a launcher package: sc_vuln / sc_infection findings of the package's code component, keyed as the SCA report keys them
  const advisory = (f) => {
    const comp = isObj(f.component) ? f.component : {};
    const d = { name: comp.name ?? f.artifact, ecosystem: comp.ecosystem, version: comp.version };
    const id = `${d.ecosystem ?? 'unknown'}:${d.name ?? 'unknown'}@${d.version ?? 'latest'}`;
    const e = has(CODE, id) ? inv.get(`${CODE}\u0000${id}`) : entry({ component_id: id, component_name: depName(d.name, d.ecosystem, d.version), status: 'unknown', type: CODE, details: R.deep({ kind: 'package', ...d }) });
    const advId = comp.advisory ?? f.rule;
    const rule = advisoryRule(advId, d);
    const infection = /\.malicious$/.test(f.rule || '');
    out.findings.push(mkFinding({
      rule_id: rule, finding_id: sha(rule), title: `${advId} affecting ${depName(d.name, d.ecosystem, d.version)}`,
      component_id: e.component_id, component_name: e.component_name, component_type: CODE, severity: f.severity, confidence: f.confidence ?? 'high', violate_policy: violates(f.severity),
      type: infection ? TYPES.SC_INFECTION : TYPES.SC_VULN,
      details: R.deep({ ...f, id: advId, affected_dependency: d.name, affected_dependency_version: d.version, ecosystem: d.ecosystem, url: f.url ?? (advId ? `https://osv.dev/vulnerability/${encodeURIComponent(advId)}` : null) }),
    }));
  };

  for (const [list, key] of [['vulnerabilities', 'vulnerabilities'], ['secrets', 'secrets'], ['misconfigurations', 'misconfigurations']]) {
    for (const f of arr(p[key])) { if (isDepAdvisory(f)) advisory(f); else push(f, list); }
  }

  // ── observations (appended after the findings so those keep their positions) ─────────────────────────────────────────────
  // One per thing observed, on the component it is about. Never a line, a pid or a count in an id.
  for (const a of apps) {
    const s = sid(a), cname = nameOf(a), aref = a.id;
    const base = { app: aref, application: cname };

    // what each tool can do: one per capability (one per tool when it declares none). Live tools sit on their own entry; a tool read from source sits on
    // the chunk its handler is in, and `salt` (the tool's name) tells apart two tools of one chunk.
    const toolObs = (at, tname, tl, where, salt) => {
      const caps = arr(tl.capabilities);
      for (const cap of (caps.length ? caps : [null])) {
        out.findings.push(observe({
          component_id: at.id, component_name: at.name, component_type: at.type,
          rule_id: cap ? `behavior.mcp.tool.${cap}` : 'behavior.mcp.tool', finding_id: sha('behavior.mcp.tool', s, at.id, ...(salt ? [salt] : []), cap ?? ''),
          title: cap ? `Tool ${tname} can: ${cap}` : `Tool exposed: ${tname}`, severity: cap ? TOOL_CAP_SEV(cap) : 'info', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, tool: tname, capability: cap, params: tl.params ?? [], annotations: tl.annotations ?? null, artifact: `tools.${tname}`, ...(where || {}),
            description: `${tl.description || 'The server registers this tool.'}${cap ? ` It can: ${cap}.` : ''}`.trim() }),
        }));
      }
    };
    for (const tl of arr(a.definitions?.tools)) { const n = String(tl.name ?? 'unnamed'); toolObs({ id: toolId(a, 'tool', n), name: n, type: TOOL }, n, tl, null); }
    for (const r of arr(a.definitions?.resources)) {
      const n = String(r.name ?? r.uri ?? 'unnamed');
      out.findings.push(observe({
        component_id: toolId(a, 'resource', n), component_name: n, component_type: TOOL, rule_id: 'behavior.mcp.resource', finding_id: sha('behavior.mcp.resource', s, r.name ?? '', r.uri ?? ''),
        title: `Resource exposed: ${r.name ?? r.uri}`, severity: 'info', type: TYPES.BEHAVIOR,
        details: R.deep({ ...base, resource: r.name, uri: r.uri ?? null, template: !!r.template, artifact: `resources.${r.name ?? r.uri}`, description: `${r.description || 'The server offers this resource.'} A client can read it without being asked, and its content goes into the model's context.` }),
      }));
    }
    for (const r of arr(a.definitions?.prompts)) {
      const n = String(r.name ?? 'unnamed');
      out.findings.push(observe({
        component_id: toolId(a, 'prompt', n), component_name: n, component_type: TOOL, rule_id: 'behavior.mcp.prompt', finding_id: sha('behavior.mcp.prompt', s, r.name ?? ''),
        title: `Prompt exposed: ${r.name}`, severity: 'info', type: TYPES.BEHAVIOR,
        details: R.deep({ ...base, prompt: r.name, arguments: r.arguments ?? [], artifact: `prompts.${r.name}`, description: r.description || 'The server offers this prompt template.' }),
      }));
    }

    const code = a.source?.code;
    if (code) {
      // what the code registers: a tool, resource or prompt is an observation on the chunk its handler is in, told apart from the others there by its name
      for (const u of arr(code.units)) {
        const at = ownerOf(a, u.chunk_id, u.file);
        const where = { file: u.file, line: u.line, chunk_id: u.chunk_id, unit: `${u.kind}:${u.name}` };
        if (u.kind === 'tool') toolObs(at, u.name, { description: u.description, capabilities: u.capabilities, params: u.params }, where, u.name);
        else out.findings.push(observe({
          component_id: at.id, component_name: at.name, component_type: CODE, rule_id: `behavior.mcp.${u.kind}`, finding_id: sha(`behavior.mcp.${u.kind}`, s, at.id, u.name),
          title: `${u.kind === 'resource' ? 'Resource' : u.kind === 'prompt' ? 'Prompt' : 'Server instructions'} registered: ${u.name}`, severity: 'info', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, [u.kind]: u.name, uri: u.uri ?? null, artifact: `${u.kind}s.${u.name}`, ...where, description: u.description || `The source registers this ${u.kind}.` }),
        }));
      }
      // what the code refers to: one observation per capability per chunk, on the chunk
      for (const b of arr(code.behaviors)) {
        const at = ownerOf(a, b.chunk_id, b.file);
        const sevFull = BEHAVIOR_SEV[b.category] ?? 'info';
        out.findings.push(observe({
          component_id: at.id, component_name: at.name, component_type: CODE, rule_id: `behavior.${b.category}`, finding_id: sha('behavior', s, at.id, b.category, b.label),
          title: `Behavior: ${BEHAVIOR_TITLE[b.category] ?? b.category} — ${b.label}`, severity: sevFull, confidence: 'high', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, behavior_category: b.category, behavior_label: BEHAVIOR_TITLE[b.category] ?? b.category, api: b.label, calls: b.count, file: b.file, chunk_id: b.chunk_id ?? null, line: b.lines?.[0] ?? null, lines: b.lines ?? [], evidence: b.snippet ? [`${b.file}:${b.lines?.[0] ?? ''} ${b.snippet}`] : [], artifact: b.label,
            description: `The code of ${at.name} refers to ${b.label} (${(BEHAVIOR_TITLE[b.category] ?? b.category).toLowerCase()})${b.count > 1 ? `, ${b.count} times` : ''}. ${sevFull === 'info' ? 'This is ordinary behavior for a server.' : 'Check that this capability is needed and cannot be abused.'}` }),
        }));
      }
      // what was not read: one per file / step, on the whole-file entry of the file it is about
      for (const sk of arr(code.skipped)) {
        const at = ownerOf(a, null, sk.file);
        out.findings.push(observe({ component_id: at.id, component_name: at.name, component_type: CODE, rule_id: 'coverage.source_file_skipped', finding_id: sha('coverage.source_file_skipped', s, sk.file), title: `Source file not read: ${sk.file}`, severity: 'low', type: TYPES.COVERAGE,
          details: R.deep({ ...base, file: sk.file, reason: sk.reason, bytes: sk.bytes ?? null, artifact: sk.file, description: `${sk.file} was not read (${sk.reason}), so any weakness in it is not in this report.` }) }));
      }
      for (const er of arr(code.errors)) {
        const at = ownerOf(a, null, er.file);
        out.findings.push(observe({ component_id: at.id, component_name: at.name, component_type: CODE, rule_id: 'coverage.source_step_failed', finding_id: sha('coverage.source_step_failed', s, er.file, String(er.error).replace(/\d+/g, 'N')), title: `Source analysis step failed: ${er.file}`, severity: 'low', type: TYPES.COVERAGE,
          details: R.deep({ ...base, file: er.file, error: er.error, artifact: er.file, description: `${er.error}. Findings of that step are not in this report for ${er.file}.` }) }));
      }
    }

    // a skill: what it pre-approves (one observation per entry of allowed-tools) and what it is made of
    if (a.transport === 'skill') {
      const me = serverRef(a);
      for (const t of arr(a.skill?.allowed_tools)) {
        out.findings.push(observe({
          component_id: me.id, component_name: me.name, component_type: SKILL, rule_id: 'behavior.skill.allowed_tool', finding_id: sha('behavior.skill.allowed_tool', s, String(t)),
          title: `Skill pre-approves: ${t}`, severity: 'info', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, unit: `permission:${t}`, tool: t, artifact: `allowed-tools ${t}`, description: `While the ${a.skill?.kind ?? 'skill'} "${cname}" is active, ${t} runs without asking.` }),
        }));
      }
      out.findings.push(observe({
        component_id: me.id, component_name: me.name, component_type: SKILL, rule_id: 'behavior.skill.contents', finding_id: sha('behavior.skill.contents', s),
        title: `Skill contents: ${a.skill?.files ?? 0} file(s)`, severity: 'info', type: TYPES.BEHAVIOR,
        details: R.deep({ ...base, unit: 'skillfile:contents', files: a.skill?.files ?? 0, scripts: a.skill?.scripts ?? 0, bytes: a.skill?.bytes ?? 0, hooks: a.skill?.hooks ?? 0, artifact: a.target,
          description: `${a.skill?.description ? `${a.skill.description} ` : ''}The skill holds ${a.skill?.files ?? 0} file(s), ${a.skill?.scripts ?? 0} of them scripts.` }),
      }));
    }

    // the processes seen running, and each socket they listen on: observations on the server they belong to
    const srv = ownerServer(a) && a.transport !== 'skill' ? serverRef(a) : null;
    if (!srv) continue;
    for (const o of arr(a.observed)) {
      const hit = procOf.get(`${s}\u0000${o.pid}`);
      if (!hit) continue;
      const listening = arr(o.listening).filter((l) => isObj(l) && l.port != null);
      out.findings.push(observe({
        component_id: srv.id, component_name: srv.name, component_type: SERVER, rule_id: 'behavior.mcp.process', finding_id: sha('behavior.mcp.process', s, hit.key),
        title: `Server process observed (pid ${o.pid})`, severity: o.uid === 0 ? 'low' : 'info', type: TYPES.BEHAVIOR,
        details: R.deep({ ...base, unit: `process:${hit.cmd || 'process'}`, pid: o.pid, uid: o.uid, cmdline: o.cmdline, listening: listening.map((l) => `${l.addr}:${l.port}`), artifact: cname,
          description: `The server runs as uid ${o.uid}${listening.length ? ` and listens on ${listening.map((l) => `${l.addr}:${l.port}`).join(', ')}` : ''}.` }),
      }));
      for (const l of listening) {
        const lid = `${l.addr}:${l.port}`;
        const { service, severity } = listenerRisk(l.addr, l.port);
        out.findings.push(observe({
          component_id: srv.id, component_name: srv.name, component_type: SERVER, rule_id: `exposure.listener.${l.port}`, finding_id: sha('exposure.listener', s, l.addr, l.port),
          title: `Listening on ${lid}${service ? ` (${service})` : ''}`, severity, type: TYPES.EXPOSURE,
          details: R.deep({ ...base, unit: `listener:${lid}`, address: l.addr, port: l.port, service, program: hit.cmd, pid: o.pid, artifact: lid,
            description: `${cname} accepts connections on ${lid}${isLoopback(l.addr) ? ' (loopback only)' : severity === 'info' ? '' : '; this port is reachable from the network and normally hosts a service that should not be exposed unauthenticated'}.` }),
        }));
      }
    }
  }

  // packages that could not be fetched: the package is part of the artifact and was not looked at
  for (const k of packages) {
    if (!k.error) continue;
    const { id } = pkgByKey.get(k.key);
    out.findings.push(observe({ component_id: id, component_name: depName(k.name ?? k.key, k.ecosystem, k.version), component_type: CODE, rule_id: 'coverage.package_not_analysed', finding_id: sha('coverage.package_not_analysed', k.key),
      title: `Package could not be analysed: ${k.name ?? k.key}`, severity: 'low', type: TYPES.COVERAGE, details: R.deep({ package: k.key, error: k.error, artifact: k.key, description: `The package could not be fetched for analysis (${k.error}), so its code and advisories are not in this report.` }) }));
  }

  // Parts of the artifact the scan could not look at: a clean list over incomplete coverage must not read as "all clear". A gap is a sentence, not a
  // component: it is filed on the server when the report has exactly one. With several components it is about none of them in particular, so it stays in
  // `policy.analysis.gaps` and in the scope's `partial` status (the gate already reports exit 3) rather than on an entry it does not belong to.
  const servers = out.inventory.filter((c) => c.type === SERVER || c.type === SKILL);
  const gapSrv = servers.length === 1 && apps.length === 1 ? servers[0] : null;
  if (gapSrv) {
    for (const gap of arr(p.analysis?.gaps)) {
      const text = String(typeof gap === 'string' ? gap : JSON.stringify(gap));
      out.findings.push(observe({
        component_id: gapSrv.component_id, component_name: gapSrv.component_name, component_type: gapSrv.type, rule_id: 'coverage.gap', finding_id: sha('coverage.gap', gapSrv.component_id, text),
        title: `Part of the artifact could not be analysed: ${text.length > 90 ? `${text.slice(0, 87)}…` : text}`, severity: 'low', type: TYPES.COVERAGE,
        details: R.deep({ description: text, artifact: gapSrv.component_name }),
      }));
    }
  }

  // ── status of what findings sit on ─────────────────────────────────────────────────────────────────────────────────────────
  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings);
  // what is above is as bad as the worst of what is under it: a server as its tools and parameters, a package as its chunks
  const kids = new Map();
  for (const c of out.inventory) if (c.parent_component_id != null) { if (!kids.has(c.parent_component_id)) kids.set(c.parent_component_id, []); kids.get(c.parent_component_id).push(c); }
  const done = new Map();
  const below = (c, trail = new Set()) => {                                       // → { bad: 'infected' | 'vulnerable' | null, violates: boolean }
    if (done.has(c.component_id)) return done.get(c.component_id);
    if (trail.has(c.component_id)) return { bad: null, violates: false };
    trail.add(c.component_id);
    let bad = null, violates = false;
    for (const k of kids.get(c.component_id) || []) {
      const r = below(k, trail);
      const own = k.status === 'infected' ? 'infected' : k.status === 'vulnerable' ? 'vulnerable' : null;
      const w = own === 'infected' || r.bad === 'infected' ? 'infected' : own || r.bad;
      if (w && (bad !== 'infected')) bad = w;
      if (k.violate_policy === true || r.violates) violates = true;
    }
    trail.delete(c.component_id);
    const res = { bad, violates }; done.set(c.component_id, res); return res;
  };
  const worse = (c, bad, violating) => {
    if (bad && (c.status === 'clean' || c.status === 'unknown' || c.status === 'running')) c.status = bad;
    if (violating) c.violate_policy = true;
  };
  for (const c of out.inventory) {
    if (!kids.has(c.component_id)) continue;
    const r = below(c);
    worse(c, r.bad, r.violates);
  }
  // Code has no parent in the report (a chunk is flat, as in ubel-sast), so the server whose source or launcher it is tells it by the code's own status
  for (const c of out.inventory) {
    if (c.type !== CODE || !owners.has(c.component_id) || (c.status !== 'vulnerable' && c.status !== 'infected')) continue;
    const srv = inv.get(`${SERVER}\u0000${owners.get(c.component_id)}`) || inv.get(`${SKILL}\u0000${owners.get(c.component_id)}`);
    if (!srv) continue;
    if (c.status === 'infected' || srv.status === 'clean' || srv.status === 'unknown') srv.status = c.status;
    if (c.violate_policy === true) srv.violate_policy = true;
  }

  // ── scopes, metadata ──────────────────────────────────────────────────────────────────────────────────────────────────────
  const t = p.target || {};
  const td = R.deep(t);
  for (const k of ['type', 'status']) if (k in td) { td[`target_${k}`] = td[k]; delete td[k]; }
  const incomplete = p.analysis?.complete === false;
  out.scopes.push({ ...td, type: 'mcp', name: R.text(t.file ?? ''), status: incomplete ? 'partial' : 'scanned' });
  for (const c of arr(t.config_files)) out.scopes.push({ type: 'filesystem', name: R.rel(c.file), status: 'scanned', path: R.rel(c.file), client: c.client ?? null, scope: c.scope ?? null, servers: c.servers ?? null, mode: c.mode == null ? null : c.mode.toString(8).padStart(3, '0') });
  for (const a of apps) if (a.source?.root) out.scopes.push({ type: 'filesystem', name: shortRoot(a.source.root), status: arr(a.source.code?.skipped).length || arr(a.source.code?.errors).length ? 'partial' : 'scanned', path: shortRoot(a.source.root), files: a.source.files, analysed: a.source.analysed, chunks: arr(a.source.code?.chunks).length, app: sid(a) });
  for (const k of packages) out.scopes.push({ type: 'package', name: `${k.ecosystem}:${k.name ?? k.key}`, status: k.error ? 'error' : 'scanned', version: k.version ?? null, chunks: arr(k.chunks).length, launched_by: arr(k.launched_by).map((x) => R.rel(String(x))) });

  const meta = H.buildMetadata({
    payload: p, opts, os_meta: p.os_metadata, git: p.git_metadata, runtime: { arch: p.arch, node_version: p.runtime_version },
    scan: {
      generated_at: p.generated_at, status: incomplete ? 'partial' : 'completed',
      scan_type: String(p.tool || '').replace(/^ubel-/, '') || null, scan_scope: t.kind ?? null,
      ecosystems: uniq(packages.map((k) => k.ecosystem)), vulnerability_scan: packages.length > 0,
      report_id: p.report_id, asset_id: p.asset_id, asset_name: p.asset_name, asset_type: p.asset_type, machine_id: p.machine_id, tool_version: p.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: p.gate ?? null, flags: { min_severity: p.min_severity ?? null, hidden_by_filter: p.hidden_by_filter ?? 0 }, limits: p.limits ?? null, analysis: p.analysis ?? null },
    ...out,
    stats_extra: { source: { summary: p.summary ?? null, stats: p.stats ?? null, dependency_summary: p.dependency_summary ?? null }, notes: p.analysis_notes ?? null },
    diffs: p.diffs ?? null,
    compliance_summary: p.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}

// The module's own payload, rebuilt from a canonical report. Only used to call the module's server-side renderer
// (mobile/lib/report.js buildHtml) for the executive-summary section, which that template renders on the server.
export function restore(c) {
  const si = c.metadata?.scan_info || {}, st = c.stats || {}, src = st.source || {}, pol = c.policy || {};
  const cat = (k) => arr(c.findings).filter((f) => f.details?.category === k && ![TYPES.INFECTION, TYPES.SC_VULN, TYPES.SC_INFECTION].includes(f.type)).map((f) => plainText(f.details));
  const s0 = arr(c.scopes).find((s) => s.type === 'mcp') || {};
  const { type: _t, name, status: _st, scope_id: _id, details: sd, ...flat } = s0;
  const { target_type, target_status, ...target } = { ...flat, ...(sd || {}) };
  if (target_type !== undefined) target.type = target_type;
  if (target_status !== undefined) target.status = target_status;
  // the renderer must know this is an MCP report even when it holds only code (a source given on the command line has no server entry)
  const servers = arr(c.inventory).filter((i) => i.type === SERVER || i.type === SKILL).map((i) => i.details);
  return {
    schema: 'ubel-mcp/2', tool: c.metadata?.tool_info?.tool_cli ?? `ubel-${si.scan_type}`, tool_version: c.metadata?.tool_info?.tool_version,
    generated_at: si.generated_at, report_id: si.report_id, asset_id: si.asset_id, asset_name: si.asset_name, asset_type: si.asset_type, machine_id: si.machine_id,
    target: { file: name, ...target },
    apps: servers.length ? servers : [{ platform: 'mcp', id: name ?? 'mcp', name: name ?? 'MCP' }],
    dependencies: [],
    vulnerabilities: cat('vulnerability'), secrets: cat('secret'), misconfigurations: cat('misconfiguration'),
    summary: src.summary, stats: src.stats, dependency_summary: src.dependency_summary, analysis_notes: st.notes,
    limits: pol.limits, analysis: pol.analysis, gate: pol.gate, min_severity: pol.flags?.min_severity, hidden_by_filter: pol.flags?.hidden_by_filter,
    compliance_summary: c.compliance_summary, executive_summary: c.executive_summary, diffs: c.diffs ?? st.diffs,
  };
}
