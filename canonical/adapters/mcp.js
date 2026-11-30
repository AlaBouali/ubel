'use strict';
// MCP family → canonical: ubel-mcp-client, ubel-mcp-server.
// Original keys used: schema (ubel-mcp/2), tool, target, apps[] (platform "mcp"), vulnerabilities[] / secrets[] / misconfigurations[],
// packages[], analysis, summary, stats, compliance_summary, executive_summary, diffs.
//
// MCP is not an app scan: its artifacts are servers, the files that configure them, the tools / resources / prompts they offer, the code that
// implements them, and the packages that start them. Each of those is an inventory entry of its own, and every finding is about ONE of them:
//
//   mcp_server       a declared / probed / discovered server, a source directory or a package given on the command line
//   file             a client configuration file (details.kind "mcp_config") or a source file; a source file is under its server
//   code             a chunk of source, cut by the SAST chunker (imports, function, method, class, module_code): under its file, exactly as ubel-sast files it
//   tool / resource / prompt / instructions
//                    what a server offers the model. Live: under the server. In source: under the chunk the handler is in.
//   config           one thing a configuration or a launch command says: an environment variable, a header, an argument, a URL, the command, an
//                    approval entry, a container image / mount / flag, a path. Under the server.
//   dependency       a package a launcher fetches (npm / PyPI), and the advisories that apply to it; its own code chunks are under it
//   url / network_service / process     an endpoint that was probed, a socket, a running process
//   api              a capability a chunk of source refers to (process execution, network, file access, credentials …)
//
// finding_id: sha256(rule, server, component [, the definition], key). `key` is what makes the finding this one (what was found there, never its
//             line, a pid or a count); two findings that share all of it are numbered in report order by common.js normalizeReport.
// component:  a finding in source sits on its CHUNK (details.file / line / unit say where in it and which tool, resource or prompt it is in);
//             anything else sits on the entry it is about (the tool, the config item, the package, the process, the server).
// type:       from the rule's own catalog entry (mcp/lib/rules.js), as for every app scanner.
import path from 'node:path';
import { arr, isObj, first, mkFinding, observe, mkInventory, makeRel, uniq, applyFindingStatus, dedupeInventory, failOnPredicate, listenerRisk, isLoopback, depName, sha, TYPES } from '../common.js';
import { resolveType, isDepAdvisory } from './appscan.js';
import '../../package/lib/rules.js';   // the package and MCP catalogs register their rules in the shared table (mobile/lib/rules.js) when imported
import '../../mcp/lib/rules.js';

export const family = 'mcp';

const chunkBase = (cid) => String(cid).replace(/#part\d+$/, '');
const ordinalLess = (s) => String(s).replace(/#\d+$/, '');                         // "process:node#4121" → "process:node": a pid is not part of an identity
const splitUnit = (u) => { const i = String(u).indexOf(':'); return i < 0 ? ['unit', String(u)] : [String(u).slice(0, i), String(u).slice(i + 1)]; };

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
const CONFIG_KINDS = new Set(['env', 'header', 'arg', 'url', 'command', 'approval', 'image', 'mount', 'path', 'script', 'config']);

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

  const sid = (a) => R.rel(String(a.id));
  const appFor = (ref) => apps.find((a) => a.id === ref || a.key === ref || a.name === ref) || null;
  const nameOf = (a) => R.text(String(first(a.name, a.id)));

  // client configuration files
  const cfgFiles = new Map();
  for (const c of arr(p.target?.config_files)) cfgFiles.set(R.rel(String(c.file)), c);
  const fileEntry = (file, a) => {
    const id = R.rel(String(file));
    const c = cfgFiles.get(id) || {};
    return entry({ component_id: id, component_name: id, status: 'unknown', type: 'file', details: R.deep({ kind: 'mcp_config', path: id, client: c.client ?? a?.client ?? null, scope: c.scope ?? a?.scope ?? null, servers: c.servers ?? null, mode: c.mode == null ? null : c.mode.toString(8).padStart(3, '0') }) });
  };

  // servers
  for (const a of apps) {
    const id = sid(a);
    const parent = a.file ? fileEntry(a.file, a).component_id : null;
    const { source, definitions, observed, remote, launch, ...rest } = a;
    entry({
      component_id: id, component_name: nameOf(a), status: 'unknown', type: 'mcp_server', parent_component_id: parent,
      details: R.deep({ ...rest, platform: 'mcp', transport: a.transport, target: a.target, launch: launch ?? null, remote: remote ?? null, server_info: a.server_info ?? null,
        source: source ? { root: source.root, files: source.files, analysed: source.analysed, tools: arr(source.tools).length, chunks: arr(source.code?.chunks).length } : null,
        definitions: definitions ? { tools: arr(definitions.tools).length, resources: arr(definitions.resources).length, prompts: arr(definitions.prompts).length, summary: definitions.summary ?? null } : null }),
    });
  }
  for (const c of cfgFiles.values()) fileEntry(c.file, null);

  // packages a launcher fetches: one dependency per analysed release, under the first server that starts it
  const pkgByKey = new Map(), pkgByName = new Map();
  for (const k of packages) {
    const id = `${k.ecosystem}:${k.name ?? k.key}@${k.version ?? 'latest'}`;
    const launched = arr(k.launched_by).map((x) => R.rel(String(x)));
    const parentApp = apps.find((a) => a.id === arr(k.launched_by)[0]);
    pkgByKey.set(k.key, { id, k });
    pkgByName.set(`${k.ecosystem}:${k.name}`, id);
    entry({ component_id: id, component_name: depName(k.name ?? k.key, k.ecosystem, k.version), status: k.error ? 'error' : 'unknown', type: 'dependency', parent_component_id: parentApp ? sid(parentApp) : null,
      details: R.deep({ ecosystem: k.ecosystem, name: k.name, version: k.version, registry: k.registry ?? null, launched_by: launched, findings: k.findings, error: k.error ?? null, chunks: arr(k.chunks).length }) });
  }

  // source: files, chunks, definitions. Chunks are `code` entries under their file, exactly as ubel-sast files them.
  const chunkComp = new Map();                                       // `${sid}\0${relative chunk id}` → inventory id
  const fileComp = new Map();                                        // `${sid}\0${path}` → inventory id
  const unitComp = new Map();                                        // `${sid}\0${file}\0${kind}:${name}` → inventory id
  const chunkLabel = (c) => `${path.basename(c.file || '') || c.file}: ${c.class ? `${c.class}.` : ''}${c.name ?? ''}${c.part ? ` (part ${c.part})` : ''}`;
  for (const a of apps) {
    const code = a.source?.code;
    if (!code) continue;
    const s = sid(a);
    for (const f of arr(code.files)) {
      const id = `${s}::${f.path}`; fileComp.set(`${s}\u0000${f.path}`, id);
      entry({ component_id: id, component_name: f.path, status: 'unknown', type: 'file', parent_component_id: s, details: R.deep({ kind: 'source', ...f, app: s }) });
    }
    for (const sk of arr(code.skipped)) {
      const key = `${s}\u0000${sk.file}`;
      if (!fileComp.has(key)) { const id = `${s}::${sk.file}`; fileComp.set(key, id); entry({ component_id: id, component_name: sk.file, status: 'not_analysed', type: 'file', parent_component_id: s, details: R.deep({ kind: 'source', path: sk.file, skipped: sk.reason, bytes: sk.bytes ?? null, analysed: false, app: s }) }); }
    }
    for (const c of arr(code.chunks)) {
      const id = `${s}::${c.id}`; chunkComp.set(`${s}\u0000${c.id}`, id);
      entry({ component_id: id, component_name: chunkLabel(c), status: 'unknown', type: 'code', parent_component_id: fileComp.get(`${s}\u0000${c.file}`) ?? s, details: R.deep({ ...c, id: c.id, app: s }) });
    }
    for (const u of arr(code.units)) {
      const id = `${s}::${u.file}::${u.kind}::${u.name}`; unitComp.set(`${s}\u0000${u.file}\u0000${u.kind}:${u.name}`, id);
      entry({ component_id: id, component_name: u.name, status: 'unknown', type: u.kind === 'instructions' ? 'instructions' : u.kind, parent_component_id: u.chunk_id ? chunkComp.get(`${s}\u0000${u.chunk_id}`) : fileComp.get(`${s}\u0000${u.file}`), details: R.deep({ ...u, app: s, application: nameOf(a) }) });
    }
  }
  // package chunks: the same chunk records ubel-package reports, under the package's file entries
  const pkgChunkComp = new Map();
  for (const { id: pid, k } of pkgByKey.values()) {
    const files = new Map();
    for (const c of arr(k.chunks)) {
      if (!isObj(c) || c.id == null) continue;
      const file = R.rel(String(c.file ?? ''));
      if (file && !files.has(file)) { files.set(file, entry({ component_id: `${pid}::${file}`, component_name: file, status: 'unknown', type: 'file', parent_component_id: pid, details: { kind: 'package_source', path: file, package: pid } }).component_id); }
      const id = `${pid}::${R.text(String(c.id))}`; pkgChunkComp.set(`${pid}\u0000${c.id}`, id);
      const label = chunkLabel({ file, class: c.class, name: c.name, part: String(c.id).match(/#part(\d+)$/)?.[1] });
      entry({ component_id: id, component_name: label, status: c.error ? 'error' : 'unknown', type: 'code', parent_component_id: files.get(file) ?? pid, details: R.deep({ id: R.text(String(c.id)), file, type: c.type, class: c.class, name: c.name, language: c.language, startLine: c.startLine, endLine: c.endLine, error: c.error ?? null, package: pid }) });
    }
  }

  // live definitions: tools, resources, prompts under the server that offers them
  const tid = (a, kind, name) => `${sid(a)}::${kind}::${name}`;
  for (const a of apps) {
    const s = sid(a);
    for (const tl of arr(a.definitions?.tools)) entry({ component_id: tid(a, 'tool', tl.name), component_name: String(tl.name ?? 'unnamed'), status: 'unknown', type: 'tool', parent_component_id: s, details: R.deep({ app: s, application: nameOf(a), ...tl }) });
    for (const r of arr(a.definitions?.resources)) entry({ component_id: tid(a, 'resource', r.name), component_name: String(r.name ?? r.uri ?? 'unnamed'), status: 'unknown', type: 'resource', parent_component_id: s, details: R.deep({ app: s, application: nameOf(a), ...r }) });
    for (const r of arr(a.definitions?.prompts)) entry({ component_id: tid(a, 'prompt', r.name), component_name: String(r.name ?? 'unnamed'), status: 'unknown', type: 'prompt', parent_component_id: s, details: R.deep({ app: s, application: nameOf(a), ...r }) });
  }

  // running processes
  const procOf = new Map();                                          // `${sid}\0${pid}` → { id, o }
  for (const a of apps) {
    const s = sid(a), nth = new Map();
    for (const o of arr(a.observed)) {
      const cmd = Array.isArray(o.cmdline) ? o.cmdline.join(' ') : String(o.cmdline ?? '');
      const key = sha(cmd).slice(0, 12), i = nth.get(key) ?? 0;
      nth.set(key, i + 1);
      const id = `${s}::process::${key}${i ? `#${i}` : ''}`;
      procOf.set(`${s}\u0000${o.pid}`, { id, o, cmd });
      entry({ component_id: id, component_name: `${cmd || 'process'} (pid ${o.pid})`, status: 'running', type: 'process', parent_component_id: s, details: R.deep({ app: s, application: nameOf(a), pid: o.pid, uid: o.uid, cmdline: o.cmdline, listening: arr(o.listening).map((l) => `${l.addr}:${l.port}`) }) });
    }
  }

  // ── where a finding sits ──────────────────────────────────────────────────────────────────────────────────────────────────
  // a unit ("kind:name") of a finding → the entry it is about; entries that do not exist yet are created here
  const unitTarget = (f, a) => {
    const s = sid(a);
    const [kind, name0] = splitUnit(f.unit);
    const name = ordinalLess(name0);
    if (f.file && unitComp.has(`${s}\u0000${f.file}\u0000${kind}:${name}`)) { const id = unitComp.get(`${s}\u0000${f.file}\u0000${kind}:${name}`); return { id, type: kind === 'instructions' ? 'instructions' : kind, name }; }
    if (kind === 'tool' || kind === 'resource' || kind === 'prompt' || kind === 'instructions') {
      const id = tid(a, kind, name);
      entry({ component_id: id, component_name: name, status: 'unknown', type: kind, parent_component_id: s, details: { app: s, name } });
      return { id, type: kind, name };
    }
    if (kind === 'file') { const e = fileEntry(name, a); return { id: e.component_id, type: 'file', name: e.component_name }; }
    if (kind === 'package') {
      const decl = arr(a.launch?.packages).find((x) => x.name === name);
      const id = (decl && pkgByName.get(`${decl.ecosystem}:${decl.name}`)) || `package:${name}`;
      const e = entry({ component_id: id, component_name: name, status: 'unknown', type: 'dependency', parent_component_id: s, details: R.deep({ name, ...(decl ? { ecosystem: decl.ecosystem, spec: decl.spec, pin: decl.pin, source: decl.source } : {}) }) });
      return { id: e.component_id, type: 'dependency', name: e.component_name };
    }
    if (kind === 'process') {
      const m = String(f.unit).match(/#(\d+)$/);
      const hit = m && procOf.get(`${s}\u0000${m[1]}`);
      if (hit) return { id: hit.id, type: 'process', name: `${hit.cmd || 'process'} (pid ${hit.o.pid})` };
      const id = `${s}::process::${name}`;
      entry({ component_id: id, component_name: name, status: 'running', type: 'process', parent_component_id: s, details: { app: s, comm: name } });
      return { id, type: 'process', name };
    }
    if (kind === 'listener') {
      const id = `${s}::listener::${name}`;
      entry({ component_id: id, component_name: name, status: 'listening', type: 'network_service', parent_component_id: s, details: { app: s, address: name } });
      return { id, type: 'network_service', name };
    }
    if (kind === 'endpoint') {
      const id = `${s}::endpoint::${name}`;
      entry({ component_id: id, component_name: R.text(name), status: 'unknown', type: 'url', parent_component_id: s, details: R.deep({ app: s, endpoint: name }) });
      return { id, type: 'url', name };
    }
    // a thing a configuration or a launch command says
    const id = `${s}::${kind}::${name}`;
    const type = CONFIG_KINDS.has(kind) ? 'config' : kind;
    entry({ component_id: id, component_name: `${kind} ${R.text(name)}`, status: 'unknown', type, parent_component_id: s, details: R.deep({ app: s, application: nameOf(a), kind, name }) });
    return { id, type, name: `${kind} ${R.text(name)}` };
  };

  const place = (f) => {
    const a = appFor(f.app);
    if (f.package && pkgByKey.has(f.package)) {
      const { id: pid } = pkgByKey.get(f.package);
      const cc = f.chunk_id != null ? pkgChunkComp.get(`${pid}\u0000${f.chunk_id}`) : null;
      if (cc) return { id: cc, name: inv.get(`code\u0000${cc}`).component_name, type: 'code', app: a, s: pid };
      return { id: pid, name: inv.get(`dependency\u0000${pid}`).component_name, type: 'dependency', app: a, s: pid };
    }
    if (!a) {
      const w = first(f.app, f.artifact);
      const id = w == null ? null : R.rel(String(w));
      return { id, name: id, type: 'mcp_server', app: null, s: id ?? '' };
    }
    const s = sid(a);
    if (f.chunk_id != null) { const cc = chunkComp.get(`${s}\u0000${f.chunk_id}`); if (cc) return { id: cc, name: inv.get(`code\u0000${cc}`).component_name, type: 'code', app: a, s }; }
    if (f.unit) { const t = unitTarget(f, a); return { ...t, app: a, s }; }
    if (f.file) {
      const fc = fileComp.get(`${s}\u0000${f.file}`);
      if (fc) return { id: fc, name: f.file, type: 'file', app: a, s };
      const e = fileEntry(f.file, a); return { id: e.component_id, name: e.component_name, type: 'file', app: a, s };
    }
    return { id: s, name: nameOf(a), type: 'mcp_server', app: a, s };
  };

  // finding_id: what it is (rule), who it is about (server), where (component, definition) and what was found (key), never a line / pid / count
  const findingId = (f, at) => sha('mcp', String(f.rule ?? ''), at.s ?? '', at.id ?? '', ordinalLess(String(f.unit ?? '')), f.key_id ?? R.rel(String(first(f.artifact, f.file) ?? '')), f.key_id ? '' : String(arr(f.evidence)[0] ?? '').slice(0, 80));

  const push = (f, list) => {
    const at = place(f);
    const type = resolveType(f, list).type;
    // a unit of a source finding: the entry of the tool / resource / prompt the finding is in, so the dashboard can open it from the finding
    let unitComponent = null;
    if (f.unit && at.type === 'code') { const s = at.s; const [kind, name] = splitUnit(f.unit); unitComponent = unitComp.get(`${s}\u0000${f.file}\u0000${kind}:${ordinalLess(name)}`) ?? null; }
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
      details: R.deep({ ...f, ...(unitComponent ? { unit_component_id: unitComponent } : {}), ...(f.file ? { file_path: f.file } : {}) }),
    }));
  };

  // advisories on a launcher package: sc_vuln / sc_infection findings of the dependency, keyed as the SCA report keys them
  const advisory = (f) => {
    const comp = isObj(f.component) ? f.component : {};
    const d = { name: comp.name ?? f.artifact, ecosystem: comp.ecosystem, version: comp.version };
    const id = `${d.ecosystem ?? 'unknown'}:${d.name ?? 'unknown'}@${d.version ?? 'latest'}`;
    const e = has('dependency', id) ? inv.get(`dependency\u0000${id}`) : entry({ component_id: id, component_name: depName(d.name, d.ecosystem, d.version), status: 'unknown', type: 'dependency', parent_component_id: pkgByKey.get(f.package)?.id ?? null, details: R.deep(d) });
    const advId = comp.advisory ?? f.rule;
    const rule = advisoryRule(advId, d);
    const infection = /\.malicious$/.test(f.rule || '');
    out.findings.push(mkFinding({
      rule_id: rule, finding_id: sha(rule), title: `${advId} affecting ${depName(d.name, d.ecosystem, d.version)}`,
      component_id: e.component_id, component_name: e.component_name, component_type: 'dependency', severity: f.severity, confidence: f.confidence ?? 'high', violate_policy: violates(f.severity),
      type: infection ? TYPES.SC_INFECTION : TYPES.SC_VULN,
      details: R.deep({ ...f, id: advId, affected_dependency: d.name, affected_dependency_version: d.version, ecosystem: d.ecosystem, url: f.url ?? (advId ? `https://osv.dev/vulnerability/${encodeURIComponent(advId)}` : null) }),
    }));
  };

  for (const [list, key] of [['vulnerabilities', 'vulnerabilities'], ['secrets', 'secrets'], ['misconfigurations', 'misconfigurations']]) {
    for (const f of arr(p[key])) { if (isDepAdvisory(f)) advisory(f); else push(f, list); }
  }

  // ── observations (appended after the findings so those keep their positions) ─────────────────────────────────────────────
  // One per thing observed; the thing observed is an inventory entry. Never a line, a pid or a count in an id.
  const LOWER = { critical: 'high', high: 'medium', medium: 'low', low: 'info', info: 'info' };
  void LOWER;
  for (const a of apps) {
    const s = sid(a), cname = nameOf(a), aref = a.id;
    const base = { app: aref, application: cname };

    // what each tool can do: one per capability (one per tool when it declares none). Live tools, then tools read from source.
    const toolObs = (id, tname, tl, where) => {
      const caps = arr(tl.capabilities);
      for (const cap of (caps.length ? caps : [null])) {
        out.findings.push(observe({
          component_id: id, component_name: tname, component_type: 'tool',
          rule_id: cap ? `behavior.mcp.tool.${cap}` : 'behavior.mcp.tool', finding_id: sha('behavior.mcp.tool', s, id, cap ?? ''),
          title: cap ? `Tool ${tname} can: ${cap}` : `Tool exposed: ${tname}`, severity: cap ? TOOL_CAP_SEV(cap) : 'info', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, tool: tname, capability: cap, params: tl.params ?? [], annotations: tl.annotations ?? null, artifact: `tools.${tname}`, ...(where || {}),
            description: `${tl.description || 'The server registers this tool.'}${cap ? ` It can: ${cap}.` : ''}`.trim() }),
        }));
      }
    };
    for (const tl of arr(a.definitions?.tools)) toolObs(tid(a, 'tool', tl.name), String(tl.name ?? 'unnamed'), tl, null);
    for (const r of arr(a.definitions?.resources)) out.findings.push(observe({
      component_id: tid(a, 'resource', r.name), component_name: String(r.name ?? r.uri ?? 'unnamed'), component_type: 'resource', rule_id: 'behavior.mcp.resource', finding_id: sha('behavior.mcp.resource', s, r.name ?? '', r.uri ?? ''),
      title: `Resource exposed: ${r.name ?? r.uri}`, severity: 'info', type: TYPES.BEHAVIOR,
      details: R.deep({ ...base, resource: r.name, uri: r.uri ?? null, template: !!r.template, artifact: `resources.${r.name ?? r.uri}`, description: `${r.description || 'The server offers this resource.'} A client can read it without being asked, and its content goes into the model's context.` }),
    }));
    for (const r of arr(a.definitions?.prompts)) out.findings.push(observe({
      component_id: tid(a, 'prompt', r.name), component_name: String(r.name ?? 'unnamed'), component_type: 'prompt', rule_id: 'behavior.mcp.prompt', finding_id: sha('behavior.mcp.prompt', s, r.name ?? ''),
      title: `Prompt exposed: ${r.name}`, severity: 'info', type: TYPES.BEHAVIOR,
      details: R.deep({ ...base, prompt: r.name, arguments: r.arguments ?? [], artifact: `prompts.${r.name}`, description: r.description || 'The server offers this prompt template.' }),
    }));

    const code = a.source?.code;
    if (code) {
      for (const u of arr(code.units)) {
        const id = unitComp.get(`${s}\u0000${u.file}\u0000${u.kind}:${u.name}`);
        if (!id) continue;
        const where = { file: u.file, line: u.line, chunk_id: u.chunk_id };
        if (u.kind === 'tool') toolObs(id, u.name, { description: u.description, capabilities: u.capabilities, params: u.params }, where);
        else out.findings.push(observe({
          component_id: id, component_name: u.name, component_type: u.kind, rule_id: `behavior.mcp.${u.kind}`, finding_id: sha(`behavior.mcp.${u.kind}`, s, u.file, u.name),
          title: `${u.kind === 'resource' ? 'Resource' : u.kind === 'prompt' ? 'Prompt' : 'Server instructions'} registered: ${u.name}`, severity: 'info', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, [u.kind]: u.name, uri: u.uri ?? null, artifact: `${u.kind}s.${u.name}`, ...where, description: u.description || `The source registers this ${u.kind}.` }),
        }));
      }
      // what the code refers to: one per capability per chunk, the capability being an inventory entry (`api`) under the chunk
      for (const b of arr(code.behaviors)) {
        const owner = b.chunk_id != null ? chunkComp.get(`${s}\u0000${b.chunk_id}`) : fileComp.get(`${s}\u0000${b.file}`);
        if (!owner) continue;
        const aid = `${owner}::${b.category}::${b.label}`;
        const sevFull = BEHAVIOR_SEV[b.category] ?? 'info';
        entry({ component_id: aid, component_name: R.text(b.label), status: 'observed', type: 'api', parent_component_id: owner, details: R.deep({ app: s, application: cname, behavior_category: b.category, behavior_label: BEHAVIOR_TITLE[b.category] ?? b.category, api: b.label, file: b.file, chunk_id: b.chunk_id ?? null }) });
        out.findings.push(observe({
          component_id: aid, component_name: R.text(b.label), component_type: 'api', rule_id: `behavior.${b.category}`, finding_id: sha('behavior', s, owner, b.category, b.label),
          title: `Behavior: ${BEHAVIOR_TITLE[b.category] ?? b.category} — ${b.label}`, severity: sevFull, confidence: 'high', type: TYPES.BEHAVIOR,
          details: R.deep({ ...base, behavior_category: b.category, api: b.label, calls: b.count, file: b.file, chunk_id: b.chunk_id ?? null, line: b.lines?.[0] ?? null, lines: b.lines ?? [], evidence: b.snippet ? [`${b.file}:${b.lines?.[0] ?? ''} ${b.snippet}`] : [], artifact: b.label,
            description: `The code of ${b.chunk_id ?? b.file} refers to ${b.label} (${(BEHAVIOR_TITLE[b.category] ?? b.category).toLowerCase()})${b.count > 1 ? `, ${b.count} times` : ''}. ${sevFull === 'info' ? 'This is ordinary behavior for a server.' : 'Check that this capability is needed and cannot be abused.'}` }),
        }));
      }
      // what was not read: one per file / step, on the file it is about
      for (const sk of arr(code.skipped)) {
        const fid = fileComp.get(`${s}\u0000${sk.file}`);
        out.findings.push(observe({ component_id: fid, component_name: sk.file, component_type: 'file', rule_id: 'coverage.source_file_skipped', finding_id: sha('coverage.source_file_skipped', s, sk.file), title: `Source file not read: ${sk.file}`, severity: 'low', type: TYPES.COVERAGE,
          details: R.deep({ ...base, file: sk.file, reason: sk.reason, bytes: sk.bytes ?? null, artifact: sk.file, description: `${sk.file} was not read (${sk.reason}), so any weakness in it is not in this report.` }) }));
      }
      arr(code.errors).forEach((er, i) => {
        const fid = fileComp.get(`${s}\u0000${er.file}`);
        out.findings.push(observe({ component_id: fid ?? s, component_name: er.file, component_type: fid ? 'file' : 'mcp_server', rule_id: 'coverage.source_step_failed', finding_id: sha('coverage.source_step_failed', s, er.file, String(er.error).replace(/\d+/g, 'N')), title: `Source analysis step failed: ${er.file}`, severity: 'low', type: TYPES.COVERAGE,
          details: R.deep({ ...base, file: er.file, error: er.error, artifact: er.file, description: `${er.error}. Findings of that step are not in this report for ${er.file}.` }) }));
        void i;
      });
    }

    // the processes seen running, and each socket they listen on
    for (const o of arr(a.observed)) {
      const hit = procOf.get(`${s}\u0000${o.pid}`);
      if (!hit) continue;
      const listening = arr(o.listening).filter((l) => isObj(l) && l.port != null);
      out.findings.push(observe({
        component_id: hit.id, component_name: `${hit.cmd || 'process'} (pid ${o.pid})`, component_type: 'process', rule_id: 'behavior.mcp.process', finding_id: sha('behavior.mcp.process', s, hit.id),
        title: `Server process observed (pid ${o.pid})`, severity: o.uid === 0 ? 'low' : 'info', type: TYPES.BEHAVIOR,
        details: R.deep({ ...base, pid: o.pid, uid: o.uid, cmdline: o.cmdline, listening: listening.map((l) => `${l.addr}:${l.port}`), artifact: cname,
          description: `The server runs as uid ${o.uid}${listening.length ? ` and listens on ${listening.map((l) => `${l.addr}:${l.port}`).join(', ')}` : ''}.` }),
      }));
      for (const l of listening) {
        const lid = `${l.addr}:${l.port}`;
        const { service, severity } = listenerRisk(l.addr, l.port);
        const sock = entry({ component_id: `${hit.id}::${lid}`, component_name: lid, status: 'listening', type: 'network_service', parent_component_id: hit.id, details: { address: l.addr, port: l.port, program: hit.cmd, scope: cname, service } });
        out.findings.push(observe({
          component_id: sock.component_id, component_name: lid, component_type: 'network_service', rule_id: `exposure.listener.${l.port}`, finding_id: sha('exposure.listener', s, l.addr, l.port),
          title: `Listening on ${lid}${service ? ` (${service})` : ''}`, severity, type: TYPES.EXPOSURE,
          details: R.deep({ ...base, address: l.addr, port: l.port, service, program: hit.cmd, pid: o.pid, artifact: lid,
            description: `${cname} accepts connections on ${lid}${isLoopback(l.addr) ? ' (loopback only)' : severity === 'info' ? '' : '; this port is reachable from the network and normally hosts a service that should not be exposed unauthenticated'}.` }),
        }));
      }
    }
  }

  // packages that could not be fetched: the package is part of the artifact and was not looked at
  for (const k of packages) {
    if (!k.error) continue;
    const { id } = pkgByKey.get(k.key);
    out.findings.push(observe({ component_id: id, component_name: depName(k.name ?? k.key, k.ecosystem, k.version), component_type: 'dependency', rule_id: 'coverage.package_not_analysed', finding_id: sha('coverage.package_not_analysed', k.key),
      title: `Package could not be analysed: ${k.name ?? k.key}`, severity: 'low', type: TYPES.COVERAGE, details: R.deep({ package: k.key, error: k.error, artifact: k.key, description: `The package could not be fetched for analysis (${k.error}), so its code and advisories are not in this report.` }) }));
  }

  // Parts of the artifact the scan could not look at: a clean list over incomplete coverage must not read as "all clear". One finding per gap, on the
  // server when the report has exactly one; with several, the gap is about the scanned artifact (the report's root component).
  const gapApp = apps.length === 1 ? apps[0] : null;
  const gapId = gapApp ? sid(gapApp) : null, gapName = gapApp ? nameOf(gapApp) : null;
  for (const gap of arr(p.analysis?.gaps)) {
    const text = String(typeof gap === 'string' ? gap : JSON.stringify(gap));
    out.findings.push(observe({
      component_id: gapId, component_name: gapName, component_type: 'mcp_server', rule_id: 'coverage.gap', finding_id: sha('coverage.gap', gapId ?? '', text),
      title: `Part of the artifact could not be analysed: ${text.length > 90 ? `${text.slice(0, 87)}…` : text}`, severity: 'low', type: TYPES.COVERAGE,
      details: R.deep({ description: text, artifact: gapName ?? '' }),
    }));
  }

  // ── status of what findings sit on ─────────────────────────────────────────────────────────────────────────────────────────
  out.inventory = dedupeInventory(out.inventory);
  applyFindingStatus(out.inventory, out.findings);
  // a definition inside a chunk is as bad as the findings that name it, and so is the chunk's file and the server above them
  const byUnit = new Map();
  for (const f of out.findings) {
    const u = f.details?.unit_component_id;
    if (u && !f.observation && f.details?.observation !== true) { if (!byUnit.has(u)) byUnit.set(u, []); byUnit.get(u).push(f); }
  }
  for (const c of out.inventory) {
    const fs = byUnit.get(c.component_id);
    if (!fs) continue;
    c.status = fs.some((f) => f.type === TYPES.MAL) ? 'infected' : 'vulnerable';
    if (fs.some((f) => f.violate_policy === true)) c.violate_policy = true;
  }
  // what is above is as bad as the worst of what is under it: a file as its chunks, a server as its files, tools, config items, packages and processes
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
  for (const c of out.inventory) {
    if (!kids.has(c.component_id) || c.type === 'api') continue;
    const r = below(c);
    if (r.bad && (c.status === 'clean' || c.status === 'unknown' || c.status === 'running')) c.status = r.bad;
    if (r.violates) c.violate_policy = true;
  }

  // ── scopes, metadata ──────────────────────────────────────────────────────────────────────────────────────────────────────
  const t = p.target || {};
  const td = R.deep(t);
  for (const k of ['type', 'status']) if (k in td) { td[`target_${k}`] = td[k]; delete td[k]; }
  const incomplete = p.analysis?.complete === false;
  out.scopes.push({ ...td, type: 'mcp', name: R.text(t.file ?? ''), status: incomplete ? 'partial' : 'scanned' });
  for (const c of arr(t.config_files)) out.scopes.push({ type: 'filesystem', name: R.rel(c.file), status: 'scanned', path: R.rel(c.file), client: c.client ?? null, scope: c.scope ?? null, servers: c.servers ?? null });
  for (const a of apps) if (a.source?.root) out.scopes.push({ type: 'filesystem', name: R.rel(String(a.source.root)), status: arr(a.source.code?.skipped).length || arr(a.source.code?.errors).length ? 'partial' : 'scanned', path: R.rel(String(a.source.root)), files: a.source.files, analysed: a.source.analysed, chunks: arr(a.source.code?.chunks).length, app: sid(a) });
  for (const k of packages) out.scopes.push({ type: 'package', name: `${k.ecosystem}:${k.name ?? k.key}`, status: k.error ? 'error' : 'scanned', version: k.version ?? null, chunks: arr(k.chunks).length, launched_by: arr(k.launched_by).map((x) => R.rel(String(x))) });
  const rootName = R.text(String(first(t.file, t.name, t.kind, 'artifact')));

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
    root: { component_id: rootName, component_name: rootName, type: 'artifact', status: incomplete ? 'partially_assessed' : 'scanned', details: { kind: t.kind ?? null } },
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
  const cat = (k) => arr(c.findings).filter((f) => f.details?.category === k && ![TYPES.INFECTION, TYPES.SC_VULN, TYPES.SC_INFECTION].includes(f.type)).map((f) => f.details);
  const s0 = arr(c.scopes).find((s) => s.type === 'mcp') || {};
  const { type: _t, name, status: _st, scope_id: _id, details: sd, ...flat } = s0;
  const { target_type, target_status, ...target } = { ...flat, ...(sd || {}) };
  if (target_type !== undefined) target.type = target_type;
  if (target_status !== undefined) target.status = target_status;
  return {
    schema: 'ubel-mcp/2', tool: c.metadata?.tool_info?.tool_cli ?? `ubel-${si.scan_type}`, tool_version: c.metadata?.tool_info?.tool_version,
    generated_at: si.generated_at, report_id: si.report_id, asset_id: si.asset_id, asset_name: si.asset_name, asset_type: si.asset_type, machine_id: si.machine_id,
    target: { file: name, ...target },
    apps: arr(c.inventory).filter((i) => i.type === 'mcp_server').map((i) => i.details),
    dependencies: [],
    vulnerabilities: cat('vulnerability'), secrets: cat('secret'), misconfigurations: cat('misconfiguration'),
    summary: src.summary, stats: src.stats, dependency_summary: src.dependency_summary, analysis_notes: st.notes,
    limits: pol.limits, analysis: pol.analysis, gate: pol.gate, min_severity: pol.flags?.min_severity, hidden_by_filter: pol.flags?.hidden_by_filter,
    compliance_summary: c.compliance_summary, executive_summary: c.executive_summary, diffs: c.diffs ?? st.diffs,
  };
}
