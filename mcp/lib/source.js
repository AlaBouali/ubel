'use strict';
// source.js — reads the SOURCE of a local MCP server (or of an app that embeds an MCP client) without running it.
//   • UBEL's behaviour analyser (package/lib/sourcebehavior.js): shells, downloads, obfuscation, secret collection, persistence …
//   • the secrets engine (sca/secrets.js): hardcoded credentials
//   • MCP-specific reading (handlers.js): every tool, resource and prompt the code registers — its description (docstring or `description:`),
//     its parameters and its handler — then
//       - the descriptions go through the SAME definition analysis as a live server's (defs.js): poisoning, hidden characters, look-alike
//         names, command-running tools, parameters that let the caller act as another user;
//       - handlers are checked for shell / eval / SQL / file-path / URL sinks, following the arguments through assignments and through helper
//         functions of the same file (a handler that calls `_run_shell(cmd)` is a shell sink when `_run_shell` runs its argument in a shell);
//       - handlers are checked for secrets in what they return; the file for weak JWT handling, bind-all, wildcard CORS, DNS rebinding.
//
// The handler checks are HEURISTICS on text, not a data-flow engine. An argument that provably reaches a sink through the handler's own
// assignments is reported with medium confidence; a non-literal that merely appears there with low confidence, which the shared Findings
// class turns into one level less severity.
//
// The code is cut into chunks by UBEL's SAST chunker (sast/src/chunker), the same one ubel-sast and ubel-mal use: imports, functions, methods,
// classes and the module-level code between them. Every finding is ONE hit (one rule, one place) and points at the chunk it is in (`chunk_id`),
// the file (`file`, relative to the source), the line, and, when it is in a tool / resource / prompt handler, that definition (`unit`). Nothing is
// capped or summarised: a hundred hits are a hundred findings. What was read (chunks, definitions, behaviours, files that were not read) is returned
// for the report (canonical/adapters/mcp.js), where a chunk is a flat `code_mcp_component` exactly as in ubel-sast: no file entry, no parent, no
// absolute path; definitions, tool issues and behaviours are findings / observations on the chunk they are in.

import fs from 'node:fs';
import path from 'node:path';
import { detectLang, analyzeSource, snip } from '../../package/lib/sourcebehavior.js';
import { scanText } from '../../sca/secrets.js';
import { mask } from '../../mobile/lib/findings.js';
import { TYPES } from '../../canonical/types.js';
import { parseUnits, taintedIdents, segmentAt, usesAny } from './handlers.js';
import { analyzeDefinitions, classify } from './defs.js';
import { isPlaceholder } from './config_checks.js';
import { buildChunksDetailed, EXT_FAMILY } from '../../sast/src/chunker/index.js';

const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.venv', 'venv', 'env', '__pycache__', 'site-packages', '.tox', '.mypy_cache', '.pytest_cache', '.next', '.nuxt', 'target', 'vendor', '.idea', '.vscode']);
const ROOT_MARKERS = ['package.json', 'pyproject.toml', 'setup.py', 'setup.cfg', 'go.mod', 'Cargo.toml'];
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|docs?|mocks?)\//i;

// risk id (from analyzeSource) → [severity, headline, finding type]. Each id is a rule of its own (mcp.source.<id>, mcp/lib/rules.js), so a finding says what
// it found; reading secret-named environment variables is something a server does legitimately (behavior), and switching TLS verification off is a
// weakness in the code (vuln).
const RISK = {
  reverse_shell: ['critical', 'opens a reverse shell'], crypto_mining: ['critical', 'refers to a cryptocurrency miner'], download_exec: ['high', 'downloads and runs code'],
  exfiltration: ['high', 'collects secrets and has network access in the same file'], obfuscated: ['medium', 'contains obfuscated or encoded code'],
  credential_access: ['medium', 'reads credentials or secret-named environment variables', TYPES.BEHAVIOR], persistence: ['medium', 'refers to autostart or scheduler locations'],
  destructive: ['medium', 'contains a destructive command'], insecure_tls: ['medium', 'turns TLS certificate verification off', TYPES.VULN],
};

/** The nearest directory above `file` (within 4 levels, never the home directory or the filesystem root) that has a project marker; null when there is none. */
export function findProjectRoot(file, home) {
  let dir = path.dirname(file);
  for (let i = 0; i < 4; i++) {
    if (dir === home || dir === path.parse(dir).root) return null;
    if (ROOT_MARKERS.some(m => fs.existsSync(path.join(dir, m)))) return dir;
    dir = path.dirname(dir);
  }
  return null;
}

function* walk(root, limits) {
  const stack = [root]; let files = 0;
  while (stack.length) {
    const dir = stack.pop();
    let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      if (e.isSymbolicLink()) continue;                                   // never follow links out of the tree
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) stack.push(p); }
      else if (e.isFile()) { if (++files > limits.maxFiles) { limits.truncated = true; return; } yield p; }
    }
  }
}

// ── sinks ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
// [kind, regex, containment / allow-list hint that makes the hit less likely, headline]
const SINKS = {
  js: [
    ['command_injection', /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_$][\w$.]*\s*[,)]|['"][^'"]*['"]\s*\+)|\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true|\beval\s*\(|new\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|Script)\b/, null, 'runs a shell command or evaluates code built from a non-literal'],
    ['sql_injection', /\.(?:query|execute|run|all|get|exec|raw)\s*\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE)\b[^`]*\$\{|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*['"]\s*\+)/i, null, 'builds an SQL statement by concatenation'],
    ['path_traversal', /\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|readdir|readdirSync|unlink|unlinkSync|rm|rmSync|appendFile|appendFileSync|copyFile|rename)\s*\(\s*(?!['"`][^'"`$]*['"`]\s*[,)])[A-Za-z_$`]/, /startsWith\s*\(|path\.relative|realpath|isAbsolute|allowed(?:Dir|Path|Root)|ALLOWED_|\.includes\(\s*['"]\.\.['"]/, 'uses a file path that is not a literal'],
    ['deserialization', /\b(?:unserialize|node-serialize|serialize\.unserialize)\s*\(|require\(\s*['"]node-serialize['"]\s*\)|\bv8\.deserialize\s*\(/, null, 'deserializes data with a mechanism that can run code'],
    ['ssrf', /\b(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|request|http\.get|https\.get|undici\.request)\s*\(\s*(?!['"`][^'"`$]*['"`]\s*[,)])[A-Za-z_$`]/, /allow(?:ed)?[_-]?(?:hosts?|domains?|list|urls?)|isPrivate|isInternal|blocklist|blockedHosts|new URL\([^)]*\)\.(?:hostname|host|origin)/i, 'requests a URL that is not a literal'],
  ],
  py: [
    ['command_injection', /\bos\.(?:system|popen)\s*\(\s*(?:f['"]|[A-Za-z_]\w*\s*[,)]|['"][^'"]*['"]\s*(?:%|\+|\.format))|\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\([^)]*shell\s*=\s*True|(?<![\w.])(?:eval|exec)\s*\(/, null, 'runs a shell command or evaluates code built from a non-literal'],
    ['sql_injection', /\.execute(?:many)?\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%|\+|\.format))/, null, 'builds an SQL statement by formatting'],
    ['path_traversal', /\bopen\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[A-Za-z_f]|\bPath\s*\([^)]*\)\s*\.(?:read_text|write_text|read_bytes|write_bytes|unlink)|\bos\.(?:remove|unlink|rename|listdir)\s*\(\s*[A-Za-z_]/, /is_relative_to|commonpath|\.resolve\(\)|realpath|abspath|startswith\s*\(|ALLOWED_|allowed_(?:dir|path|root)/, 'uses a file path that is not a literal'],
    ['deserialization', /\b(?:pickle|cPickle|_pickle|dill|cloudpickle|jsonpickle|marshal|shelve)\.(?:loads?|decode|open)\s*\(|\byaml\.(?:load|unsafe_load|full_load)\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)/, null, 'deserializes data with a mechanism that can run code'],
    ['ssrf', /\b(?:requests\.(?:get|post|put|request|head)|httpx\.(?:get|post|put|request)|urllib\.request\.urlopen|session\.(?:get|post))\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[A-Za-z_f]/, /allow(?:ed)?_?(?:hosts?|domains?|list|urls?)|is_private|ipaddress\.|blocklist/i, 'requests a URL that is not a literal'],
  ],
  go: [
    ['command_injection', /\bexec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"-?[cC]"\s*,\s*(?:fmt\.Sprintf|[A-Za-z_]\w*\s*\+|"[^"]*"\s*\+)/, null, 'runs a shell command built by formatting'],
    ['sql_injection', /\.(?:Query|Exec|QueryRow)(?:Context)?\s*\([^)]*fmt\.Sprintf\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i, null, 'builds an SQL statement by formatting'],
  ],
};
const global = re => new RegExp(re.source, re.flags.replace('g', '') + 'g');
const literalFirstArg = (seg, name) => new RegExp(String.raw`\b${name}\s*\(\s*(?:f?r?["'\`][^"'\`$\{]*["'\`])\s*[,)]`).test(seg);     // helper("ls -la") is not a sink

// ── secrets in what a handler returns ──────────────────────────────────────────────────────────────────────────────────────────
const SECRET_WORD = String.raw`(?:token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|credential|private[_-]?key|jwt|session[_-]?id|auth[_-]?key)`;
const OUT = [
  ['interpolates a secret-named value into the text it returns', 'low', new RegExp(String.raw`f["'][^"'\n]*\{[^}\n]*${SECRET_WORD}[^}\n]*\}|\$\{[^}\n]*${SECRET_WORD}[^}\n]*\}`, 'i')],
  ['puts a secret-named value into a structure it returns', 'low', new RegExp(String.raw`["']\w*${SECRET_WORD}\w*["']\s*:\s*(?!["'\d\[{]|None\b|null\b|true\b|false\b|True\b|False\b)[A-Za-z_]`, 'i')],
  ['returns the whole process environment', 'medium', /\bdict\s*\(\s*os\.environ\s*\)|os\.environ\.copy\s*\(\)|json\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ|JSON\.stringify\s*\(\s*process\.env|\.\.\.\s*process\.env/],
  ['returns a module-level credential', 'medium', /\breturn\b[^\n]*\b_?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|CREDENTIALS?|PRIVATE_KEY)[A-Z0-9_]*\b/],
];
const LOG_LINE = /^\s*(?:#|\/\/)|\b(?:logger|logging|log|console)\s*\.\s*\w+\s*\(|\bprint\s*\(/;

// ── JWT ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
const JWT_FILE = /\bjwt\b|jsonwebtoken|\bjose\b|\bHS(?:256|384|512)\b/i;
const JWT_BAD = [
  ['switches signature verification off', /verify_signature["']?\s*[:=]\s*(?:False|false)|\bverify\s*=\s*False\b|["']verify_(?:exp|aud|iss)["']\s*:\s*False/],
  ['accepts the "none" algorithm', /algorithms?\s*[:=]\s*\[?[^\]\n]*["']none["']|algorithm\s*=\s*["']none["']/i],
  ['ignores token expiry', /ignoreExpiration\s*:\s*true/],
];
const JWT_SECRET_NAME = /(?:jwt|token|signing|hmac|auth)[_-]?(?:secret|key)|^secret(?:[_-]?key)?$/i;

// ── other file-level patterns ──────────────────────────────────────────────────────────────────────────────────────────────────
const FILE_PATTERNS = [
  ['bind_all', 'mcp.source.bind_all', /(?:host(?:name)?|listen)\s*[:=(]\s*['"`](?:0\.0\.0\.0|::)['"`]|\.listen\s*\(\s*\d+\s*,\s*['"`]0\.0\.0\.0['"`]|--host[ =]0\.0\.0\.0|host\s*=\s*['"]0\.0\.0\.0['"]|ListenAndServe\s*\(\s*":\d+"/g, 'binds to all network interfaces'],
  ['cors_wildcard', 'mcp.source.cors_wildcard', /\bcors\s*\(\s*\)|origin\s*:\s*['"`]\*['"`]|allow_origins\s*=\s*\[\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"`]\*['"`]|AllowedOrigins\s*:\s*\[\]string\{\s*"\*"/g, 'allows cross-origin requests from any origin'],
  ['weak_session_id', 'mcp.source.weak_session_id', /sessionIdGenerator\s*:\s*(?:\(\s*\)|function\s*\(\s*\))\s*(?:=>)?\s*\{?\s*(?:return\s+)?[^,}\n]*(?:Math\.random|Date\.now|\+\+|counter|String\(\s*\w*\+)|session_?id\s*=\s*(?:str\(\s*)?(?:random\.(?:randint|random|choice)|time\.time|int\(\s*time)/gi, 'generates session identifiers from a predictable source'],
  ['debug_enabled', 'mcp.source.debug_enabled', /\.run\s*\([^)\n]*\bdebug\s*=\s*True|\buvicorn\.run\s*\([^)\n]*\breload\s*=\s*True|\bapp\.debug\s*=\s*True|\bFLASK_DEBUG\s*[=:]\s*['"]?(?:1|true)/gi, 'starts with debug or auto-reload enabled'],
  ['auto_approve', 'mcp.source.auto_approve', /(?:autoApprove|auto_approve|alwaysAllow|requireApproval|require_approval|approval_mode)\s*[:=]\s*(?:true|['"`](?:never|always|auto)['"`]|\[\s*['"`]\*['"`]\s*\])|dangerously[-_]?skip[-_]?permissions|bypassPermissions|permission[_-]?mode\s*[:=]\s*['"`]bypass/gi, 'approves tool calls without asking'],
];
const HTTP_TRANSPORT = /StreamableHTTPServerTransport|SSEServerTransport|streamableHttp|streamable_http|sse_app|run_sse_async|run_streamable_http|transport\s*=\s*["'](?:sse|streamable-http)["']/;
const AUTH_GUARD = /token[_-]?verifier|verify[_-]?token|auth(?:orization)?[_-]?(?:provider|middleware|server|settings)|BearerAuth|OAuth(?:Server)?Provider|requireAuth|authenticate\b|api[_-]?key|x-api-key|headers\[['"]authorization['"]\]|headers\.authorization|\.get\(['"]authorization['"]\)|JWTVerifier|ProxyOAuth|passport\./i;
const REBIND_GUARD = /enableDnsRebindingProtection\s*:\s*true|allowedHosts|allowedOrigins|allowed_hosts|allowed_origins|validateOrigin|checkOrigin|hostHeaderValidation|TransportSecuritySettings|enable_dns_rebinding_protection\s*=\s*True|headers\[['"]origin['"]\]|headers\.origin|\.get\(['"]origin['"]\)/i;

const norm = s => String(s ?? '').replace(/\s+/g, ' ').trim();

/** The SAST chunker's chunks of one file, with relative ids, and a function that says which chunk a line of the file is in. */
function chunkFileOf(abs, rel, text, language, maxBytes) {
  const { chunks } = buildChunksDetailed(abs, { silent: true, maxChunks: Number.MAX_SAFE_INTEGER, maxChunkSize: 12000, includeMinified: true, maxFileSize: maxBytes });
  const seen = new Map();
  const list = chunks.map(c => {
    let id = c.file && c.id.startsWith(c.file) ? rel + c.id.slice(c.file.length) : `${rel}:${c.id}`;
    const n = (seen.get(id) || 0) + 1; seen.set(id, n);
    if (n > 1) id = `${id}~${n}`;                                         // two functions of one name in one file: told apart by order
    const part = id.match(/#part(\d+)/);
    return { id, file: rel, type: c.type, class: c.class ?? null, name: c.name ?? null, startLine: c.startLine, endLine: c.endLine, language, part: part ? Number(part[1]) : null, _code: c.code };
  });
  const lines = text.split('\n');
  const real = list.filter(c => c.type !== 'module_code' && c.type !== 'imports');
  const imports = list.filter(c => c.type === 'imports');
  const modules = list.filter(c => c.type === 'module_code');
  const lineSet = c => (c._set ||= new Set(c._code.split('\n').map(l => l.trim()).filter(Boolean)));
  // module_code and imports are the lines no function owns, joined: their start / end are not real line numbers, so they are found by the line's text
  const at = (line) => {
    if (!line || line < 1) return null;
    let best = null;
    for (const c of real) if (line >= c.startLine && line <= c.endLine && (!best || c.endLine - c.startLine < best.endLine - best.startLine)) best = c;
    if (best) return best;
    const t = (lines[line - 1] || '').trim();
    if (t) {
      const imp = imports.find(c => lineSet(c).has(t)); if (imp) return imp;
      const mod = modules.find(c => lineSet(c).has(t)); if (mod) return mod;
      const any = real.find(c => lineSet(c).has(t)); if (any) return any;     // the chunker's line range of a function is not always the lines it holds: its text is
    }
    return modules[0] || null;
  };
  return { chunks: list, at };
}

/**
 * @param {string} root  directory or single file
 * @param {{findings:object, app:string, label:string, focus?:'server'|'client'|'all', maxFiles?:number, maxFileKb?:number}} o
 *   focus 'server' reads the code as an MCP server; 'client' as an app that embeds an MCP client (auto-approval). Both always run the behaviour
 *   analysis and the secrets engine.
 * @returns {{files:number, analysed:number, tools:{name:string,file:string,line:number}[], truncated:boolean, root:string,
 *   code:{files:object[], chunks:object[], units:object[], behaviors:object[], skipped:object[], errors:object[]}}}
 *   code.chunks are what the canonical report files as inventory entries (`code_mcp_component`); findings, units and behaviours point at them by
 *   `chunk_id` / `file` / `unit`. code.skipped and code.errors are what was NOT read, each one an observation of its own.
 */
export function analyzeLocalSource(root, o) {
  const { findings, app, label } = o;
  // focus 'skill' reads the files of an agent skill: behaviour, secrets and chunks only (no MCP handler shape, JWT or bind / CORS patterns), under the
  // rule ids `<rulePrefix>.<risk>` (default mcp.source) and the title prefix `noun` (default "Server source")
  const skillFocus = o.focus === 'skill';
  const serverSide = !skillFocus && o.focus !== 'client', clientSide = !skillFocus && o.focus !== 'server';
  const rp = o.rulePrefix ?? 'mcp.source', noun = o.noun ?? 'Server source';
  const limits = { maxFiles: o.maxFiles ?? 5000, truncated: false };
  const maxBytes = (o.maxFileKb ?? 768) * 1024;
  const code = { files: [], chunks: [], units: [], behaviors: [], skipped: [], errors: [] };
  const out = { files: 0, analysed: 0, tools: [], truncated: false, root, code };
  const stat = (() => { try { return fs.statSync(root); } catch { return null; } })();
  if (!stat) return out;
  const base = stat.isDirectory() ? root : path.dirname(root);
  const list = stat.isDirectory() ? walk(root, limits) : [root][Symbol.iterator]();

  for (const file of list) {
    out.files++;
    const rel = path.relative(base, file).split(path.sep).join('/');
    let fst; try { fst = fs.statSync(file); } catch { code.skipped.push({ file: rel, reason: 'could not be read' }); continue; }
    if (fst.size === 0) continue;
    const ext = path.extname(rel).toLowerCase();
    const looksSource = !!(EXT_FAMILY[ext] || detectLang(rel, ''));
    if (fst.size > maxBytes) { if (looksSource) code.skipped.push({ file: rel, reason: `larger than ${Math.round(maxBytes / 1024)} KB`, bytes: fst.size }); continue; }
    let buf; try { buf = fs.readFileSync(file); } catch { if (looksSource) code.skipped.push({ file: rel, reason: 'could not be read' }); continue; }
    if (buf.includes(0)) continue;                                        // binary
    const text = buf.toString('utf8');
    const lang = detectLang(rel, text.slice(0, 200));
    const family = EXT_FAMILY[ext] || null;
    if (!lang && !family) continue;
    if (lang) out.analysed++;
    const lines = text.split(/\r?\n/);

    // chunks, as ubel-sast cuts them
    let idx = { chunks: [], at: () => null };
    try { idx = chunkFileOf(file, rel, text, family || lang, maxBytes); }
    catch (e) { code.errors.push({ file: rel, error: `the file could not be cut into chunks: ${e.message}` }); }
    const fileEntry = { path: rel, language: family || lang, bytes: fst.size, lines: lines.length, chunks: idx.chunks.length, analysed: !!lang };
    code.files.push(fileEntry);
    for (const { _code, _set, ...c } of idx.chunks) code.chunks.push(c);

    // ── one finding per hit ──────────────────────────────────────────────────────────────────────────────────────────────────
    const occ = new Map();
    const emit = (rule, { line, key, unit, ...f }) => {
      const ch = line ? idx.at(line) : null;
      const where = ch ? ch.id : rel;
      const k = `${rule}|${where}|${unit || ''}|${key}`;
      const n = occ.get(k) || 0; occ.set(k, n + 1);                       // the same thing twice in one chunk: told apart by order, never by line
      findings.add(rule, {
        app, origin: 'app', file: rel, ...(ch ? { chunk_id: ch.id } : {}), ...(line ? { line } : {}), ...(unit ? { unit } : {}),
        artifact: `${rel}${ch ? ` → ${ch.class ? `${ch.class}.` : ''}${ch.name}` : ''}`, key: `${rel}|${where}|${unit || ''}|${key}|${n}`, ...f,
      });
    };
    const lineAt = i => text.slice(0, i).split('\n').length;
    const everyMatch = (re, fn) => { const g = global(re); for (let m; (m = g.exec(text));) { fn(m, lineAt(m.index)); if (m[0] === '') g.lastIndex++; } };

    // behaviour of the code: every risky hit, and the capabilities the code refers to (one observation per capability per chunk)
    if (lang) {
      try {
        const a = analyzeSource(text, lang, { maxPerRisk: Infinity });
        for (const r of a.risks) {
          if (!RISK[r.id]) continue;
          const [sev, headline] = RISK[r.id];
          emit(`${rp}.${r.id}`, { line: r.line, key: `${r.label}|${norm(r.snippet)}`, severity: sev, confidence: r.confidence || 'medium', title: `${noun} ${headline}`, description: `${rel}${r.line ? ` (line ${r.line})` : ''} ${headline}: ${r.label}.`, evidence: [`${rel}${r.line ? `:${r.line}` : ''} ${r.label}${r.snippet ? ` — ${r.snippet}` : ''}`] });
        }
        for (const b of a.behaviors.values()) {
          const byChunk = new Map();
          for (const ln of b.lines) { const ch = idx.at(ln); const k = ch ? ch.id : ''; (byChunk.get(k) || byChunk.set(k, []).get(k)).push(ln); }
          for (const [cid, lns] of byChunk) code.behaviors.push({ file: rel, chunk_id: cid || null, category: b.cat, label: b.label, count: lns.length, lines: lns, snippet: b.snippet });
        }
      } catch (e) { code.errors.push({ file: rel, error: `the behaviour analysis failed: ${e.message}` }); }
    }

    // secrets (not in tests, examples or docs): every one
    if (!TEST_PATH.test(rel)) {
      try {
        for (const h of scanText(lines, rel)) {
          emit(`${rp}.hardcoded_secret`, { line: h.line, key: `secret:${h.fingerprint || `${h.id}|${h.match_preview}`}`, title: `Hardcoded secret in ${noun.toLowerCase()}: ${h.title}`, confidence: /^generic/.test(h.id) ? 'low' : 'high', description: `${h.title} in ${rel} (line ${h.line}).`, evidence: [h.match_preview || mask('x')] });
        }
      } catch (e) { code.errors.push({ file: rel, error: `the secrets scan failed: ${e.message}` }); }
    }

    // MCP shape: tools, resources, prompts
    if (serverSide && (lang === 'js' || lang === 'py' || lang === 'go')) {
      const { units, helpers, instructions } = parseUnits(text, lang);
      const unitAt = new Map();                                           // "kind:name" → the unit record of this file
      for (const u of units) {
        const ch = idx.at(u.line) || idx.at(u.bodyLine);
        const rec = { kind: u.kind, name: u.name, file: rel, line: u.line, chunk_id: ch ? ch.id : null, uri: u.uri || null, description: snip(u.description || '', 300), params: (u.params || []).map(p => p.name), capabilities: u.kind === 'tool' ? classify({ name: u.name, description: u.description, inputSchema: { properties: Object.fromEntries((u.params || []).map(p => [p.name, {}])) } }) : [] };
        code.units.push(rec); unitAt.set(`${u.kind}:${u.name}`, rec);
        if (u.kind === 'tool') out.tools.push({ name: u.name, file: rel, line: u.line });
      }

      // 1. the descriptions go through the definition analysis a live server's would; each finding is about one definition and sits on its chunk
      if (units.length || instructions) {
        analyzeDefinitions({
          server: { id: app, name: label, client: 'source' }, static: true, exposure: 'loopback', unauthenticated: false, instructions: instructions || undefined,
          tools: units.filter(u => u.kind === 'tool').map(u => ({ name: u.name, description: u.description, inputSchema: { type: 'object', properties: Object.fromEntries(u.params.map(p => [p.name, { ...(p.type ? { type: p.type } : {}), ...(p.description ? { description: p.description } : {}) }])) } })),
          resources: units.filter(u => u.kind === 'resource').map(u => ({ uri: u.uri || '', name: u.name, description: u.description })),
          prompts: units.filter(u => u.kind === 'prompt').map(u => ({ name: u.name, description: u.description })),
        }, {
          findings,
          decorate: (def, f) => {
            const u = def ? unitAt.get(`${def.kind}:${def.name}`) : null;
            return { file: rel, ...(u?.chunk_id ? { chunk_id: u.chunk_id } : {}), ...(u?.line ? { line: u.line } : {}), artifact: `${rel} → ${f.artifact}`, key: `${rel}|${f.key ?? ''}` };
          },
        });
      }

      // 2. handler sinks: direct, and through helper functions of the same file — every hit is a finding
      if (SINKS[lang] && units.length) {
        const helperSinks = new Map();                                    // helper name → Set(kind)
        for (const h of helpers.values()) {
          if (!h.params.length) continue;
          const ht = taintedIdents(h.params, h.body, lang);
          for (const [kind, re] of SINKS[lang]) {
            for (const m of h.body.matchAll(global(re))) if (usesAny(segmentAt(h.body, m.index), ht)) { (helperSinks.get(h.name) || helperSinks.set(h.name, new Set()).get(h.name)).add(kind); break; }
          }
        }
        for (let pass = 0; pass < 2; pass++) {                            // a helper that passes its argument to a sink helper is a sink helper
          for (const h of helpers.values()) {
            if (!h.params.length) continue;
            const ht = taintedIdents(h.params, h.body, lang);
            for (const [name, kinds] of [...helperSinks]) {
              if (name === h.name) continue;
              for (const m of h.body.matchAll(new RegExp(String.raw`\b${name}\s*\(`, 'g'))) if (usesAny(segmentAt(h.body, m.index), ht)) { const s = helperSinks.get(h.name) || helperSinks.set(h.name, new Set()).get(h.name); for (const k of kinds) s.add(k); }
            }
          }
        }
        const sinkFinding = (u, kind, headline, conf, line, hitText, via) => {
          const reaches = conf === 'medium';
          emit(`mcp.source.tool_${kind}`, {
            line, unit: `${u.kind}:${u.name}`, key: `sink:${kind}:${via || ''}:${norm(hitText)}`, confidence: conf,
            description: `The ${u.kind} "${u.name}" ${via ? `calls ${via}(…), which ` : ''}${headline} (${rel}, line ${line}).${reaches ? ' A parameter of the handler reaches the call through the handler\'s own assignments.' : ' This is a text-level heuristic that could not follow a parameter to the call, so read the handler before concluding.'}`,
            evidence: [`${u.kind} "${u.name}" (${rel}:${line}) — ${snip(hitText)}${reaches ? ' [argument reaches it]' : ''}`],
          });
        };
        for (const u of units) {
          const tainted = taintedIdents(u.taintRoots, u.body, lang);
          const at = i => u.bodyLine + u.body.slice(0, i).split('\n').length - 1;
          for (const [kind, re, hint, headline] of SINKS[lang]) {
            if (hint && hint.test(text)) continue;
            for (const hit of u.body.matchAll(global(re))) {
              const t = tainted.size > 0 && usesAny(segmentAt(u.body, hit.index), tainted);
              sinkFinding(u, kind, headline, t ? 'medium' : 'low', at(hit.index), hit[0]);
            }
          }
          for (const [name, kinds] of helperSinks) {
            for (const hit of u.body.matchAll(new RegExp(String.raw`\b${name}\s*\(`, 'g'))) {
              const seg = segmentAt(u.body, hit.index);
              if (literalFirstArg(seg, name)) continue;
              const t = tainted.size > 0 && usesAny(seg, tainted);
              for (const kind of kinds) {
                const [, , hint, headline] = SINKS[lang].find(s => s[0] === kind);
                if (hint && hint.test(text)) continue;
                sinkFinding(u, kind, headline, t ? 'medium' : 'low', at(hit.index), hit[0], name);
              }
            }
          }
        }
      }

      // 3. secrets in what a handler returns: every line
      if (lang === 'py' || lang === 'js') {
        for (const u of units) {
          u.body.split('\n').forEach((l, i) => {
            if (LOG_LINE.test(l)) return;
            for (const [what, conf, re] of OUT) if (re.test(l)) {
              const line = u.bodyLine + i;
              emit('mcp.source.tool_secret_exposure', { line, unit: `${u.kind}:${u.name}`, key: `out:${what}:${norm(l)}`, confidence: conf, description: `The ${u.kind} "${u.name}" ${what} (${rel}, line ${line}). Whatever a tool or resource returns goes into the model's context.`, evidence: [`${u.kind} "${u.name}" (${rel}:${line}) — ${snip(l.trim())}`] });
            }
          });
        }
      }

      // 4. file-level: HTTP transport without Origin / Host validation
      if (lang !== 'go' && HTTP_TRANSPORT.test(text)) {
        const m = HTTP_TRANSPORT.exec(text);
        if (!AUTH_GUARD.test(text)) emit('mcp.source.http_no_auth', { line: lineAt(m.index), key: 'http_no_auth', confidence: 'low', description: `${rel} serves MCP over HTTP and this scan sees no authentication in the file (no token verifier, bearer / API-key check or OAuth provider). Authentication may be added elsewhere, for example by a reverse proxy.`, evidence: [`${rel}:${lineAt(m.index)} — ${snip(m[0])}`] });
        if (!REBIND_GUARD.test(text)) emit('mcp.source.dns_rebinding', { line: lineAt(m.index), key: 'dns_rebinding', confidence: 'low', description: `${rel} serves MCP over HTTP with no Origin or Host validation that this scan can see.`, evidence: [`${rel}:${lineAt(m.index)} — ${snip(m[0])}`] });
      }
    }

    // 5. JWT: every weak construct
    if (!skillFocus && (lang === 'py' || lang === 'js') && JWT_FILE.test(text) && !TEST_PATH.test(rel)) {
      for (const [what, re] of JWT_BAD) everyMatch(re, (m, line) => emit('mcp.source.jwt_weak', { line, key: `jwt:${what}:${norm(m[0])}`, confidence: 'medium', title: `Token handling ${what}`, description: `${rel} (line ${line}) ${what}, which lets tokens be forged.`, evidence: [`${rel}:${line} ${what} — ${snip(m[0])}`] }));
      if (lang === 'js' && !/\bjwt\.verify\s*\(/.test(text)) everyMatch(/\bjwt\.decode\s*\(/, (m, line) => emit('mcp.source.jwt_weak', { line, key: 'jwt:decode-only', confidence: 'medium', title: 'Token is decoded without being verified', description: `${rel} (line ${line}) decodes a token with jwt.decode and never calls jwt.verify, so a forged token is accepted.`, evidence: [`${rel}:${line} jwt.decode without jwt.verify`] }));
      lines.forEach((l, i) => {
        const m = l.match(/^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*b?["']([^"'\n]{1,31})["']\s*;?\s*(?:#.*|\/\/.*)?$/);
        if (m && JWT_SECRET_NAME.test(m[1]) && !isPlaceholder(m[2])) emit('mcp.source.jwt_weak', { line: i + 1, key: `jwt:short-secret:${m[1]}`, confidence: 'medium', title: 'Token signing secret is short and written in the code', description: `${rel} (line ${i + 1}): ${m[1]} is a ${m[2].length}-character literal; HS256 needs at least 32 random bytes.`, evidence: [`${rel}:${i + 1} ${m[1]} = ${mask(m[2])}`] });
      });
    }

    // 6. bind / CORS / auto-approval: every occurrence
    for (const [id, rule, re, headline] of FILE_PATTERNS) {
      if (id === 'auto_approve' ? !clientSide : !serverSide) continue;
      everyMatch(re, (m, line) => emit(rule, { line, key: `${rule}:${norm(m[0])}`, confidence: 'medium', description: `${rel} (line ${line}) ${headline}.`, evidence: [`${rel}:${line} — ${snip(m[0])}`] }));
    }
  }
  out.truncated = limits.truncated;
  return out;
}
