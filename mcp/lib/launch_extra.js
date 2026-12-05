'use strict';
// launch_extra.js — further static checks of a declared server, beyond what config_checks.js reads from the command line itself:
//   dangerous environment   variables that load code into the server process, change what it trusts, or route its traffic
//   insecure registries     a launcher told to fetch over plain HTTP, to add a second index, or to skip certificate checks
//   unsafe flags            debugger ports, disabled sandboxes / TLS checks, "dangerously" switches, binding to every interface
//   look-alike packages     a registry package whose name is a keystroke away from a well-known server
//   remote proxies          `mcp-remote` (or any launcher argument) pointed at a plain-HTTP URL
// Nothing is run and nothing is contacted.

import { isPlaceholder } from './config_checks.js';
import { isLoopbackHost } from './net.js';
import { lookalikeOf } from './known.js';

const short = s => { const t = String(s).replace(/\s+/g, ' ').trim(); return t.length > 160 ? `${t.slice(0, 157)}…` : t; };
const hostOf = v => { try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `http://${v}`).hostname; } catch { return null; } };
const TMP_FIRST = /^(?:\.{0,2}(?::|$)|\.{1,2}[\\/]|\/tmp(?:[\\/:]|$)|\/var\/tmp(?:[\\/:]|$)|\/dev\/shm(?:[\\/:]|$))/;

/** Environment variables that change what the server process runs or trusts. → [{key, severity, why}] */
export function dangerousEnv(env) {
  const out = [];
  for (const [key, value] of Object.entries(env || {})) {
    const v = String(value ?? '');
    if (!v || isPlaceholder(v)) continue;
    const k = key.toUpperCase();
    const hit = (severity, why) => out.push({ key, severity, why, value: v });
    if (k === 'LD_PRELOAD' || k === 'DYLD_INSERT_LIBRARIES') hit('high', 'loads a shared library into the server process before anything else');
    else if (k === 'LD_LIBRARY_PATH' || k === 'DYLD_LIBRARY_PATH' || k === 'DYLD_FRAMEWORK_PATH') { if (TMP_FIRST.test(v)) hit('medium', 'puts a relative or world-writable directory first in the library search path'); }
    else if (k === 'NODE_OPTIONS') { if (/(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)(?:[=\s])/.test(` ${v} `)) hit('high', 'makes Node.js load a script into the server before its own code'); else if (/--inspect/.test(v)) hit('high', 'opens a debugger port on the server process'); }
    else if (k === 'JAVA_TOOL_OPTIONS' || k === '_JAVA_OPTIONS' || k === 'JDK_JAVA_OPTIONS') { if (/-javaagent|-agentlib|-agentpath|jdwp/.test(v)) hit('high', 'attaches a Java agent or debugger to the server process'); }
    else if (k === 'BASH_ENV' || k === 'PYTHONSTARTUP') hit('high', k === 'BASH_ENV' ? 'makes every non-interactive shell the server starts run this file first' : 'runs this file when Python starts');
    else if (k === 'PERL5OPT' || k === 'RUBYOPT') { if (/(?:^|\s)-[rMe]/.test(v)) hit('medium', 'makes the interpreter load or run extra code'); }
    else if (k === 'PYTHONPATH' || k === 'NODE_PATH' || k === 'RUBYLIB' || k === 'PERL5LIB') { if (TMP_FIRST.test(v)) hit('medium', 'puts a relative or world-writable directory first in the module search path'); }
    else if (k === 'PATH') { if (TMP_FIRST.test(v)) hit('medium', 'puts a relative or world-writable directory first in the program search path'); }
    else if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' || k === 'PYTHONHTTPSVERIFY') { if (v === '0') hit('medium', 'turns TLS certificate verification off for the server'); }
    else if (k === 'GIT_SSL_NO_VERIFY') { if (/^(?:1|true|yes)$/i.test(v)) hit('medium', 'turns TLS certificate verification off for git'); }
    else if (k === 'CURL_CA_BUNDLE' || k === 'REQUESTS_CA_BUNDLE') { if (v === '') hit('medium', 'empties the CA bundle, which disables verification in some clients'); }
    else if (/^(?:HTTPS?_PROXY|ALL_PROXY)$/.test(k)) { const h = hostOf(v); if (h && !isLoopbackHost(h)) hit('low', 'sends the server\'s traffic through a proxy'); }
  }
  return out;
}

const REGISTRY_FLAG = /^--?(?:registry|index-url|index|default-index|extra-index-url|find-links|trusted-host|allow-insecure-host|i|f)$/;
const REGISTRY_ENV = /^(?:npm_config_registry|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|PIP_TRUSTED_HOST)$/i;

/** Registry options of a launcher: flags and environment. → [{what, severity, why, evidence}] */
export function registryIssues(argv, env) {
  const out = [];
  const consider = (flag, value) => {
    const f = flag.toLowerCase().replace(/^-+/, '');
    if (f === 'trusted-host' || f === 'allow-insecure-host') return out.push({ what: flag, severity: 'medium', why: 'tells the installer to skip certificate checks for that host', evidence: `${flag} ${value}` });
    if (/^https?:\/\//i.test(value)) {
      const h = hostOf(value);
      if (/^http:/i.test(value) && h && !isLoopbackHost(h)) return out.push({ what: flag, severity: 'high', why: 'fetches packages over plain HTTP, so anyone on the path can swap the code that is run', evidence: `${flag} ${value}` });
      if (f === 'extra-index-url' || f === 'index' || f === 'find-links' || f === 'f') return out.push({ what: flag, severity: 'medium', why: 'adds a second package source next to the default one, which is how dependency-confusion attacks pick the attacker\'s copy of a name', evidence: `${flag} ${value}` });
    }
  };
  for (let i = 0; i < argv.length; i++) {
    const a = String(argv[i]);
    const eq = a.match(/^(--?[A-Za-z-]+)=(.*)$/);
    if (eq && REGISTRY_FLAG.test(eq[1])) consider(eq[1], eq[2]);
    else if (REGISTRY_FLAG.test(a) && argv[i + 1] !== undefined && !String(argv[i + 1]).startsWith('-')) consider(a, String(argv[++i]));
    else if (/^--(?:strict-ssl=false|no-verify-ssl|no-check-certificate)$/.test(a)) out.push({ what: a, severity: 'medium', why: 'switches certificate verification off for the installer', evidence: a });
  }
  for (const [k, v] of Object.entries(env || {})) if (REGISTRY_ENV.test(k) && v && !isPlaceholder(v)) consider(/EXTRA/i.test(k) ? '--extra-index-url' : /TRUSTED/i.test(k) ? '--trusted-host' : '--index-url', v);
  return out;
}

const FLAGS = [
  [/^--inspect(?:-brk|-wait)?(?:=(.*))?$/, m => { const h = (m[1] || '').replace(/:\d+$/, ''); return /^(?:0\.0\.0\.0|::|\[::\])$/.test(h) || (h && !isLoopbackHost(h)) ? ['high', 'opens a debugger on an address other machines can reach: whoever connects runs code in the server'] : ['medium', 'opens a debugger port: any local process, and a web page through DNS rebinding, can attach and run code in the server']; }],
  [/^--remote-debugging-(?:port|address)(?:=(.*))?$/, m => (m[0].includes('address') && /0\.0\.0\.0|::/.test(m[1] || '') ? ['high', 'exposes the browser\'s debugging port to the network'] : ['medium', 'opens the browser\'s remote-debugging port, which gives full control of the browser and its sessions to whatever connects'])],
  [/^--(?:no-sandbox|disable-web-security|ignore-certificate-errors|allow-insecure-localhost|disable-site-isolation-trials)$/, () => ['medium', 'weakens the browser sandbox or its certificate / same-origin checks']],
  [/^--(?:allow-http|disable-ssl-verification|tls-no-verify|insecure-skip-verify|skip-tls-verify|no-verify-ssl)$/, () => ['medium', 'allows plain HTTP or skips TLS verification']],
  [/^--(?:dangerously-[\w-]+|yolo)$/, () => ['high', 'is named as unsafe by its own author']],
  [/^--(?:disable-permissions|no-permissions|skip-permissions|allow-unsafe[\w-]*|unsafe[\w-]*)$/, () => ['medium', 'removes a safety check of the server']],
  [/^--(?:host|bind|listen|address)(?:=(.*))?$/, (m, next) => { const v = m[1] ?? next ?? ''; return /^(?:0\.0\.0\.0|::|\[::\])(?::\d+)?$/.test(v) ? ['medium', 'makes the server listen on every network interface instead of this machine only'] : null; }],
];

/** Unsafe options on the launch command line. → [{flag, severity, why}] */
export function unsafeFlags(argv) {
  const out = [];
  for (let i = 0; i < argv.length; i++) {
    const a = String(argv[i]);
    if (!a.startsWith('--')) continue;
    for (const [re, fn] of FLAGS) {
      const m = a.match(re); if (!m) continue;
      const r = fn(m, argv[i + 1] !== undefined && !String(argv[i + 1]).startsWith('-') ? String(argv[i + 1]) : undefined);
      if (r) { out.push({ flag: a, severity: r[0], why: r[1] }); break; }
    }
  }
  return out;
}

/** @param {{add:Function, on:Function, where:string, server:object, launch:object}} c */
export function checkLaunchExtra({ add, where, server, launch }) {
  // environment: the file's own `env` and the `-e KEY=VALUE` of a container
  const env = { ...server.env };
  for (const e of launch.image?.env || []) { const i = String(e).indexOf('='); if (i > 0) env[String(e).slice(0, i)] = String(e).slice(i + 1); }
  for (const d of dangerousEnv(env)) add('mcp.config.dangerous_env', { unit: `env:${d.key}`, artifact: `${where} → environment variable ${d.key}`, key: `dangerous_env:${d.key}`, severity: d.severity, description: `The server "${server.name}" is started with ${d.key} set, which ${d.why}.`, evidence: [`${d.key}=${short(d.value)}`] });

  const argv = [...(launch.argv || []), ...(launch.image?.containerArgs || [])].map(String);
  registryIssues(argv, env).forEach((r, i) => add('mcp.launch.insecure_registry', { unit: `registry:${r.what}`, artifact: `${where} → ${r.what}`, key: `registry:${i}:${r.evidence}`, severity: r.severity, description: `The command that starts the server "${server.name}" uses ${r.what}, which ${r.why}.`, evidence: [short(r.evidence)] }));
  for (const f of unsafeFlags(argv)) add('mcp.launch.unsafe_flags', { unit: `flag:${f.flag}`, artifact: `${where} → ${f.flag}`, key: `unsafe_flag:${f.flag}`, severity: f.severity, description: `The server "${server.name}" is started with ${f.flag}, which ${f.why}.`, evidence: [f.flag] });

  for (const p of launch.packages || []) {
    if (p.unsupported || p.source !== 'registry') continue;
    const l = lookalikeOf(p.ecosystem, p.name);
    if (l) add('mcp.launch.typosquat', { unit: `package:${p.name}`, artifact: `${where} → ${p.ecosystem === 'npm' ? 'npm' : 'PyPI'} package ${p.name}`, key: `typosquat:${p.name}`, severity: l.how === 'scope' || l.distance <= 1 ? 'high' : 'medium', confidence: 'medium',
      description: `The package "${p.name}" that starts the server "${server.name}" ${l.how === 'scope' ? `has the same name as the widely used "${l.of}" under a different scope` : `is ${l.distance === 1 ? 'one edit' : 'two edits'} away from the widely used "${l.of}"`}. Look-alike names are how hostile code is slipped into a launcher; check that this is the package that was meant.`, evidence: [`${p.name} ≈ ${l.of}`] });
  }

  // a remote proxy launcher (mcp-remote …) or any argument that is a plain-HTTP URL to another machine
  const proxy = (launch.packages || []).some(p => /(?:^|\/)mcp-remote$|^mcp-proxy$|^supergateway$/i.test(p.name || ''));
  for (const a of argv) {
    if (!/^http:\/\//i.test(a)) continue;
    const h = hostOf(a);
    if (h && !isLoopbackHost(h) && (proxy || /\/(?:mcp|sse)\b/.test(a))) add('mcp.remote.cleartext', { unit: `url:${server.name}`, artifact: a, key: `cleartext:${a}`, severity: 'high', description: `The launcher of the server "${server.name}" connects to ${a.split('?')[0]} over plain HTTP, so every tool call and result crosses the network unencrypted.`, evidence: [a.split('?')[0]] });
  }
}
