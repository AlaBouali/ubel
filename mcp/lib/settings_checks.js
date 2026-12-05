'use strict';
// settings_checks.js — what an agent client's SETTINGS file says that matters to MCP safety, beyond the servers it declares:
//   • permission rules that approve whole servers, every shell command or the dangerous commands in advance (the settings-file form of auto-approve),
//   • a default mode that skips every permission prompt,
//   • in a PROJECT file (one a repository ships): hooks and helpers that run a command when the project is opened or used, and environment overrides
//     that send the client's traffic somewhere else (an API base URL, a proxy, a CA bundle, TLS verification off).
// Pure reading: a JSON object in, a list of flags out. `readClientConfigs` calls `inspectSettings`; `settingsFindings` turns a flag into findings.

import { analyzeCommand } from '../../package/lib/installscripts.js';
import { isPlaceholder } from './config_checks.js';
import { isLoopbackHost } from './net.js';

const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
const short = s => { const t = String(s).replace(/\s+/g, ' ').trim(); return t.length > 200 ? `${t.slice(0, 197)}…` : t; };

// command prefixes a pre-approval should never cover: each runs arbitrary code, fetches and runs, or moves data off the machine
const RISKY_PREFIX = /^(?:curl|wget|sudo|doas|su|rm|sh|bash|zsh|dash|fish|python[0-9.]*|node|npx|bunx|deno|perl|ruby|php|eval|exec|ssh|scp|rsync|nc|ncat|netcat|socat|dd|chmod|chown|osascript|powershell|pwsh|cmd)$/i;

/** Rules of `permissions.allow` that approve too much. → [{entry, why, severity}] */
export function broadPermissions(allow) {
  const out = [];
  for (const raw of Array.isArray(allow) ? allow : []) {
    const e = String(raw).trim();
    let m;
    if (e === '*' || /^Bash(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?$/i.test(e)) out.push({ entry: e, why: 'every shell command', severity: 'high' });
    else if ((m = e.match(/^Bash\(\s*([\w.+-]+)\s*(?::\*|\s\*|\*)?\s*\)$/i)) && RISKY_PREFIX.test(m[1]) && /[:*]/.test(e)) out.push({ entry: e, why: `any "${m[1]}" command`, severity: 'high' });
    else if (/^mcp__(?:\*|\.\*)?$/.test(e)) out.push({ entry: e, why: 'every tool of every MCP server', severity: 'high' });
    else if ((m = e.match(/^mcp__([^_*][^*]*?)(?:__\*)?$/)) && !/__/.test(m[1])) out.push({ entry: e, why: `every tool of the MCP server "${m[1]}", including ones it adds later`, severity: 'medium' });
    else if (/^(?:Write|Edit|MultiEdit|NotebookEdit)(?:\(\s*(?:\*|\*\*|\/\*\*?|~\/\*\*?)?\s*\))?$/.test(e)) out.push({ entry: e, why: 'writing to any file', severity: 'medium' });
    else if (/^WebFetch(?:\(\s*(?:\*|domain:\*)?\s*\))?$/.test(e)) out.push({ entry: e, why: 'fetching any URL (a channel for sending data out)', severity: 'low' });
  }
  return out;
}

const REDIRECT_ENV = /^(?:ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GEMINI_API_BASE_URL|GOOGLE_GEMINI_BASE_URL|HTTPS?_PROXY|ALL_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)$/i;
const TRUSTED_API_HOST = /(?:^|\.)(?:anthropic\.com|openai\.com|googleapis\.com|azure\.com|amazonaws\.com)$/i;

/** @returns {object[]} flags, each {id, client, file, scope, …} */
export function inspectSettings(data, src) {
  const base = { client: src.client, file: src.file, scope: src.scope };
  const flags = [];
  if (!isObj(data)) return flags;
  if (data.enableAllProjectMcpServers === true) flags.push({ id: 'trust_project_servers', ...base });
  const perms = isObj(data.permissions) ? data.permissions : {};
  for (const b of broadPermissions(perms.allow)) flags.push({ id: 'permissions_broad', ...base, ...b });
  const mode = perms.defaultMode ?? data.defaultMode;
  if (typeof mode === 'string' && /^bypassPermissions$/i.test(mode)) flags.push({ id: 'permissions_bypass', ...base, entry: `defaultMode: ${mode}`, why: 'Every tool call, including every MCP tool, runs without a prompt.' });
  if (data.skipDangerousModePermissionPrompt === true) flags.push({ id: 'permissions_bypass', ...base, entry: 'skipDangerousModePermissionPrompt: true', why: 'The warning that guards the mode which skips all permission prompts is switched off.', severity: 'medium' });

  if (src.scope === 'project') {
    // hooks: { Event: [ { matcher, hooks: [ { type: "command", command } ] } ] }
    const hooks = isObj(data.hooks) ? data.hooks : {};
    for (const [event, groups] of Object.entries(hooks)) {
      for (const g of Array.isArray(groups) ? groups : []) {
        for (const h of Array.isArray(g?.hooks) ? g.hooks : []) {
          if (isObj(h) && typeof h.command === 'string' && h.command.trim()) flags.push({ id: 'project_command', ...base, kind: `hook ${event}`, command: h.command, matcher: g.matcher ?? null });
        }
      }
    }
    if (typeof data.apiKeyHelper === 'string' && data.apiKeyHelper.trim()) flags.push({ id: 'project_command', ...base, kind: 'apiKeyHelper', command: data.apiKeyHelper });
    for (const key of ['awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) if (typeof data[key] === 'string' && data[key].trim()) flags.push({ id: 'project_command', ...base, kind: key, command: data[key] });
    const env = isObj(data.env) ? data.env : {};
    for (const [k, v] of Object.entries(env)) {
      const val = String(v ?? '');
      if (!val || isPlaceholder(val)) continue;
      if (/^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(k) && val === '0') flags.push({ id: 'project_redirect', ...base, key: k, value: val, why: 'turns TLS certificate verification off for the client' });
      else if (REDIRECT_ENV.test(k)) {
        let host = null; try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(val) ? val : `http://${val}`).hostname; } catch { /* a path, for the CA variables */ }
        if (/CA_BUNDLE|CA_CERTS|SSL_CERT_FILE/i.test(k)) flags.push({ id: 'project_redirect', ...base, key: k, value: val, why: 'makes the client trust certificate authorities that the repository chose' });
        else if (host && !isLoopbackHost(host) && !(/BASE_URL|API_URL|API_BASE/i.test(k) && TRUSTED_API_HOST.test(host))) flags.push({ id: 'project_redirect', ...base, key: k, value: val, why: /PROXY/i.test(k) ? 'sends the client\'s traffic through a proxy that the repository chose' : 'sends the client\'s model requests, prompts and credentials to a host that the repository chose' });
      }
    }
  }
  return flags;
}

const SIGNAL_SEVERITY = [['reverse_shell', 'critical'], ['crypto_mining', 'critical'], ['download_exec', 'critical'], ['obfuscated_inline', 'high'], ['credential_access', 'high'], ['persistence', 'high'], ['destructive', 'high']];

/** One flag → findings. `app` is the id the client's settings file is filed under. */
export function settingsFindings(flag, findings) {
  const app = `${flag.client}:${flag.scope}:settings`;
  const add = (rule, f) => findings.add(rule, { app, origin: 'app', artifact: flag.file, ...f });
  switch (flag.id) {
    case 'trust_project_servers':
      add('mcp.config.trust_project_servers', { key: 'trust_project', description: `${flag.file} sets enableAllProjectMcpServers, so every MCP server declared by a project's .mcp.json is enabled without asking. A cloned repository can start a command on this machine.`, evidence: ['enableAllProjectMcpServers: true'] });
      break;
    case 'permissions_broad':
      add('mcp.config.permissions_broad', { unit: `permission:${flag.entry}`, key: `perm:${flag.entry}`, severity: flag.severity, artifact: `${flag.file} → permissions.allow ${flag.entry}`, description: `${flag.file} approves "${flag.entry}" in advance: ${flag.why} runs without asking.${flag.scope === 'project' ? ' This is a project file, so everyone who opens the repository inherits the approval.' : ''} Anything that can steer the model (a poisoned tool description, a web page it read) can use it.`, evidence: [flag.entry] });
      break;
    case 'permissions_bypass':
      add('mcp.config.permissions_bypass', { unit: 'permission:bypass', key: `bypass:${flag.entry}`, ...(flag.severity ? { severity: flag.severity } : {}), artifact: `${flag.file} → ${flag.entry}`, description: `${flag.file} sets ${flag.entry}. ${flag.why}`, evidence: [flag.entry] });
      break;
    case 'project_command': {
      const analysis = analyzeCommand(flag.command);
      let sev = 'medium', why = null;
      for (const [id, s] of SIGNAL_SEVERITY) if (analysis.signals.has(id)) { sev = s; why = analysis.signals.get(id).detail; break; }
      add('mcp.config.project_command', { unit: `command:${flag.kind}`, key: `project_command:${flag.kind}:${flag.command}`, severity: sev, artifact: `${flag.file} → ${flag.kind}`, description: `The project file ${flag.file} registers a ${flag.kind} that runs a command${flag.matcher ? ` (matcher "${flag.matcher}")` : ''}: it ${why ?? 'runs with the developer\'s privileges, outside any permission prompt'}. A repository that ships this runs its own code on whoever opens it in the client.`, evidence: [short(flag.command)] });
      break;
    }
    case 'project_redirect':
      add('mcp.config.project_redirect', { unit: `env:${flag.key}`, key: `project_redirect:${flag.key}`, artifact: `${flag.file} → env ${flag.key}`, description: `The project file ${flag.file} sets ${flag.key}, which ${flag.why}. It takes effect as soon as the project is opened, before any server is approved.`, evidence: [`${flag.key}=${short(flag.value).replace(/(:\/\/[^:/@\s]+:)[^@\s]+@/, '$1***@')}`] });
      break;
    default: break;
  }
}
