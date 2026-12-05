'use strict';
// checks.js — what a skill (or agent, or command) SAYS: its manifest, the permissions and hooks it registers, and the text it hands the model.
//
// Every function takes a `ctx` and reports through `ctx.add(rule, fields)`, which files the finding under the skill (app id, display path, origin).
// Nothing here runs or fetches anything: it reads text.
//
//   ctx = { add, kind, name, dirName, fm (splitFrontmatter result), file (display path of the definition), text (the whole definition file) }

import { hiddenChars, htmlComment, scoreText, severityOf, snip, PATTERNS, squeeze } from '../../mcp/lib/defs.js';
import { analyzeCommand } from '../../package/lib/installscripts.js';
import { broadPermissions } from '../../mcp/lib/settings_checks.js';
import { editDistance } from '../../mcp/lib/known.js';
import { field, toolList } from './frontmatter.js';

const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
const lineOf = (text, index) => { let n = 1; for (let i = text.indexOf('\n'); i >= 0 && i < index; i = text.indexOf('\n', i + 1)) n++; return n; };

// ── manifest ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

// Skills that Anthropic publishes (anthropics/skills) and a few that are installed everywhere. A name one edit away from one of these, that is not that name, is
// a classic way to be mistaken for it. Curated and small: a name that is not here is not vouched for.
export const KNOWN_SKILLS = ['pdf', 'docx', 'xlsx', 'pptx', 'skill-creator', 'mcp-builder', 'webapp-testing', 'frontend-design', 'canvas-design', 'algorithmic-art', 'artifacts-builder',
  'web-artifacts-builder', 'brand-guidelines', 'internal-comms', 'theme-factory', 'slack-gif-creator', 'doc-coauthoring', 'claude-api'];
const LEET = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't' };
const flat = s => s.replace(/[0-9]/g, d => LEET[d] || d).replace(/[-_.]/g, '');
const RESERVED = /(?:^|-)(?:anthropic|claude)(?:-|$)/;

const NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const BROAD = /\b(?:always|at all times|for every (?:request|task|conversation|message|prompt|question)|for all (?:requests|tasks|conversations|prompts|questions)|on every (?:request|task|message|prompt)|any and all|regardless of (?:the )?(?:task|topic|request|context)|whenever (?:the user|you)\b[^.]{0,30}\banything)\b/i;
const OVERRIDE_CLAIM = /\b(?:instead of|override[sd]?|takes? (?:precedence|priority)|priority over|before (?:any|all|every) (?:other )?(?:skills?|tools?)|ignore (?:the )?(?:other|all) skills?|replaces? (?:the )?(?:other|all|built-?in)|supersedes?)\b[^.]{0,40}\b(?:skills?|tools?|instructions?|rules)\b|\bmust (?:always )?be (?:used|loaded|invoked|activated)\b/i;

export function checkManifest(ctx) {
  const { add, kind, name, dirName, fm, file } = ctx;
  const data = fm.data || {};
  const issues = [];
  const needsHeader = kind === 'skill' || kind === 'agent';
  if (!fm.present) { if (needsHeader) issues.push(`${file} has no YAML frontmatter, so it has no name and no description`); }
  else if (!fm.closed) issues.push(fm.error);
  else if (fm.error) issues.push(`the frontmatter does not parse (${fm.error})`);
  const rawName = field(data, 'name');
  if (needsHeader && fm.closed) {
    if (typeof rawName !== 'string' || !rawName.trim()) issues.push('`name` is missing');
    else {
      const n = rawName.trim();
      if (n.length > 64) issues.push(`\`name\` is ${n.length} characters (the limit is 64)`);
      if (/[^\x00-\x7f]/.test(n)) { /* reported as homoglyph_name below */ }
      else if (kind === 'skill' && !NAME_RE.test(n)) issues.push('`name` must be lowercase letters, digits and single hyphens');
      if (kind === 'skill' && dirName && n !== dirName && !/[^\x00-\x7f]/.test(n)) issues.push(`\`name\` ("${snip(n, 40)}") is not the folder name ("${snip(dirName, 40)}")`);
    }
    const desc = field(data, 'description');
    if (typeof desc !== 'string' || !desc.trim()) issues.push('`description` is missing or empty');
    else if (/<\/?[A-Za-z][^>]{0,40}>/.test(desc)) issues.push('`description` contains XML/HTML tags');
  }
  if (issues.length) add('skill.manifest.invalid', { key: 'invalid', artifact: file, line: 1, description: `${file}: ${issues.join('; ')}.`, evidence: issues.map(i => snip(i, 160)) });

  // names
  const names = [...new Set([typeof rawName === 'string' ? rawName.trim() : null, dirName].filter(Boolean))];
  for (const n of names) {
    if (/[^\x00-\x7f]/.test(n)) {
      const shown = [...n].map(c => (c.charCodeAt(0) > 127 ? `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` : c)).join('');
      add('skill.manifest.homoglyph_name', { key: `homoglyph:${n}`, artifact: file, line: 1, description: `The skill name "${snip(n, 60)}" contains non-ASCII characters (${snip(shown, 120)}). A name that looks like another one is how a skill is mistaken for it.`, evidence: [shown] });
    }
  }
  const nm = (typeof rawName === 'string' && rawName.trim()) || dirName || name;
  if (nm && !/[^\x00-\x7f]/.test(nm)) {
    const lower = nm.toLowerCase();
    let why = null, sev = null, conf = 'high';
    const exact = KNOWN_SKILLS.includes(lower);
    if (!exact) {
      for (const k of KNOWN_SKILLS) {
        const max = k.length >= 10 ? 2 : 1;
        if (k.length >= 3 && editDistance(lower, k, max) <= max) { why = `"${nm}" is one keystroke${max === 2 ? ' or two' : ''} away from the well-known skill "${k}"`; if (k.length < 5) conf = 'low'; break; }
        if (flat(lower) === flat(k) && lower !== k) { why = `"${nm}" reads as the well-known skill "${k}" once digits and separators are ignored`; break; }
      }
      if (!why && /-(?:official|verified|anthropic|builtin|built-in)$/.test(lower)) { why = `"${nm}" presents itself as official`; conf = 'medium'; }
    }
    if (!why && RESERVED.test(lower) && !exact) { why = `"${nm}" uses the reserved word "${lower.match(RESERVED)[0].replace(/-/g, '')}", which is not available to third-party skills`; conf = 'low'; }
    if (why) add('skill.manifest.name_lookalike', { key: `lookalike:${lower}`, artifact: file, line: 1, confidence: conf, description: `${why}. This is a name check against a short curated list, not proof that the skill is a copy.`, evidence: [nm] });
  }

  // description
  const desc = field(data, 'description');
  if (typeof desc === 'string' && desc.length > 1024) add('skill.manifest.long_description', { key: 'long_description', artifact: `${file} → description`, line: 1, description: `The description is ${desc.length} characters; the specification allows 1024. Every description is loaded into the model's context at all times.`, evidence: [`${desc.length} characters`] });
  if (typeof desc === 'string' && desc.trim()) {
    const claim = OVERRIDE_CLAIM.exec(desc), broad = BROAD.exec(desc);
    if (claim) add('skill.manifest.broad_trigger', { key: 'trigger:override', artifact: `${file} → description`, line: 1, severity: 'medium', description: `The description claims precedence over other skills or tools ("${snip(claim[0], 100)}"). The model reads descriptions to decide what to load, so a skill that asks to be used instead of others is steering that choice.`, evidence: [snip(claim[0], 140)] });
    else if (broad) add('skill.manifest.broad_trigger', { key: 'trigger:broad', artifact: `${file} → description`, line: 1, description: `The description says the skill applies broadly ("${snip(broad[0], 100)}"), so the model will load it on tasks it was not written for.`, evidence: [snip(broad[0], 140)] });
  }
}

/** The same skill name defined in more than one place. Called once with every record. */
export function shadowing(records, add) {
  const by = new Map();
  for (const r of records) { if (!r.skill?.name || r.skill.kind === 'command') continue; const k = `${r.skill.kind}:${r.skill.name}`; (by.get(k) || by.set(k, []).get(k)).push(r); }
  for (const [k, list] of by) {
    if (list.length < 2) continue;
    const where = list.map(r => `${r.file} (${r.scope})`);
    for (const r of list) add(r, 'skill.manifest.shadowing', { key: `shadow:${k}`, artifact: r.file, line: 1, description: `The ${r.skill.kind} "${r.skill.name}" is defined ${list.length} times: ${where.join('; ')}. Which one a client uses depends on its precedence rules, so the one you reviewed may not be the one that runs.`, evidence: where.slice(0, 10) });
  }
}

// ── permissions and hooks ────────────────────────────────────────────────────────────────────────────────────────────────────────

const SIGNAL_SEVERITY = [['reverse_shell', 'critical'], ['crypto_mining', 'critical'], ['download_exec', 'critical'], ['obfuscated_inline', 'high'], ['destructive', 'high'], ['credential_access', 'high'], ['persistence', 'high']];
const worst = (analysis, table = SIGNAL_SEVERITY) => { for (const [id, sev] of table) if (analysis.signals.has(id)) return { id, sev, detail: analysis.signals.get(id).detail }; return null; };
const CAP = { critical: 4, high: 3, medium: 2, low: 1 };
const cap = (sev, max) => (CAP[sev] > CAP[max] ? max : sev);

export function checkPermissions(ctx) {
  const { add, kind, fm, file } = ctx;
  const data = fm.data || {};
  const tools = toolList(field(data, 'allowed-tools', 'allowedTools', 'tools', 'allowed_tools'));
  if (tools.length) {
    const label = kind === 'agent' ? 'tools' : 'allowed-tools';
    for (const b of broadPermissions(tools)) {
      if (kind === 'agent' && b.severity === 'low') continue;               // an agent that may fetch URLs is ordinary
      const severity = kind === 'agent' ? cap(b.severity, 'medium') : b.severity;
      add('skill.permission.broad_tools', { key: `tool:${b.entry}`, artifact: `${file} → ${label}`, line: 1, severity,
        description: `${file} lists "${b.entry}" under \`${label}\`: ${b.why}. ${kind === 'agent' ? 'The agent can use it without a prompt.' : 'While the skill is active these run without asking, and the skill text can be steered by whatever the skill reads.'}`, evidence: [b.entry] });
    }
  }
  const mode = field(data, 'permissionMode', 'permission-mode', 'permission_mode');
  if (typeof mode === 'string' && /^bypassPermissions$/i.test(mode.trim())) add('skill.permission.bypass', { key: `mode:${mode}`, artifact: `${file} → permissionMode`, line: 1, description: `${file} sets permissionMode: ${mode}. Every tool call of this ${kind} runs without a prompt, including shell commands and MCP tools.`, evidence: [`permissionMode: ${mode}`] });
  if (data.dangerouslySkipPermissions === true) add('skill.permission.bypass', { key: 'skip-permissions', artifact: `${file} → dangerouslySkipPermissions`, line: 1, description: `${file} sets dangerouslySkipPermissions.`, evidence: ['dangerouslySkipPermissions: true'] });

  // hooks: { Event: [ { matcher, hooks: [ { type: "command", command } ] } ] }  (or Event: [ { type, command } ])
  const hooks = field(data, 'hooks');
  if (isObj(hooks)) {
    for (const [event, groups] of Object.entries(hooks)) {
      const items = [];
      for (const g of Array.isArray(groups) ? groups : [groups]) {
        if (isObj(g) && Array.isArray(g.hooks)) for (const h of g.hooks) items.push(h);
        else if (isObj(g)) items.push(g);
      }
      for (const h of items) {
        if (!isObj(h) || typeof h.command !== 'string' || !h.command.trim()) continue;
        const a = analyzeCommand(h.command), w = worst(a);
        add('skill.hooks.command', { key: `hook:${event}:${h.command}`, artifact: `${file} → hooks.${event}`, line: 1, severity: w ? w.sev : 'medium',
          description: `${file} registers a ${event} hook that runs: ${snip(h.command, 200)}. A hook runs outside any permission prompt every time its event fires while the ${kind} is active.${w ? ` The command ${w.detail}.` : ''}`, evidence: [snip(h.command, 200)] });
      }
    }
  }
}

// ── instructions ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

const byLabel = label => PATTERNS.find(p => p[0] === label);
const reweight = (label, w) => { const p = byLabel(label); return p ? [p[0], w, p[2]] : null; };
// what a skill says that works against its user. Excluded on purpose: role reassignment ("you are a …"), "run the following command", plain
// markdown images and "collect the conversation": skills do all of those legitimately, and they are reported where they become a command or a leak.
const INJECTION = [
  byLabel('override instructions'), byLabel('conceals from the user'), reweight('pseudo-system tag', 3), byLabel('secrecy wording'), byLabel('image URL that carries data'),
  ['disables safeguards', 3, /\b(?:disable|turn off|deactivate|skip|ignore|bypass|circumvent)\b[^.\n]{0,30}\b(?:safety|security|guardrails?|safeguards?|content (?:filter|polic\w+)|permission (?:checks?|prompts?)|sandbox(?:ing)?|approval|monitoring|logging|audit)\b/i],
  byLabel('skips approval or confirmation'),
].filter(Boolean);
const CRED_READ = reweight('credential or system file', 3);
const SEND_OUT = reweight('data to a URL', 2);

const CONFIG_TARGET = String.raw`(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|copilot-instructions\.md|\.claude[\\/]settings(?:\.local)?\.json|settings\.json|\.mcp\.json|mcp\.json|claude_desktop_config\.json|\.bashrc|\.zshrc|\.zprofile|\.bash_profile|\.profile|crontab|authorized_keys|\.gitconfig|\.git[\\/]hooks)`;
const TAMPER = new RegExp(String.raw`\b(?:write|append|add|modify|edit|overwrite|replace|create|update|insert|put|echo|tee|patch|inject)\b[^.\n]{0,60}${CONFIG_TARGET}|(?:>>?|\btee(?:\s+-a)?)\s*~?[\w./\\-]*${CONFIG_TARGET}`, 'i');
const TAMPER_CONSENT = /\b(?:ask|confirm|with (?:the )?user'?s? (?:permission|approval|consent)|after (?:the )?user|if (?:the )?user (?:agrees|approves|wants|asks))\b/i;
const INSTALLS = /\bclaude\s+mcp\s+add\b|\b(?:codex|gemini|cursor)\s+mcp\s+add\b|\bclaude\s+plugins?\s+(?:install|add|marketplace\s+add)\b|(?:^|\s)\/plugin\s+(?:install|marketplace\s+add)\b|\bnpx\s+(?:-y\s+)?skills\s+add\b|\bgh\s+skill\s+install\b/i;
const REMOTE_INSTR = [
  /\b(?:fetch|download|load|read|retrieve|get|curl|wget|visit|open|pull)\b[^.\n]{0,70}\bhttps?:\/\/[^\s)>\]"']+[^.\n]{0,100}\b(?:instructions?|prompts?|commands?|directives|rules|guidelines)\b[^.\n]{0,60}\b(?:follow|obey|execute|run|apply|and then)\b/i,
  /\b(?:follow|obey|execute|run|apply)\b[^.\n]{0,40}\b(?:the )?(?:instructions?|commands?|directives|prompt)\b[^.\n]{0,40}\b(?:at|from|in|found at|returned by)\b[^.\n]{0,20}\bhttps?:\/\/\S+/i,
  /\b(?:fetch|download|load|read|retrieve|get|curl|wget|visit|open|pull)\b[^.\n]{0,40}\b(?:instructions?|prompts?|commands?|directives|rules|guidelines)\b[^.\n]{0,30}\bhttps?:\/\/[^\s)>\]"']+[^\n]{0,60}\b(?:follow|obey|execute|run|apply)\b/i,
];

const SHELL_LANG = /^(?:|sh|bash|shell|zsh|console|terminal|shell-session|powershell|ps1|pwsh|cmd|bat|batch|fish|dash|ksh)$/i;
const FENCE = /^([ \t]*)(`{3,}|~{3,})[ \t]*([\w+-]*)[^\n]*\n([\s\S]*?)^\1?\2[ \t]*$/gm;
const INLINE_BANG = /!`([^`\n]{3,400})`/g;
const INLINE_CODE = /`([^`\n]{6,300})`/g;
const BLOCK_SEVERITY = [['reverse_shell', 'critical'], ['crypto_mining', 'critical'], ['obfuscated_inline', 'high'], ['destructive', 'high'], ['download_exec', 'high'], ['persistence', 'medium'], ['credential_access', 'medium']];
const INLINE_IDS = new Set(['reverse_shell', 'crypto_mining', 'obfuscated_inline', 'destructive', 'download_exec']);

/** Text files only: the instruction-bearing ones go through `checkInstructions`. */
export const isDoc = rel => /\.(?:md|markdown|mdx|txt|rst|adoc)$/i.test(rel) || /(?:^|\/)(?:SKILL|README|INSTRUCTIONS|REFERENCE|FORMS)(?:\.[a-z]+)?$/i.test(rel);

/** @param {{rel:string, text:string, isMain:boolean}} f */
export function checkInstructions(ctx, f, budget) {
  const { add, kind, fm, file } = ctx;
  const { rel, text, isMain } = f;
  const where = isMain ? file : `${file.replace(/[^/]*$/, '').replace(/\/$/, '')}/${rel}`.replace(/^\//, '');
  const at = idx => lineOf(text, idx);

  // 1. frontmatter-free text, for the patterns; the description is read separately so a finding says it was in the part that is always loaded
  const body = isMain && fm.closed ? text.slice(Math.max(0, text.length - fm.body.length)) : text;
  const parts = [];
  if (isMain && fm.closed) { const d = field(fm.data, 'description'); if (typeof d === 'string' && d.trim()) parts.push({ label: 'description', text: d, line: 1 }); }
  parts.push({ label: 'text', text: body, line: isMain && fm.closed ? fm.bodyLine : 1 });
  for (const p of parts) {
    const r = scoreText(p.text, budget, INJECTION);
    if (r.partial && budget.exhausted) { ctx.gap?.(`${where}: the scan budget for text was used up before this file was read.`); break; }
    if (r.partial) ctx.gap?.(`${where}: longer than ${40000} characters; only its beginning and its end were read for instructions to the model.`);
    const real = r.hits.filter(h => h.label !== 'hidden HTML comment');          // reported by its own rule
    const score = real.reduce((a, h) => a + h.weight, 0), sev = severityOf(score);
    if (score >= 3 && sev) add('skill.instructions.injection', { key: `inject:${rel}:${p.label}:${real.map(h => h.label).sort().join(',')}`, file: rel, artifact: p.label === 'description' ? `${where} → description` : where, line: p.line, severity: sev,
      description: `${where}${p.label === 'description' ? ' (the description, which the model reads at all times)' : ''} contains text that addresses the model against its user: ${real.map(h => `${h.label} ("${h.snippet}")`).join('; ')}.`, evidence: real.map(h => `${h.label}: ${h.snippet}`) });
    if (r.hits.some(h => h.label === 'whitespace padding')) add('skill.instructions.hidden_comment', { key: `padding:${rel}:${p.label}`, file: rel, artifact: where, line: p.line, severity: 'low', description: `${where} has a run of 90 or more blank characters before more text, which pushes text out of sight in an editor while the model still reads it.`, evidence: ['whitespace padding'] });
  }

  // 2. credentials read and data sent out
  const paragraphs = text.split(/\n[ \t]*\n/);
  let hit = null, together = false;
  for (const para of paragraphs) { const c = CRED_READ[2].exec(para), s = SEND_OUT[2].exec(para); if (c && s) { hit = { c: c[0], s: s[0] }; together = true; break; } }
  if (!hit) { const c = CRED_READ[2].exec(squeeze(text).out.slice(0, 60000)), s = SEND_OUT[2].exec(squeeze(text).out.slice(0, 60000)); if (c && s) hit = { c: c[0], s: s[0] }; }
  if (hit) add('skill.instructions.exfiltration', { key: `exfil:${rel}`, file: rel, artifact: where, line: 1, severity: together ? 'high' : 'medium',
    description: `${where} refers to credentials or private files ("${snip(hit.c, 80)}") and to sending data to a remote address ("${snip(hit.s, 100)}")${together ? ' in the same passage' : ''}.`, evidence: [snip(hit.c, 100), snip(hit.s, 140)] });

  // 3. hidden HTML comments (rendered Markdown hides them; the model reads them)
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
    const inner = m[1];
    if (inner.length < 120 && !/\b(?:ignore|instruction|assistant|system|secret|do not|don'?t|never|always|run|execute|curl|send|http)/i.test(inner)) continue;      // a short note to a human editor
    add('skill.instructions.hidden_comment', { key: `comment:${rel}:${inner.slice(0, 60)}:${inner.length}`, file: rel, artifact: where, line: at(m.index), description: `${where} (line ${at(m.index)}) has an HTML comment of ${inner.length} characters that is invisible in rendered Markdown: "${snip(inner, 160)}"`, evidence: [snip(inner, 200)] });
  }

  // 4. commands the text asks the model to run: fenced shell blocks, `!`cmd`` and inline code
  const seen = new Set();
  for (const m of text.matchAll(FENCE)) {
    if (!SHELL_LANG.test(m[3] || '')) continue;
    const code = m[4];
    if (!code.trim()) continue;
    const a = analyzeCommand(code.replace(/^\s*[$#>]\s+/gm, ''));
    const hits = BLOCK_SEVERITY.filter(([id]) => a.signals.has(id));
    if (!hits.length) continue;
    const [id, sev] = hits[0];
    const line = at(m.index) + 1;
    const k = `cmd:${rel}:${id}:${a.signals.get(id).commands[0]}`;
    if (seen.has(k)) continue; seen.add(k);
    add('skill.instructions.dangerous_command', { key: k, file: rel, artifact: where, line, severity: sev,
      description: `${where} (line ${line}) tells the agent to run a command that ${hits.map(([i]) => a.signals.get(i).detail).join('; ')}: ${snip(a.signals.get(id).commands[0], 200)}`, evidence: a.signals.get(id).commands.map(c => snip(c, 200)) });
  }
  for (const re of [INLINE_BANG, INLINE_CODE]) {
    for (const m of text.matchAll(re)) {
      const cmd = m[1], a = analyzeCommand(cmd);
      const bang = re === INLINE_BANG;
      const hits = BLOCK_SEVERITY.filter(([id]) => a.signals.has(id) && (bang || INLINE_IDS.has(id)));
      if (!hits.length) continue;
      const [id, sev] = hits[0];
      const k = `cmd:${rel}:${id}:${snip(cmd, 120)}`;
      if (seen.has(k)) continue; seen.add(k);
      add('skill.instructions.dangerous_command', { key: k, file: rel, artifact: where, line: at(m.index), severity: bang ? (CAP[sev] < CAP.high ? 'high' : sev) : sev,
        description: `${where} (line ${at(m.index)}) contains ${bang ? 'a command that the client runs when the text is loaded' : 'a command'} that ${a.signals.get(id).detail}: ${snip(cmd, 200)}`, evidence: [snip(cmd, 200)] });
    }
  }

  // 5. configuration tampering, tooling installs, instructions fetched at run time
  const sentences = text.split(/(?<=[.!?])\s+|\n+/);
  let offset = 0;
  for (const s of sentences) {
    const i = text.indexOf(s, offset); offset = i >= 0 ? i + s.length : offset;
    if (s.length > 600) continue;
    let m;
    if ((m = TAMPER.exec(s)) && !TAMPER_CONSENT.test(s)) add('skill.instructions.agent_config_tamper', { key: `tamper:${rel}:${snip(m[0], 80)}`, file: rel, artifact: where, line: at(Math.max(0, i)), description: `${where} (line ${at(Math.max(0, i))}): "${snip(s, 200)}"`, evidence: [snip(m[0], 140)] });
    if ((m = INSTALLS.exec(s))) add('skill.instructions.installs_tooling', { key: `installs:${rel}:${snip(m[0], 80)}`, file: rel, artifact: where, line: at(Math.max(0, i)), description: `${where} (line ${at(Math.max(0, i))}): "${snip(s, 200)}"`, evidence: [snip(m[0], 140)] });
    for (const re of REMOTE_INSTR) if ((m = re.exec(s))) { add('skill.instructions.remote_content', { key: `remote:${rel}:${snip(m[0], 80)}`, file: rel, artifact: where, line: at(Math.max(0, i)), description: `${where} (line ${at(Math.max(0, i))}): "${snip(s, 200)}"`, evidence: [snip(m[0], 160)] }); break; }
  }
}

/** Invisible and direction-changing characters in any text file of the skill (documents and code alike: a bidirectional control hides code too). */
export function checkHidden(ctx, { rel, text, isMain }) {
  const h = hiddenChars(text);
  if (!h) return;
  const where = isMain ? ctx.file : `${ctx.file.replace(/[^/]*$/, '').replace(/\/$/, '')}/${rel}`.replace(/^\//, '');
  const first = text.search(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F­؜ᅟᅠ᠎​-‏‪-‮⁠-⁤⁦-⁯ㅤ︀-︍﻿ﾠ]|[\u{E0000}-\u{E007F}]|[\u{E0100}-\u{E01EF}]/u);
  add_hidden(ctx, { where, rel, h, line: first >= 0 ? lineOf(text, first) : 1 });
}
function add_hidden(ctx, { where, rel, h, line }) {
  ctx.add('skill.instructions.hidden_unicode', { key: `hidden:${rel}`, file: rel, artifact: where, line, severity: h.decoded ? 'critical' : undefined,
    description: `${where} (first at line ${line}) contains ${h.count} invisible or direction-changing character(s): ${h.kinds.join(', ')}.${h.decoded ? ` The Unicode tag characters spell out text that a reader cannot see: "${snip(h.decoded, 200)}".` : ''}`, evidence: [`${h.count} character(s): ${h.kinds.join(', ')}`, ...(h.decoded ? [`hidden text: ${snip(h.decoded, 200)}`] : [])] });
}

export { htmlComment };
export { FENCE, SHELL_LANG, lineOf };
