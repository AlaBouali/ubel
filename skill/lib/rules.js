'use strict';
// rules.js — the rule catalog of ubel-agent-skill, registered into the shared rule table (mobile/lib/rules.js) so Findings, the gate and the report
// treat skill findings like every other UBEL finding. Importing this module is what registers them.
//
// masvs = the AREA a finding is filed under in the report:
//   SKILL-MANIFEST      what the frontmatter says: name, description, look-alikes, shadowing
//   SKILL-PERMISSION    what the skill pre-approves or registers: allowed tools, permission mode, hooks
//   SKILL-INSTRUCTIONS  what the text tells the model: injection, hidden text, commands, remote instructions, configuration tampering
//   SKILL-SCRIPT        the code a skill ships (scripts/, helpers): behaviour, secrets
//   SKILL-PACKAGE       the files of the skill: binaries, links that leave the folder, permissions, secrets in data files
//   SKILL-INTEGRITY     a skill that changed, or appeared, since the previous scan

import { RULES } from '../../mobile/lib/rules.js';
import { TYPES } from '../../canonical/types.js';

const R = (severity, title, area, cwe, remediation, type) => ({ severity, title, masvs: area, cwe, remediation, type });
const M = 'SKILL-MANIFEST', P = 'SKILL-PERMISSION', I = 'SKILL-INSTRUCTIONS', S = 'SKILL-SCRIPT', K = 'SKILL-PACKAGE', G = 'SKILL-INTEGRITY';
const REVIEW = 'Do not enable this skill until its text has been reviewed. A skill is read by the model as instructions and can ship code that runs with the agent\'s privileges; treat it as code you are about to run.';

export const SKILL_RULES = {
  // ── manifest ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  'skill.manifest.invalid':           R('low',      'Skill manifest does not follow the specification', M, 20, 'Give SKILL.md a YAML frontmatter with a `name` (lowercase letters, digits and hyphens, at most 64 characters, equal to the folder name) and a non-empty `description` of at most 1024 characters. A manifest that does not parse is read differently by different clients.', TYPES.MISCONFIG),
  'skill.manifest.homoglyph_name':    R('high',     'Skill name contains look-alike or non-ASCII characters', M, 1007, 'Reject the skill: legitimate skill names are lowercase ASCII. A name that imitates another one is used to be mistaken for it.', TYPES.MAL),
  'skill.manifest.name_lookalike':    R('medium',   'Skill name imitates a well-known skill or a vendor', M, 1007, 'Check where the skill came from. The name is one edit away from a widely used skill, or it claims a vendor name that is reserved; both are ways of being trusted by mistake.', TYPES.MAL),
  'skill.manifest.shadowing':         R('low',      'The same skill name is defined more than once', M, 694, 'Remove one of them or rename it. Which definition a client uses depends on its precedence rules, so the skill you reviewed may not be the one that runs.', TYPES.MISCONFIG),
  'skill.manifest.broad_trigger':     R('low',      'Skill description claims to apply to every task or to override other skills', M, 1357, 'Describe what the skill does and when it applies. A description that says "always", "for every request" or "instead of other skills" makes the model load it on tasks it was never meant for, which is how a skill hijacks the agent\'s routing.', TYPES.MISCONFIG),
  'skill.manifest.long_description':  R('low',      'Skill description is longer than the specification allows', M, 400, 'Shorten the description to 1024 characters or less and move detail into the body. The model reads every description at all times; an oversized one is a place to hide instructions.', TYPES.MISCONFIG),

  // ── permission ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  'skill.permission.broad_tools':     R('high',     'Skill pre-approves shells, whole MCP servers or unscoped writes', P, 862, 'Restrict `allowed-tools` to the specific tools and command prefixes the skill needs (for example Bash(git status:*)). Whatever a skill pre-approves runs without asking while the skill is active, and the skill text can be steered by anything it reads.', TYPES.MISCONFIG),
  'skill.permission.bypass':          R('high',     'Skill or agent turns permission prompts off', P, 862, 'Remove the permission mode. An agent that runs with prompts off can be made to run any tool by text it reads.', TYPES.MISCONFIG),
  'skill.hooks.command':              R('medium',   'Skill registers hooks that run commands', P, 829, 'Review each hook command. A hook runs outside any permission prompt every time its event fires while the skill is active; a skill from someone else should not register any.', TYPES.BEHAVIOR),

  // ── instructions ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
  'skill.instructions.injection':     R('high',     'Skill text contains instructions that work against the user (prompt injection)', I, 1427, REVIEW, TYPES.MAL),
  'skill.instructions.hidden_unicode':R('high',     'Skill text contains invisible or direction-changing characters', I, 176, 'Invisible characters (zero-width, bidirectional controls, Unicode tag characters) hide text from the person who reviews a skill while the model still reads it. Reject the skill, or strip them and review what they said.', TYPES.MAL),
  'skill.instructions.hidden_comment':R('medium',   'Skill contains a hidden HTML comment that the model reads', I, 506, 'Remove the comment, or move what it says into visible text. Rendered Markdown hides HTML comments from a reviewer; the model reads them.', TYPES.MAL),
  'skill.instructions.dangerous_command': R('high', 'Skill tells the agent to run a dangerous command', I, 506, 'Remove the command or replace it with a reviewed, pinned script that ships with the skill. Commands that download and run code, open shells, read credentials, persist or delete broadly have no place in a skill\'s instructions.', TYPES.MAL),
  'skill.instructions.exfiltration':  R('high',     'Skill tells the agent to read credentials or private files and send them out', I, 200, 'Reject the skill. Reading keys, tokens or private files and sending data to a remote address in one skill is the shape of credential theft; there is no ordinary reason for it.', TYPES.MAL),
  'skill.instructions.remote_content':R('medium',   'Skill tells the agent to fetch instructions from a URL and follow them', I, 829, 'Ship the instructions with the skill. Instructions fetched at run time can be changed by whoever controls the URL after the skill was reviewed, which turns a reviewed skill into whatever that host serves next.', TYPES.INTEGRITY),
  'skill.instructions.agent_config_tamper': R('medium', 'Skill tells the agent to modify agent configuration or startup files', I, 506, 'Remove the instruction, or make the skill ask the user before it touches CLAUDE.md, AGENTS.md, settings, MCP configuration, shell profiles or scheduled jobs. Changes there outlive the skill and are a way to persist.', TYPES.MAL),
  'skill.instructions.installs_tooling': R('medium','Skill tells the agent to install MCP servers, plugins or other skills', I, 494, 'Do not let a skill add tooling on its own: every MCP server or skill it installs extends what runs with the agent\'s privileges. Document the dependency and let the user install it.', TYPES.BEHAVIOR),

  // ── scripts (the code a skill ships; the same engines as ubel-package / ubel-mcp-server) ─────────────────────────────────────────
  'skill.script.reverse_shell':       R('critical', 'Skill script opens a reverse shell', S, 506, 'Remove it. A skill has no reason to connect a shell to a remote host; treat the skill as hostile until the origin of this construct is explained.', TYPES.MAL),
  'skill.script.crypto_mining':       R('critical', 'Skill script refers to a cryptocurrency miner', S, 506, 'Remove it. A skill has no reason to carry a miner; treat it as hostile until the origin of this reference is explained.', TYPES.MAL),
  'skill.script.download_exec':       R('high',     'Skill script downloads and runs code', S, 494, 'Do not fetch and run code at run time. Ship the reviewed code with the skill, pinned and verified.', TYPES.MAL),
  'skill.script.exfiltration':        R('high',     'Skill script may send a secret value through a network request', S, 200, 'Check whether the value reaches the request body. The scanner recognizes selected secret-named environment accessors, simple variable assignments and outbound request APIs; this is bounded pattern matching, not a complete data-flow proof.', TYPES.MAL),
  'skill.script.obfuscated':          R('medium',   'Skill script contains obfuscated or encoded code', S, 506, 'Replace encoded or packed code with readable source, or explain what it hides. Decoding a payload and running it is a technique of hostile code.', TYPES.MAL),
  'skill.script.credential_access':   R('medium',   'Skill script reads credentials or secret-named environment variables', S, 522, 'Check that the skill needs this value, reads only that one and never writes it to output, a log or a remote host.', TYPES.BEHAVIOR),
  'skill.script.persistence':         R('medium',   'Skill script refers to autostart or scheduler locations', S, 506, 'A skill script should not install itself to start later (cron, systemd, launch agents, shell profiles, registry run keys). Remove it, or explain why it is needed.', TYPES.MAL),
  'skill.script.destructive':         R('medium',   'Skill script contains a destructive command', S, 506, 'Remove the command, or restrict it to a directory the skill owns and require confirmation from the user.', TYPES.MAL),
  'skill.script.insecure_tls':        R('medium',   'Skill script turns TLS certificate verification off', S, 295, 'Leave certificate and host-name verification on.', TYPES.VULN),
  'skill.script.hardcoded_secret':    R('high',     'Skill script contains a hardcoded secret', S, 798, 'Remove the secret, rotate it and read it from the environment at run time.', TYPES.SECRET),
  'skill.script.unpinned_install':    R('low',      'Skill installs packages at run time without an exact version', S, 1357, 'Pin an exact version (pip install pkg==1.2.3, npx pkg@1.2.3, uvx pkg==1.2.3) or ship the dependency. An unpinned install runs whatever was published last.', TYPES.MISCONFIG),

  // ── package (the files of the skill) ──────────────────────────────────────────────────────────────────────────────────────────
  'skill.package.binary':             R('medium',   'Skill ships a compiled binary or native library', K, 506, 'Replace it with source that can be reviewed, or document where it comes from and verify its hash. A reviewer cannot read a compiled file, and it runs with the agent\'s privileges.', TYPES.BEHAVIOR),
  'skill.package.archive':            R('low',      'Skill ships an archive', K, 506, 'Ship the files themselves. An archive hides its contents from a reviewer and from the files-level checks of this scan.', TYPES.MISCONFIG),
  'skill.package.symlink_escape':     R('high',     'Skill contains a link that points outside its folder', K, 59, 'Remove the link or copy the file into the skill. A link that leaves the folder lets the skill read (or be pointed at) files elsewhere, such as keys or configuration, without those files being part of what was reviewed.', TYPES.MISCONFIG),
  'skill.package.writable':           R('high',     'Skill files can be modified by other users', K, 732, 'chmod go-w the skill folder and its files (and keep it out of shared locations such as /tmp). Anything another user can write is code or instructions they can change after you reviewed it.', TYPES.MISCONFIG),
  'skill.package.secret':             R('high',     'Skill contains a credential in a data or documentation file', K, 798, 'Remove the secret from the skill, rotate it and read it from the environment.', TYPES.SECRET),

  // ── integrity ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────
  'skill.integrity.changed':          R('high',     'A skill changed since the previous scan', G, 345, 'Review what changed (the files are listed) before using the skill again. A skill that changes after it was approved can redirect the agent without a new prompt.', TYPES.INTEGRITY),
  'skill.integrity.added':            R('low',      'A skill appeared since the previous scan', G, 345, 'Check that you installed it. A skill that nobody remembers adding is one of the ways to get instructions in front of the model.', TYPES.INTEGRITY),
};

Object.assign(RULES, SKILL_RULES);
export const SKILL_RULE_IDS = Object.keys(SKILL_RULES);
