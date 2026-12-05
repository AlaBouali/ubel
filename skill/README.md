# ubel-agent-skill

Security scan of **Agent Skills** (a folder with a `SKILL.md`), **subagent definitions** and **custom commands** — the files a client loads into the model's context, and the code a skill ships. Pure Node, standard library only. **Static and offline**: it reads files, never runs a script, never fetches anything and never follows symbolic links. Within a skill folder, symlinks are recorded as filesystem entries; their targets are not traversed or opened. Symlinked standalone agent/command Markdown files are treated as unreadable definitions and reported as coverage gaps.

A skill is three things at once, and each is checked as that: text the model **follows** (so it can carry an injection), a list of tools it may **use without asking** and hooks that **run commands** (so it can widen what the agent may do), and **code** that runs with the agent's privileges (so it can be malware). It is also something you review once and then trust: the scanner records a hash of every file so that a skill that **changes** after you approved it is reported.

```
ubel-agent-skill                       # the skills, agents and commands of this user and of the working directory
ubel-agent-skill ./skills --fail-on high   # a folder of skills, a skill folder, a SKILL.md or an agent / command .md file
```

## Where it looks

With no path, these places are read (a place that does not exist is skipped without a word):

| Scope | Locations |
| --- | --- |
| user | `~/.claude/{skills,agents,commands}`, `~/.codex/skills`, `~/.agents/skills`, `~/.gemini/skills`, and `skills/`, `agents/`, `commands/` folders under `~/.claude/plugins` |
| project (`--project`, default the working directory) | `.claude/{skills,agents,commands}`, `.agents/skills`, `.codex/skills`, `.github/skills`, `.gemini/skills` |

The locations are the ones clients document or are known to use; they change between versions. `--path <dir|file>` (or a bare argument) scans what you name instead, and the default locations are then not read: a skill folder, a folder of skills, a `SKILL.md`, an `agents/` or `commands/` folder, a single `.md` file, or any folder (searched to a depth of 6, skipping `node_modules`, `.git`, virtual environments).

## What it reports

- **Manifest** — the frontmatter against the specification (name: lowercase letters, digits and hyphens, at most 64 characters, equal to the folder name; a description of at most 1024 characters, without tags); names with non-ASCII look-alike characters; names one keystroke from a well-known skill (a short curated list, see Limits) or claiming the reserved words `anthropic` / `claude`; the same skill defined twice; descriptions that say "always", "for every request" or "instead of other skills", which is how a skill hijacks routing.
- **Permissions and hooks** — `allowed-tools` entries that approve every shell command, `curl` / `sudo` / interpreters, whole MCP servers or unscoped writes; `permissionMode: bypassPermissions`; `hooks` that run a command (a command that downloads and runs code, opens a shell or mines is critical). Agent `tools` lists are rated one level lower: an agent that may run `Bash` is ordinary.
- **Instructions** — text that works against the user (override of earlier instructions, concealment from the user, pseudo-system tags, image URLs that carry data, safeguards switched off, secrecy wording); invisible and direction-changing characters, and Unicode tag characters that spell hidden text; HTML comments that rendered Markdown hides; **commands the text asks the agent to run** (fenced shell blocks, inline `` `cmd` `` and `` !`cmd` ``) analysed with the command analyser of `ubel-package`: download-and-run, reverse shells, encoded payloads, destructive commands, persistence, credential reads; credentials read and **sent out** in the same passage; instructions to edit `CLAUDE.md`, `AGENTS.md`, settings, `.mcp.json`, shell profiles, `crontab`, `authorized_keys`; instructions to install MCP servers, plugins or other skills; instructions fetched from a URL at run time.
- **Scripts** — every script the skill ships goes through the same engines as `ubel-package` and `ubel-mcp-server --source` (behaviour analysis, secrets), plus packages installed without an exact version. The code is cut into chunks and filed in the report like any other code component.
- **Files** — compiled binaries and native libraries (ELF, PE, Mach-O, wasm, `.pyc`, `.so`, `.dll`, `.jar` …), archives, symbolic links (their targets are never followed or opened; links escaping the skill folder are high severity), files and folders other users can write, and credentials in data and documentation files (`.env`, JSON, YAML, TOML, Markdown …). A symlinked `SKILL.md` is reported as a link and is not parsed.
- **Integrity** — a complete SHA-256 per regular file and one aggregate hash for the skill, stored in the report. File hashes are streamed with a bounded memory buffer, including files larger than 32 MB. If a file cannot be opened safely, is unreadable or changes while it is being hashed, the report marks integrity as incomplete and does not treat the skill as unchanged. The next complete scan in the same working directory reports a skill whose hash differs (`skill.integrity.changed`, with the files that changed, were added or removed) and a skill that was not there before (`skill.integrity.added`). The first scan has nothing to compare with and says so.

A match is a **lead to read**, not proof of intent: legitimate skills run commands, read files and install packages. The rules that would be noisy as findings (role-play phrasing, "run the following command", plain Markdown images) are deliberately not rules; they are reported only where they become a command or a leak.

## Options

| Option | Meaning |
| --- | --- |
| `[path ...]`, `--path <p>` | What to scan (repeatable). When given, the default locations are not read. |
| `--project <dir>` | Look for project-scoped skills here (repeatable; default the working directory). |
| `--home <dir>` | Locate user-level skills under this directory (default the current user's home). |
| `--no-user`, `--no-plugins` | Skip the user-level locations, or only the plugin search. |
| `--working-dir <dir>` | Where `.ubel/reports` is written (default the current directory). |
| `--min-severity <s>` | Hide findings below this severity in the report (the gate still sees them). |
| `--fail-on <s>` | `none`, a severity, or `<count>:<severity>` (default `critical`). |
| `--allow-partial` | Exit 0 even when part of the analysis could not be done. |
| `--quiet`, `--verbose` | Output control. |

Exit codes: `0` ok · `1` error · `2` gate tripped · `3` analysis incomplete (a file that could not be read, a folder larger than the limit …).

## Output

The report is the shared UBEL report: `.ubel/reports/latest.agent_skill.json` (canonical) and `.html`, and a history bundle under `~/.ubel/history/<asset>/`. Each skill, agent or command is an `agent_skill` entry of the inventory; its scripts are `code_mcp_component` entries under it; findings sit on the component they are about. Paths in the report are never absolute: `~/…` for user-level skills, relative to the project or to the folder you named otherwise.

## Limits

- **Patterns, not understanding.** Instructions are matched with patterns; text worded in a way they do not know is not found, and an obfuscated script is only partly visible. The direct credential-exfiltration check recognizes selected environment-variable accessors and outbound request APIs; aliases, wrappers, encoded values, indirect calls and other languages or APIs may evade it. A same-file credential/network match is a lead, not proof that the value reaches the network. A clean result is not proof that a skill is safe.
- **Look-alike names** are compared with a short curated list of well-known skills (`skill/lib/checks.js`), not with a registry. A name that is not on the list is not vouched for.
- **Locations** are curated and change between versions; use `--path` for anything else.
- **Integrity** tells you that a skill changed, not whether the change is harmless, and only compares scans of the same working directory (the baseline is `.ubel/reports/latest.agent_skill.json`). Keep that file between CI runs to use it. Baselines created before streaming-hash format `sha256-stream-v1` are not used for a change verdict; the first scan after upgrading establishes a new complete baseline.
- A skill folder is read up to 3000 entries, 10 levels deep; `node_modules`, `.git` and virtual environments are skipped and reported as a gap, because their code is not what was reviewed. Symbolic links are never traversed, including directory links and a symlinked `SKILL.md`; links that resolve outside the folder are reported. Regular files of any size are SHA-256 hashed by streaming, but text files over 1 MB are not read for instructions or secrets.
- Skills are not executed, so behaviour that exists only at run time (what a script downloads, what the model does with a tool result) is out of reach.

## Rules

The default severity is shown; some findings are rated by context (a hook or a command block by what the command does, `skill.instructions.injection` by how many signals it carries, `skill.permission.broad_tools` by the entry).

#### SKILL-MANIFEST — what the skill claims to be

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.manifest.invalid` | low | Skill manifest does not follow the specification |
| `skill.manifest.homoglyph_name` | high | Skill name contains look-alike or non-ASCII characters |
| `skill.manifest.name_lookalike` | medium | Skill name imitates a well-known skill or a vendor |
| `skill.manifest.shadowing` | low | The same skill name is defined more than once |
| `skill.manifest.broad_trigger` | low | Skill description claims to apply to every task or to override other skills |
| `skill.manifest.long_description` | low | Skill description is longer than the specification allows |

#### SKILL-PERMISSION — what it approves in advance

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.permission.broad_tools` | high | Skill pre-approves shells, whole MCP servers or unscoped writes |
| `skill.permission.bypass` | high | Skill or agent turns permission prompts off |
| `skill.hooks.command` | medium | Skill registers hooks that run commands |

#### SKILL-INSTRUCTIONS — what it tells the model

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.instructions.injection` | high | Skill text contains instructions that work against the user (prompt injection) |
| `skill.instructions.hidden_unicode` | high | Skill text contains invisible or direction-changing characters |
| `skill.instructions.hidden_comment` | medium | Skill contains a hidden HTML comment that the model reads |
| `skill.instructions.dangerous_command` | high | Skill tells the agent to run a dangerous command |
| `skill.instructions.exfiltration` | high | Skill tells the agent to read credentials or private files and send them out |
| `skill.instructions.remote_content` | medium | Skill tells the agent to fetch instructions from a URL and follow them |
| `skill.instructions.agent_config_tamper` | medium | Skill tells the agent to modify agent configuration or startup files |
| `skill.instructions.installs_tooling` | medium | Skill tells the agent to install MCP servers, plugins or other skills |

#### SKILL-SCRIPT — the code it ships

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.script.reverse_shell` | critical | Skill script opens a reverse shell |
| `skill.script.crypto_mining` | critical | Skill script refers to a cryptocurrency miner |
| `skill.script.download_exec` | high | Skill script downloads and runs code |
| `skill.script.exfiltration` | high | Skill script passes a secret-named environment value into a recognized outbound request; broader same-file credential/network signals are lower-confidence leads |
| `skill.script.obfuscated` | medium | Skill script contains obfuscated or encoded code |
| `skill.script.credential_access` | medium | Skill script reads credentials or secret-named environment variables |
| `skill.script.persistence` | medium | Skill script refers to autostart or scheduler locations |
| `skill.script.destructive` | medium | Skill script contains a destructive command |
| `skill.script.insecure_tls` | medium | Skill script turns TLS certificate verification off |
| `skill.script.hardcoded_secret` | high | Skill script contains a hardcoded secret |
| `skill.script.unpinned_install` | low | Skill installs packages at run time without an exact version |

#### SKILL-PACKAGE — the files of the skill

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.package.binary` | medium | Skill ships a compiled binary or native library |
| `skill.package.archive` | low | Skill ships an archive |
| `skill.package.symlink_escape` | high | Skill contains a link that points outside its folder |
| `skill.package.writable` | high | Skill files can be modified by other users |
| `skill.package.secret` | high | Skill contains a credential in a data or documentation file |

#### SKILL-INTEGRITY — changes since the previous scan

| Rule | Severity | Finding |
| --- | --- | --- |
| `skill.integrity.changed` | high | A skill changed since the previous scan |
| `skill.integrity.added` | low | A skill appeared since the previous scan |

## Use as a library

```js
import { scanSkills, parseArgs } from '@arcane-spark/ubel-node/skill';
const scan = await scanSkills({ paths: ['./skills'], projects: [], noUser: true, noPlugins: true, workingDir: process.cwd() });
// scan.servers  one record per skill / agent / command; scan.findings.list  the findings; scan.notes  coverage notes and gaps
```
