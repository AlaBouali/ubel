'use strict';
// Rules about the git side of the repository: remotes, repository-local configuration, files that should not be tracked,
// signatures, secrets in history and the files that say how the project is maintained. Everything is read from the repository
// directory or through read-only git commands (never a command from the repository's own configuration).

import fs from 'node:fs';
import path from 'node:path';
import { parseYaml } from '../../package/lib/yaml.js';
import { scanGitHistory } from '../../sca/secrets_git.js';
import { rule, na, unassessed } from './util.js';
import { cfgAll, cfgBool, maskUrl, parseRemoteUrl, isInsecureScheme } from '../lib/git.js';

const needRepo = (ctx) => (ctx.isRepo ? null : na('not a git repository (no .git directory found)'));
const gitFail = (e) => unassessed(e && e.message ? e.message : String(e));
const short = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));

/** [{ where, name, url, line }] — every remote URL of the config and every submodule URL. */
function urlsOf(ctx) {
  const out = [];
  for (const e of (ctx.config() || [])) if (e.section === 'remote' && (e.key === 'url' || e.key === 'pushurl') && typeof e.value === 'string') out.push({ ref: `git:remote.${e.subsection}.${e.key}`, label: `remote "${e.subsection}" (${e.key})`, url: e.value });
  for (const e of ctx.modules()) if (e.section === 'submodule' && e.key === 'url' && typeof e.value === 'string') out.push({ ref: `git:.gitmodules:submodule.${e.subsection}.url`, label: `submodule "${e.subsection}"`, url: e.value });
  return out;
}

// ── sensitive files ────────────────────────────────────────────────────────

const PRIVATE_KEY = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP |)PRIVATE KEY(?: BLOCK)?-----/;
const BY_NAME = [
  { re: /^\.env(?:\.[^/]+)?$/i, skip: /\.(?:example|sample|template|dist|tpl|schema)$/i, kind: 'environment file (.env)' },
  { re: /^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$/, kind: 'SSH private key' },
  { re: /^(?:\.netrc|_netrc|\.pgpass|\.git-credentials|\.htpasswd|\.pypirc)$/i, kind: 'credentials file' },
  { re: /\.(?:p12|pfx|jks|keystore|kdbx|ppk)$/i, kind: 'key store / secret container' },
  { re: /\.tfstate(?:\.backup)?$/i, kind: 'Terraform state (holds resource secrets)' },
  { re: /^(?:kubeconfig|\.kube\/config)$/i, kind: 'kubeconfig' },
  { re: /\.(?:pem|key)$/i, kind: 'private key', content: PRIVATE_KEY },
  { re: /^\.npmrc$/i, kind: 'npm credentials', content: /(?:_authToken|_auth|_password)\s*=\s*(?!\$\{)[^\s$]{6,}/ },
  { re: /(?:^|\/)\.aws\/credentials$/i, kind: 'AWS credentials' },
  { re: /(?:^|\/)\.docker\/config\.json$/i, kind: 'Docker credentials', content: /"auth"\s*:\s*"[^"]{8,}"/ },
];
function sensitiveKind(rel) {
  const base = rel.split('/').pop();
  if (/(^|\/)node_modules\//.test(rel)) return null;
  for (const p of BY_NAME) {
    if (!(p.re.test(base) || p.re.test(rel))) continue;
    if (p.skip && p.skip.test(base)) continue;
    return p;
  }
  return null;
}
function readHead(file, bytes = 16384) {
  try { const fd = fs.openSync(file, 'r'); try { const b = Buffer.alloc(bytes); const n = fs.readSync(fd, b, 0, bytes, 0); return b.subarray(0, n).toString('latin1'); } finally { fs.closeSync(fd); } } catch { return null; }
}
function sensitiveIn(ctx, files) {
  const out = [];
  for (const rel of files) {
    const p = sensitiveKind(rel);
    if (!p) continue;
    if (p.content) { const head = readHead(path.join(ctx.root, rel)); if (head === null || !p.content.test(head)) continue; }
    out.push({ rel, kind: p.kind });
    if (out.length >= 200) break;
  }
  return out;
}
const cache = new WeakMap();
const lsFiles = (ctx, key, args) => {
  if (!cache.has(ctx)) cache.set(ctx, {});
  const c = cache.get(ctx);
  if (!c[key]) c[key] = ctx.git(args).then((s) => s.split('\0').filter(Boolean));
  return c[key];
};

const EXEC_KEYS = [
  { s: 'core', k: 'sshcommand' }, { s: 'core', k: 'gitproxy' }, { s: 'core', k: 'askpass' }, { s: 'diff', k: 'external' },
  { s: 'uploadpack', k: 'packobjectshook' },
];

export default [
  rule({
    id: 'repo-git-remote-credentials', area: 'git', severity: 'high',
    title: 'Credential embedded in a git remote or submodule URL',
    description: 'A remote or submodule URL carries a password or access token (https://user:token@host/…). It is stored in clear text in .git/config or .gitmodules, shows up in process lists and logs, and is copied with the repository folder.',
    remediation: 'Revoke the token, then remove it from the URL (git remote set-url origin https://host/owner/repo.git) and authenticate with a credential helper, an SSH key or the GITHUB_TOKEN of the pipeline. Never put credentials in .gitmodules: it is committed.',
    evaluate(ctx) {
      if (!ctx.isRepo && !ctx.exists('.gitmodules')) return needRepo(ctx);
      const out = [];
      for (const u of urlsOf(ctx)) {
        const p = parseRemoteUrl(u.url);
        if (!p.embeddedCredential) continue;
        out.push({ resource: u.ref, severity: p.credentialKind === 'token' ? 'critical' : 'high', detail: `The ${u.label} is ${maskUrl(u.url)} (a ${p.credentialKind} is embedded).` });
      }
      return out;
    },
  }),

  rule({
    id: 'repo-git-insecure-remote', area: 'git', severity: 'medium',
    title: 'Remote or submodule fetched over an unencrypted protocol',
    description: 'The URL uses http:// or git://, which neither encrypts nor authenticates the transfer: whoever sits on the network path can substitute the code that is fetched.',
    remediation: 'Switch the URL to https:// or ssh (git remote set-url …, or fix .gitmodules and run git submodule sync).',
    evaluate(ctx) {
      if (!ctx.isRepo && !ctx.exists('.gitmodules')) return needRepo(ctx);
      return urlsOf(ctx).filter((u) => isInsecureScheme(parseRemoteUrl(u.url).scheme)).map((u) => ({ resource: u.ref, detail: `The ${u.label} is ${maskUrl(u.url)}.` }));
    },
  }),

  rule({
    id: 'repo-git-ssl-verify-disabled', area: 'git', severity: 'high',
    title: 'TLS certificate verification is turned off for git',
    description: 'http.sslVerify is false in the repository configuration, so git accepts any certificate for https remotes and an attacker on the path can serve altered code or capture credentials.',
    remediation: 'Remove the setting (git config --unset http.sslVerify) and, for a private CA, set http.sslCAInfo to the CA certificate instead.',
    evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      return cfgAll(ctx.config(), 'http', undefined, 'sslverify').filter((e) => cfgBool(e.value) === false)
        .map((e) => ({ resource: `git:config:http${e.subsection ? `.${e.subsection}` : ''}.sslVerify`, detail: `.git/config line ${e.line} sets sslVerify = false${e.subsection ? ` for ${maskUrl(e.subsection)}` : ''}.` }));
    },
  }),

  rule({
    id: 'repo-git-exec-config', area: 'git', severity: 'medium',
    title: 'Repository git configuration runs a command or hooks from outside the repository',
    description: 'A setting in .git/config names a program git will run on your behalf (credential or ssh helper, filter, merge driver, "!" alias, fsmonitor) or a hooks directory outside the working tree. These run with your privileges on ordinary git operations, and are a known way to turn a tampered clone into code execution.',
    remediation: 'Check that you or your tooling set each entry on purpose; remove the ones you do not recognise (git config --local --unset <key>). Keep hooks inside the repository (core.hooksPath = .githooks) and review them like code.',
    evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      const cfg = ctx.config(), out = [];
      const add = (e, why) => out.push({ resource: `git:config:${e.section}${e.subsection ? `.${e.subsection}` : ''}.${e.key}`, detail: `.git/config line ${e.line}: ${why}${typeof e.value === 'string' ? ` — ${short(maskUrl(e.value), 100)}` : ''}.` });
      for (const e of cfg) {
        if (EXEC_KEYS.some((x) => x.s === e.section && x.k === e.key) && e.subsection === null) add(e, `${e.section}.${e.key} runs a program`);
        else if (e.section === 'core' && e.key === 'fsmonitor' && typeof e.value === 'string' && cfgBool(e.value) === undefined) add(e, 'core.fsmonitor names a program');
        else if (e.section === 'core' && e.key === 'hookspath' && typeof e.value === 'string') {
          const abs = path.resolve(ctx.root, e.value);
          if (path.relative(ctx.root, abs).startsWith('..') || path.isAbsolute(path.relative(ctx.root, abs))) add(e, 'core.hooksPath points outside the working tree');
        }
        else if (e.section === 'filter' && ['clean', 'smudge', 'process'].includes(e.key)) add(e, `filter "${e.subsection}" ${e.key} runs a program`);
        else if (e.section === 'merge' && e.key === 'driver') add(e, `merge driver "${e.subsection}" runs a program`);
        else if (e.section === 'diff' && ['textconv', 'command'].includes(e.key)) add(e, `diff "${e.subsection}" ${e.key} runs a program`);
        else if (e.section === 'alias' && typeof e.value === 'string' && e.value.startsWith('!')) add(e, `alias "${e.key}" runs a shell command`);
        else if (e.section === 'credential' && e.key === 'helper' && typeof e.value === 'string' && e.value.startsWith('!')) add(e, 'credential helper runs a shell command');
      }
      return out;
    },
  }),

  rule({
    id: 'repo-git-credential-store', area: 'git', severity: 'medium',
    title: 'Git credentials are stored in plain text',
    description: 'credential.helper = store keeps every password and token git is given in a plain-text file (~/.git-credentials) that any process of the user can read.',
    remediation: 'Use the operating system\'s keychain helper (osxkeychain, manager, libsecret) or a short-lived token from the environment instead of the "store" helper, and delete ~/.git-credentials.',
    evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      return cfgAll(ctx.config(), 'credential', undefined, 'helper').filter((e) => typeof e.value === 'string' && /^store(?:\s|$)/.test(e.value))
        .map((e) => ({ resource: `git:config:credential${e.subsection ? `.${e.subsection}` : ''}.helper`, detail: `.git/config line ${e.line} sets the "store" helper.` }));
    },
  }),

  rule({
    id: 'repo-git-tracked-sensitive-files', area: 'git', severity: 'high',
    title: 'File that normally holds secrets is committed',
    description: 'A tracked file is of a kind that normally holds credentials (an .env file, a private key, a key store, Terraform state, a credentials file, an npm token). Everyone with read access to the repository — and to every clone and fork — has it, and it stays in history after deletion.',
    remediation: 'Revoke and rotate what the file contains, remove it from the index (git rm --cached <file>) and add it to .gitignore; purge it from history only after rotating. Keep real values in a secret manager or CI secrets and commit a .example file instead.',
    cap: 100,
    async evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      let files; try { files = await lsFiles(ctx, 'tracked', ['ls-files', '-z']); } catch (e) { return gitFail(e); }
      return sensitiveIn(ctx, files).map((f) => ({ resource: f.rel, detail: `${f.kind}.` }));
    },
  }),

  rule({
    id: 'repo-git-unignored-sensitive-files', area: 'git', severity: 'medium',
    title: 'Secret-bearing file is present but not ignored by git',
    description: 'A file that normally holds secrets sits in the working tree, is not tracked and is not covered by .gitignore, so the next "git add ." or "git commit -a" will commit it.',
    remediation: 'Add the file (or its pattern) to .gitignore now, before it is committed; keep a committed .example copy without real values.',
    cap: 100,
    async evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      let files; try { files = await lsFiles(ctx, 'untracked', ['ls-files', '-z', '--others', '--exclude-standard']); } catch (e) { return gitFail(e); }
      return sensitiveIn(ctx, files).map((f) => ({ resource: f.rel, detail: `${f.kind}, untracked and not ignored.` }));
    },
  }),

  rule({
    id: 'repo-git-commit-signing', area: 'git', severity: 'low',
    title: 'Recent commits are not signed',
    description: 'Some of the latest commits on the current branch carry no GPG / SSH / S/MIME signature, so nothing ties them to the identity in their author field. This check reads whether a signature is present; it does not verify it.',
    remediation: 'Sign commits (git config commit.gpgsign true with a GPG, SSH or Sigstore key) and have the hosting platform mark them verified; require signed commits on protected branches.',
    async evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      const n = Math.max(1, Math.min(Number(ctx.opts.maxCommits) || 200, 1000));
      let raw;
      try { raw = await ctx.git(['log', `--max-count=${n}`, '--format=raw', '--no-color', 'HEAD', '--']); } catch (e) { return /does not have any commits|unknown revision|bad default revision/i.test(e.message) ? na('the repository has no commits yet') : gitFail(e); }
      let total = 0, signed = 0, inHeader = false;
      for (const line of raw.split('\n')) {
        if (line.startsWith('commit ')) { total++; inHeader = true; continue; }
        if (inHeader && line === '') { inHeader = false; continue; }
        if (inHeader && /^gpgsig(?:-sha256)? /.test(line)) signed++;
      }
      if (!total) return na('the repository has no commits yet');
      if (signed === total) return [];
      const gpg = (ctx.config() || []).filter((e) => e.section === 'commit' && e.key === 'gpgsign').map((e) => cfgBool(e.value)).pop();
      return [{ resource: 'git:commit-signing', detail: `${total - signed} of the last ${total} commit(s) on HEAD have no signature${gpg === true ? ' (commit.gpgsign is on in this clone now)' : ''}${ctx.isShallow() ? '; this is a shallow clone, older commits are not visible' : ''}.` }];
    },
  }),

  rule({
    id: 'repo-git-history-secrets', area: 'git', severity: 'high',
    title: 'Secret found in git history',
    description: 'A credential-shaped value was added in an earlier commit (it may since have been deleted from the files). Anyone with a clone has it, so it must be treated as exposed.',
    remediation: 'Revoke and rotate the credential first — rewriting history does not un-leak it. Then remove it from history (git filter-repo) if the repository is shared, and move the value to a secret manager.',
    cap: 50,
    async evaluate(ctx) {
      const g = needRepo(ctx); if (g) return g;
      const maxCommits = Math.max(1, Math.min(Number(ctx.opts.maxCommits) || 500, 20000));
      let r; try { r = await scanGitHistory(ctx.root, { maxCommits }); } catch (e) { return gitFail(e); }
      if (!r.commitsScanned) return na('the repository has no commits yet');
      if (r.incomplete && !r.findings.length) return unassessed(`${r.skipped.length} file(s) were too large to scan in full`);
      const seen = new Set(), out = [];
      for (const f of r.findings) {
        if (seen.has(f.fingerprint)) continue;
        seen.add(f.fingerprint);
        out.push({
          resource: `git:history:${String(f.commit || '').slice(0, 7)}:${f.file_path}:${f.line}`,
          severity: ['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : 'high',
          detail: `${f.secret_type || f.title} (${f.match_preview || 'redacted'}) added in ${String(f.commit || '').slice(0, 7)}${f.author ? ` by ${f.author}` : ''}${f.commit_date ? ` on ${String(f.commit_date).slice(0, 10)}` : ''}; scanned the latest ${r.commitsScanned} commit(s)${r.shallow ? ', shallow clone' : ''}.`,
        });
      }
      return out;
    },
  }),

  rule({
    id: 'repo-git-dependency-updates', area: 'git', severity: 'low',
    title: 'No automated dependency or action updates',
    description: 'The repository has no Dependabot or Renovate configuration (or Dependabot does not cover the GitHub Actions the workflows use), so vulnerable or compromised dependencies and pinned actions are only updated when someone remembers.',
    remediation: 'Add .github/dependabot.yml with the ecosystems you use and "github-actions" (or a Renovate config) so updates, including SHA-pinned actions, arrive as reviewable pull requests.',
    evaluate(ctx) {
      const manifests = ['package.json', 'requirements.txt', 'pyproject.toml', 'go.mod', 'Cargo.toml', 'pom.xml', 'build.gradle', 'Gemfile', 'composer.json', 'Dockerfile', 'pubspec.yaml', 'Package.swift'].filter((m) => ctx.exists(m));
      const usesActions = ctx.osvUses().length > 0;
      if (!manifests.length && !usesActions) return na('no dependency manifest and no third-party action found');
      if (['renovate.json', 'renovate.json5', '.renovaterc', '.renovaterc.json', '.github/renovate.json', '.github/renovate.json5'].some((f) => ctx.exists(f))) return [];
      const dep = ['.github/dependabot.yml', '.github/dependabot.yaml'].find((f) => ctx.exists(f));
      if (!dep) return [{ resource: 'repository:dependabot', detail: `Found ${[...manifests, ...(usesActions ? ['third-party actions'] : [])].slice(0, 5).join(', ')} but no .github/dependabot.yml or Renovate config.` }];
      if (!usesActions) return [];
      try {
        const doc = parseYaml(fs.readFileSync(path.join(ctx.root, dep), 'utf8'));
        const eco = (Array.isArray(doc && doc.updates) ? doc.updates : []).map((u) => String(u && u['package-ecosystem'])).filter(Boolean);
        if (!eco.includes('github-actions')) return [{ resource: dep, detail: `${dep} lists ${eco.join(', ') || 'no ecosystem'} but not "github-actions", which the workflows use.` }];
      } catch (e) { return unassessed(`${dep} could not be parsed: ${e.message}`); }
      return [];
    },
  }),

  rule({
    id: 'repo-git-security-policy', area: 'git', severity: 'low',
    title: 'No security policy (SECURITY.md)',
    description: 'There is no SECURITY.md saying how to report a vulnerability, so a researcher who finds one has nowhere private to send it and may disclose it publicly.',
    remediation: 'Add a SECURITY.md (root, .github/ or docs/) with a contact or the private vulnerability-reporting link and the versions you support.',
    evaluate(ctx) {
      if (['SECURITY.md', '.github/SECURITY.md', 'docs/SECURITY.md', 'SECURITY'].some((f) => ctx.exists(f))) return [];
      return [{ resource: 'repository:SECURITY.md', detail: 'Looked in the root, .github/ and docs/.' }];
    },
  }),

  rule({
    id: 'repo-git-codeowners', area: 'git', severity: 'low',
    title: 'No CODEOWNERS file',
    description: 'Without a CODEOWNERS file nobody is automatically asked to review changes to sensitive paths (workflows, build scripts, dependency manifests), and "require review from code owners" cannot be enforced.',
    remediation: 'Add .github/CODEOWNERS and assign owners to at least .github/, the build and release scripts and the dependency files.',
    evaluate(ctx) {
      if (['CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS'].some((f) => ctx.exists(f))) return [];
      return [{ resource: 'repository:CODEOWNERS', detail: 'Looked in the root, .github/ and docs/.' }];
    },
  }),
];
