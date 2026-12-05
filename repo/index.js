'use strict';
// ubel-repo — audit of one git repository: its GitHub Actions workflows, its git posture and, with --github-token, the settings
// GitHub keeps for it. Local by default (nothing leaves the machine except OSV.dev lookups of action names and versions);
// --offline removes even that. Node.js built-ins plus the `git` program (read-only commands) when it is installed.

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { runCli, UsageError } from '../vm/lib/runner.js';
import { rules } from './checks/index.js';
import { REPO_PROFILE } from './profile.js';
import { RepoContext } from './lib/context.js';
import { GitHubClient, checkApiBase } from './lib/github.js';
import { maskUrl } from './lib/git.js';
import { getComplianceForRepoCheck, getFrameworkIdsForRepoCheck } from '../sca/compliance_mappings.js';

const HELP = `
repo-scanner — audit of one git repository: GitHub Actions workflows, git posture and (optionally) GitHub settings

Usage:
  ubel-repo [--path <dir>] [--github-token <token|env:NAME|file:PATH>] [--repo <owner/name>] [--remote <name>]
            [--branch <name>] [--api-url <url>] [--offline] [--max-commits <n>] [--timeout <seconds>]
            [--working-dir <path>] [--min-severity <sev>] [--fail-on <sev|none|N:sev>] [--only …] [--skip …]
            [--allow-partial] [--verbose] [--quiet]

By default the scan is local: it reads the repository the tool is run in (the git working tree that contains the current
folder, or --path), its .github/workflows files and composite actions, .git/config, .gitmodules and read-only git output.
The only network traffic is the OSV.dev lookup of the third-party actions in use (action names, release tags and commit hashes;
UBEL_OSV_ENDPOINT points it at a mirror). --offline removes that too: the checks that need it are then not applicable.

Settings stored on GitHub (branch protection, Actions defaults, secret scanning, environments, deploy keys) can only be read
with a token. Give one with --github-token and those checks run through read-only GET requests; without it they are reported
as not applicable, and a call GitHub refuses (missing permission, rate limit) makes its check "not assessed" (exit 3).

Options:
  --path <dir>                 Repository folder (default: the current folder). Reports go to --working-dir, which defaults to it.
  --github-token <token>       A GitHub token. Prefer env:NAME (read the token from environment variable NAME, e.g. env:GITHUB_TOKEN)
                               or file:PATH: a literal token on the command line is visible in the process list. Read-only access
                               to the repository is enough (see repo/README.md for the permissions each check needs).
  --repo <owner/name>          The GitHub repository, when it cannot be taken from the remotes
  --remote <name>              The git remote to take the GitHub repository from (default: origin)
  --branch <name>              Branch whose protection is checked (default: the repository's default branch)
  --api-url <url>              GitHub API base for GitHub Enterprise Server (https://HOST/api/v3); $UBEL_GITHUB_API_URL also works
  --offline                    Make no network request at all (no OSV.dev, no GitHub)
  --max-commits <n>            Commits of history to inspect (default 500 for secrets, 200 for signatures; signatures stop at 1000)
  --timeout <seconds>          Per-request timeout (default 30)
`;

const spec = {
  cli: 'ubel-repo',
  tag: 'repo',
  profile: REPO_PROFILE,
  heading: 'Repository Security Scan Summary',
  help: HELP,
  flags: {
    '--path': { key: 'path', value: true },
    '--github-token': { key: 'githubToken', value: true },
    '--repo': { key: 'repo', value: true },
    '--remote': { key: 'remote', value: true },
    '--branch': { key: 'branch', value: true },
    '--api-url': { key: 'apiUrl', value: true },
    '--offline': { key: 'offline', value: false },
    '--max-commits': { key: 'maxCommits', value: true, number: true },
    '--timeout': { key: 'timeout', value: true, number: true },
  },
  async catalogue() { return { rules }; },

  async prepare(args, log) {
    const start = path.resolve(args.path || process.cwd());
    let st; try { st = fs.statSync(start); } catch { st = null; }
    if (!st || !st.isDirectory()) throw new UsageError(`--path ${args.path || start}: not a directory`);
    if (args.maxCommits !== undefined && !(args.maxCommits >= 1)) throw new UsageError('--max-commits must be a positive number');

    // ── token: env:NAME | file:PATH | literal. Never stored, never printed. ──
    let token = null, tokenSource = null;
    if (args.githubToken !== undefined) {
      const v = String(args.githubToken);
      if (v.startsWith('env:')) {
        const name = v.slice(4);
        token = (process.env[name] || '').trim();
        if (!token) throw new UsageError(`--github-token ${v}: the environment variable ${name} is empty or not set`);
        tokenSource = `environment variable ${name}`;
      } else if (v.startsWith('file:')) {
        try { token = fs.readFileSync(v.slice(5), 'utf8').trim(); } catch (e) { throw new UsageError(`--github-token ${v}: ${e.code === 'ENOENT' ? 'file not found' : e.message}`); }
        if (!token) throw new UsageError(`--github-token ${v}: the file is empty`);
        tokenSource = `file ${v.slice(5)}`;
      } else {
        token = v.trim();
        if (!token) throw new UsageError('--github-token requires a token');
        tokenSource = 'command line';
      }
    }

    const offline = !!args.offline;
    const ctx = new RepoContext({
      start, log,
      opts: { offline, repo: args.repo, remote: args.remote, branch: args.branch, apiUrl: args.apiUrl || process.env.UBEL_GITHUB_API_URL || null, maxCommits: args.maxCommits, timeoutMs: (args.timeout || 30) * 1000, hasToken: !!token && !offline },
    });

    if (token && !offline) {
      const slug = ctx.slug(), base = ctx.apiBase();
      if (!base) ctx.githubNote = `the remote host "${slug ? slug.host : 'unknown'}" is not github.com: pass --api-url (for GitHub Enterprise Server https://HOST/api/v3)`;
      else {
        const bad = checkApiBase(base);
        if (bad) throw new UsageError(`--api-url: ${bad}`);
        ctx.gh = new GitHubClient({ token, apiBase: base, timeoutMs: (args.timeout || 30) * 1000 });
      }
    }

    const wf = ctx.workflows();
    const slug = ctx.slug();
    log(`Repository: ${ctx.root}${ctx.isRepo ? '' : ' (not a git repository)'}; ${wf.files.length} workflow / action file(s)`);
    let head = null;
    if (ctx.isRepo) { try { head = (await ctx.git(['rev-parse', 'HEAD'])).trim() || null; } catch { head = null; } }

    const githubRules = rules.filter((r) => r.area === 'github').length;
    const target = {
      subject: slug ? `${slug.owner}/${slug.repo}` : path.basename(ctx.root),
      source: ctx.gh ? 'local+github' : 'local',
      root: ctx.root, is_git_repository: ctx.isRepo, branch: ctx.headBranch(), head_commit: head, shallow: ctx.isShallow(),
      remote: slug ? { host: slug.host, owner: slug.owner, repo: slug.repo, from: slug.source } : null,
      workflow_files: wf.files.filter((f) => f.kind === 'workflow').length, action_files: wf.files.filter((f) => f.kind === 'action').length,
      actions_used: new Set(ctx.osvUses().map((u) => u.name)).size,
      github_checks: offline ? 'skipped (--offline)' : (ctx.gh ? 'requested (read-only API calls)' : (token ? 'could not start' : 'not requested (no --github-token)')),
      osv_lookup: offline ? 'skipped (--offline)' : 'OSV.dev (ecosystem "GitHub Actions")',
      ...(ctx.gh ? { github_api: ctx.apiBase() } : {}),
      scopes_scanned: wf.files.map((f) => f.rel),
    };

    return {
      ctx, rules, target,
      deps: { complianceFor: getComplianceForRepoCheck, frameworksFor: getFrameworkIdsForRepoCheck },
      options: { offline, max_commits: args.maxCommits || null, github_token: tokenSource ? `provided (${tokenSource})` : 'not provided', ...(args.repo ? { repo: args.repo } : {}), ...(args.branch ? { branch: args.branch } : {}) },
      close: () => { if (ctx.gh) ctx.gh.close(); },
      notes: () => {
        const n = [];
        for (const e of wf.parseErrors) n.push(`${e.file} could not be parsed (${e.message}); its workflow checks did not see it.`);
        for (const s of wf.skipped) n.push(`${s.file} was not read: ${s.reason}.`);
        if (!ctx.isRepo) n.push('The folder is not inside a git repository (no .git found): the git checks are not applicable; only the workflow files were scanned.');
        if (ctx.isShallow()) n.push('This is a shallow clone: history-based checks (signatures, secrets in history) only see the commits that were fetched. Fetch the full history (git fetch --unshallow, or fetch-depth: 0 in actions/checkout) for a complete result.');
        if (offline) n.push('--offline: no network request was made, so the OSV.dev advisory checks and every GitHub-side check were not run.');
        else if (!token) n.push(`${githubRules} GitHub-side checks (branch protection, Actions defaults, secret scanning, environments, deploy keys …) and the action pin-vs-tag check were not run: no --github-token was given. They are listed as not applicable, not as passed.`);
        if (token && offline) n.push('--github-token was ignored because of --offline.');
        if (tokenSource === 'command line') n.push('The GitHub token was given on the command line, where other users of the machine can see it in the process list; prefer --github-token env:NAME.');
        if (ctx.githubNote) n.push(`GitHub-side checks could not start: ${ctx.githubNote}.`);
        if (ctx.gh && ctx.gh.calls) n.push(`GitHub API calls made: ${ctx.gh.calls}${ctx.gh.rate && Number.isFinite(ctx.gh.rate.remaining) ? `; rate limit remaining: ${ctx.gh.rate.remaining}` : ''}.`);
        const info = ctx._infoResult;
        if (info && info.status === 200 && info.body) {
          target.default_branch = info.body.default_branch || null;
          target.visibility = info.body.visibility || (info.body.private ? 'private' : 'public');
          target.archived = !!info.body.archived; target.fork = !!info.body.fork;
        }
        if (slug && ctx.remotes().length) {
          const r = ctx.remotes().find((x) => x.parsed && x.parsed.owner === slug.owner && x.parsed.repo === slug.repo);
          if (r && r.url) target.remote_url = maskUrl(r.url);
        }
        return n;
      },
      sameTarget: (prev) => !prev.target || !prev.target.subject || prev.target.subject === target.subject,
    };
  },
};

async function main(argv = process.argv.slice(2)) {
  const a = [...argv];
  // reports and the .ubel asset folder follow --path unless --working-dir says otherwise
  const i = a.indexOf('--path');
  if (i >= 0 && a[i + 1] && !a.includes('--working-dir')) a.push('--working-dir', a[i + 1]);
  return runCli(spec, a);
}

export { main, spec };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error('Fatal error:', err.stack || err.message); process.exitCode = 1; });
}
