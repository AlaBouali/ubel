'use strict';
// context.js — everything the ubel-repo checks look at, gathered lazily and once: the repository (root, git directory, config,
// remotes, submodules), the workflow files and the `uses:` references in them, the OSV advisories for those actions and, with a
// token, the GitHub API client. A check asks the context; it never reads the world itself.

import fs from 'node:fs';
import path from 'node:path';
import { findRepoRoot, parseGitConfig, parseRemoteUrl, runGit } from './git.js';
import { loadWorkflowFiles, modelOf, usesOf } from './workflows.js';
import { lookupActionAdvisories } from './osv.js';
import { apiBaseFor } from './github.js';

const memo = (obj, key, fn) => { if (!(key in obj._m)) obj._m[key] = fn(); return obj._m[key]; };

export class RepoContext {
  /**
   * @param {{start:string, opts:{offline?:boolean, repo?:string, remote?:string, branch?:string, apiUrl?:string, maxCommits?:number, timeoutMs?:number}, log?:Function}} p
   */
  constructor({ start, opts = {}, log = () => {} }) {
    this._m = {};
    this.opts = opts; this.log = log;
    this.start = path.resolve(start);
    this.repo = findRepoRoot(this.start);
    this.root = this.repo ? this.repo.root : this.start;
    this.isRepo = !!this.repo;
    this.gh = null;   // GitHubClient, set by the CLI when a token was given
    this.githubNote = null;
  }

  rel(p) { return path.relative(this.root, p).split(path.sep).join('/'); }
  exists(rel) { try { return fs.existsSync(path.join(this.root, rel)); } catch { return false; } }

  /** Runs a read-only git command in the repository. */
  git(args, o) { return runGit(args, this.root, o); }

  // ── repository ───────────────────────────────────────────────────────────

  /** Parsed .git/config (the common directory's config for a linked worktree), or null when this is not a repository. */
  config() {
    return memo(this, 'config', () => {
      if (!this.repo) return null;
      try { return parseGitConfig(fs.readFileSync(path.join(this.repo.commonDir, 'config'), 'utf8')); } catch { return []; }
    });
  }

  /** Parsed .gitmodules ([] when there is none). */
  modules() {
    return memo(this, 'modules', () => {
      try { return parseGitConfig(fs.readFileSync(path.join(this.root, '.gitmodules'), 'utf8')); } catch { return []; }
    });
  }

  /** [{ name, url, pushurl, parsed }] from the config's [remote "…"] sections. */
  remotes() {
    return memo(this, 'remotes', () => {
      const cfg = this.config() || [];
      const names = [...new Set(cfg.filter((e) => e.section === 'remote' && e.subsection).map((e) => e.subsection))];
      return names.map((name) => {
        const url = cfg.filter((e) => e.section === 'remote' && e.subsection === name && e.key === 'url').map((e) => String(e.value)).pop() || null;
        const pushurl = cfg.filter((e) => e.section === 'remote' && e.subsection === name && e.key === 'pushurl').map((e) => String(e.value)).pop() || null;
        return { name, url, pushurl, parsed: url ? parseRemoteUrl(url) : null };
      });
    });
  }

  /** The GitHub repository this scan is about: --repo, else the chosen remote. { host, owner, repo, source } or null. */
  slug() {
    return memo(this, 'slug', () => {
      const remotes = this.remotes();
      const wanted = this.opts.remote ? remotes.find((r) => r.name === this.opts.remote) : (remotes.find((r) => r.name === 'origin') || remotes[0]);
      if (this.opts.repo) {
        const r = String(this.opts.repo).trim();
        const p = /^[\w.-]+\/[\w.-]+$/.test(r) ? { host: (wanted && wanted.parsed && wanted.parsed.host) || 'github.com', owner: r.split('/')[0], repo: r.split('/')[1] } : parseRemoteUrl(r);
        return p && p.owner && p.repo ? { host: p.host, owner: p.owner, repo: p.repo.replace(/\.git$/i, ''), source: '--repo' } : null;
      }
      if (!wanted || !wanted.parsed || !wanted.parsed.owner || !wanted.parsed.repo || wanted.parsed.scheme === 'file') return null;
      return { host: wanted.parsed.host, owner: wanted.parsed.owner, repo: wanted.parsed.repo, source: `remote "${wanted.name}"` };
    });
  }

  apiBase() { const s = this.slug(); return apiBaseFor(s && s.host, this.opts.apiUrl); }

  /** The branch HEAD points at (read from .git/HEAD), or null when detached / unknown. */
  headBranch() {
    return memo(this, 'head', () => {
      if (!this.repo) return null;
      try { const m = fs.readFileSync(path.join(this.repo.gitDir, 'HEAD'), 'utf8').match(/^ref:\s*refs\/heads\/(.+)\s*$/m); return m ? m[1] : null; } catch { return null; }
    });
  }

  isShallow() { return !!this.repo && fs.existsSync(path.join(this.repo.commonDir, 'shallow')); }

  // ── workflows ────────────────────────────────────────────────────────────

  workflows() { return memo(this, 'wf', () => loadWorkflowFiles(this.root)); }
  models() { return memo(this, 'models', () => this.workflows().files.filter((f) => !f.parseError).map(modelOf)); }
  /** Every `uses:` reference of every workflow / composite action. */
  uses() { return memo(this, 'uses', () => this.models().flatMap(usesOf)); }

  // ── OSV ──────────────────────────────────────────────────────────────────

  /** Third-party action references (what OSV can be asked about). */
  osvUses() { return this.uses().filter((u) => u.kind === 'action' && u.name && u.owner && u.repo); }

  /** OSV advisories of the actions in use (memoised promise; rejects with OsvError when the lookup cannot be completed). */
  advisories() {
    return memo(this, 'osv', () => lookupActionAdvisories(this.osvUses(), { timeoutMs: this.opts.timeoutMs || 30000, log: this.log }));
  }

  // ── GitHub ───────────────────────────────────────────────────────────────

  /** GET /repos/{owner}/{repo} (memoised). */
  repoInfo() {
    return memo(this, 'repoInfo', async () => {
      const s = this.slug();
      const r = await this.gh.get(`/repos/${encodeURIComponent(s.owner)}/${encodeURIComponent(s.repo)}`);
      this._infoResult = r;   // read synchronously by the CLI's notes()
      return r;
    });
  }
  repoPath(suffix = '') { const s = this.slug(); return `/repos/${encodeURIComponent(s.owner)}/${encodeURIComponent(s.repo)}${suffix}`; }
}
