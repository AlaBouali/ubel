'use strict';
// Rules about settings that live on GitHub, not in the repository: branch protection, Actions defaults, security features,
// environments, deploy keys, open secret-scanning alerts. They run only with --github-token, through read-only GET calls.
//   no token / --offline    the rule is "not applicable" and the report says so (it was not looked at);
//   a call GitHub refuses   the rule is "not assessed" with GitHub's own reason (a missing permission, a rate limit …),
//                           so a refused call is never read as "nothing wrong".

import { rule, na, unassessed } from './util.js';
import { describe } from '../lib/github.js';

const cache = new WeakMap();
const once = (ctx, key, fn) => {
  if (!cache.has(ctx)) cache.set(ctx, {});
  const c = cache.get(ctx);
  if (!(key in c)) c[key] = Promise.resolve().then(fn);
  return c[key];
};
const slugOf = (ctx) => { const s = ctx.slug(); return `${s.owner}/${s.repo}`; };
const res = (ctx, thing) => `github:${slugOf(ctx)}:${thing}`;

/** null when the rule may call the API; otherwise the na() / unassessed() result to return. */
async function gate(ctx) {
  if (ctx.opts.offline) return na('--offline: GitHub was not queried');
  if (!ctx.opts.hasToken) return na('needs --github-token: this is a setting stored on GitHub, not in the repository');
  if (!ctx.gh) return unassessed(ctx.githubNote || 'the GitHub API client could not be set up');
  if (!ctx.slug()) return unassessed('the GitHub repository could not be determined from the git remotes; pass --repo owner/name');
  let info; try { info = await ctx.repoInfo(); } catch (e) { return unassessed(`GitHub could not be reached: ${e.message}`); }
  if (info.status !== 200) return unassessed(describe(info, `repository ${slugOf(ctx)}`));
  return null;
}

/** GET with network errors turned into a result. */
const call = async (ctx, p, q) => { try { return await ctx.gh.get(ctx.repoPath(p), q); } catch (e) { return { status: 0, message: e.message, body: null }; } };
const callAll = async (ctx, p, q) => { try { return await ctx.gh.getAll(ctx.repoPath(p), q); } catch (e) { return { status: 0, message: e.message, body: null, items: null }; } };

// ── branch protection ──────────────────────────────────────────────────────

function branchOf(ctx, info) { return ctx.opts.branch || (info.body && info.body.default_branch) || ctx.headBranch() || 'main'; }

/** Classic branch protection and the rulesets that apply to the default branch, read once. */
function protection(ctx) {
  return once(ctx, 'protection', async () => {
    const info = await ctx.repoInfo();
    const branch = branchOf(ctx, info);
    const enc = encodeURIComponent(branch);
    const classicRes = await call(ctx, `/branches/${enc}/protection`);
    const rulesRes = await call(ctx, `/rules/branches/${enc}`);
    const classic = classicRes.status === 200 ? { state: 'protected', body: classicRes.body }
      : classicRes.status === 404 && /not protected/i.test(classicRes.message || '') ? { state: 'none' }
      : { state: 'unknown', reason: describe(classicRes, `classic branch protection of ${branch}`) };
    const rules = rulesRes.status === 200 && Array.isArray(rulesRes.body) ? { state: 'known', list: rulesRes.body }
      : { state: 'unknown', reason: describe(rulesRes, `rulesets for ${branch}`) };
    return { branch, classic, rules };
  });
}
const ruleTypes = (p) => (p.rules.state === 'known' ? p.rules.list.map((r) => r.type) : []);
const isProtected = (p) => p.classic.state === 'protected' || ruleTypes(p).length > 0;
/** na() / unassessed() when the protection state cannot support a verdict about a detail, else null. */
function needProtected(p) {
  if (isProtected(p)) return null;
  if (p.classic.state === 'none' && p.rules.state === 'known') return na(`the default branch (${p.branch}) has no protection at all; see repo-gh-branch-unprotected`);
  return unassessed([p.classic.state === 'unknown' ? p.classic.reason : null, p.rules.state === 'unknown' ? p.rules.reason : null].filter(Boolean).join('; ') || 'branch protection could not be read');
}

const base = { area: 'github' };

export default [
  rule({
    ...base, id: 'repo-gh-branch-unprotected', severity: 'high',
    title: 'Default branch has no protection',
    description: 'Neither a branch-protection rule nor a ruleset applies to the default branch, so anyone with write access can push to it directly, rewrite it or delete it, and nothing requires review or passing checks before code reaches it (and, through it, the release and deploy pipelines).',
    remediation: 'Add a ruleset (or branch-protection rule) for the default branch: require a pull request with at least one approval, required status checks, and block force pushes and deletion.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx);
      if (isProtected(p)) return [];
      if (p.classic.state === 'none' && p.rules.state === 'known') return [{ resource: res(ctx, `branch/${p.branch}`), detail: `No protection rule and no ruleset applies to "${p.branch}".` }];
      return unassessed([p.classic.state === 'unknown' ? p.classic.reason : null, p.rules.state === 'unknown' ? p.rules.reason : null].filter(Boolean).join('; '));
    },
  }),

  rule({
    ...base, id: 'repo-gh-branch-no-reviews', severity: 'medium',
    title: 'Default branch does not require pull-request approval',
    description: 'Changes can reach the default branch without an approving review, so one compromised or careless account is enough to change what ships.',
    remediation: 'Require a pull request with at least one approving review (two for sensitive repositories), dismiss stale approvals on new commits and require review from code owners.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx); const n = needProtected(p); if (n) return n;
      const classic = p.classic.state === 'protected' && p.classic.body.required_pull_request_reviews && Number(p.classic.body.required_pull_request_reviews.required_approving_review_count) >= 1;
      const viaRules = p.rules.state === 'known' && p.rules.list.some((r) => r.type === 'pull_request' && Number((r.parameters || {}).required_approving_review_count) >= 1);
      if (classic || viaRules) return [];
      if (p.rules.state === 'unknown' || p.classic.state === 'unknown') return unassessed([p.classic.reason, p.rules.reason].filter(Boolean).join('; '));
      return [{ resource: res(ctx, `branch/${p.branch}`), detail: `"${p.branch}" is protected but requires no approving review.` }];
    },
  }),

  rule({
    ...base, id: 'repo-gh-branch-force-push', severity: 'high',
    title: 'Default branch allows force pushes or deletion',
    description: 'History of the default branch can be rewritten or the branch deleted by anyone with push access, which removes the audit trail and lets a change be hidden after review.',
    remediation: 'Block force pushes and deletions on the default branch (ruleset rules "Restrict deletions" and "Block force pushes", or the matching branch-protection options).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx); const n = needProtected(p); if (n) return n;
      if (p.rules.state === 'unknown' || p.classic.state === 'unknown') return unassessed([p.classic.reason, p.rules.reason].filter(Boolean).join('; '));
      const cb = p.classic.state === 'protected' ? p.classic.body : null;
      const noForce = (cb && cb.allow_force_pushes && cb.allow_force_pushes.enabled === false) || ruleTypes(p).includes('non_fast_forward');
      const noDelete = (cb && cb.allow_deletions && cb.allow_deletions.enabled === false) || ruleTypes(p).includes('deletion');
      const out = [];
      if (!noForce) out.push({ resource: res(ctx, `branch/${p.branch}`), detail: `Force pushes to "${p.branch}" are allowed.` });
      if (!noDelete) out.push({ resource: res(ctx, `branch/${p.branch}:deletion`), detail: `"${p.branch}" can be deleted.` });
      return out;
    },
  }),

  rule({
    ...base, id: 'repo-gh-branch-no-status-checks', severity: 'medium',
    title: 'Default branch does not require status checks',
    description: 'Merging is not gated on CI passing, so code that fails its tests or security scans can reach the default branch.',
    remediation: 'Require the CI and security-scan checks to pass (and the branch to be up to date) before merging.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx); const n = needProtected(p); if (n) return n;
      if (p.rules.state === 'unknown' || p.classic.state === 'unknown') return unassessed([p.classic.reason, p.rules.reason].filter(Boolean).join('; '));
      const rsc = p.classic.state === 'protected' ? p.classic.body.required_status_checks : null;
      const classic = rsc && ((rsc.contexts || []).length || (rsc.checks || []).length);
      if (classic || ruleTypes(p).includes('required_status_checks')) return [];
      return [{ resource: res(ctx, `branch/${p.branch}:status-checks`), detail: `"${p.branch}" is protected but no status check is required.` }];
    },
  }),

  rule({
    ...base, id: 'repo-gh-branch-admins-bypass', severity: 'low',
    title: 'Branch protection does not apply to administrators',
    description: 'Repository administrators can push to the protected branch and merge without review or checks, so a single compromised administrator token bypasses every control.',
    remediation: 'Turn on "Do not allow bypassing the above settings" (enforce for administrators) and keep bypass lists to the smallest set of actors.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx);
      if (p.classic.state === 'none' && p.rules.state === 'known') return na('no classic branch protection applies');
      if (p.classic.state === 'unknown') return unassessed(p.classic.reason);
      if (p.classic.state === 'none') return na('no classic branch protection applies (rulesets define their own bypass list)');
      const ea = p.classic.body.enforce_admins;
      if (ea && ea.enabled === false) return [{ resource: res(ctx, `branch/${p.branch}:admins`), detail: `"${p.branch}" protection is not enforced for administrators.` }];
      return [];
    },
  }),

  // ── Actions settings ─────────────────────────────────────────────────────

  rule({
    ...base, id: 'repo-gh-actions-token-default-write', severity: 'medium',
    title: 'Workflows get a read-write GITHUB_TOKEN by default',
    description: 'The repository\'s default workflow permission is "read and write", so every workflow (and every action in it) that does not set permissions: itself gets write access to contents, packages and more.',
    remediation: 'Settings → Actions → General → Workflow permissions: choose "Read repository contents and packages permissions", and grant write scopes per job in the workflow file.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await once(ctx, 'wfperms', () => call(ctx, '/actions/permissions/workflow'));
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : unassessed(describe(r, 'Actions workflow permissions (needs Administration: read)'));
      return r.body.default_workflow_permissions === 'write' ? [{ resource: res(ctx, 'actions-token-defaults'), detail: 'default_workflow_permissions is "write".' }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-actions-can-approve-prs', severity: 'medium',
    title: 'Workflows may approve pull requests',
    description: '"Allow GitHub Actions to create and approve pull requests" is on, so a workflow (or code that runs inside one) can approve a pull request and satisfy a required review on its own.',
    remediation: 'Turn the option off (Settings → Actions → General → Workflow permissions) unless an automation genuinely needs it, and never let the approving identity also author the change.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await once(ctx, 'wfperms', () => call(ctx, '/actions/permissions/workflow'));
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : unassessed(describe(r, 'Actions workflow permissions (needs Administration: read)'));
      return r.body.can_approve_pull_request_reviews === true ? [{ resource: res(ctx, 'actions-approve-prs'), detail: 'can_approve_pull_request_reviews is true.' }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-actions-allow-all', severity: 'low',
    title: 'Any action from anywhere may run',
    description: 'The repository allows every GitHub Action and reusable workflow, so a single pull request that adds one can run unreviewed third-party code with the workflow\'s permissions.',
    remediation: 'Settings → Actions → General: allow only actions from your organisation, GitHub and an explicit allow-list (and require full-length commit SHA pinning where offered).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await once(ctx, 'actperms', () => call(ctx, '/actions/permissions'));
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : unassessed(describe(r, 'Actions permissions (needs Administration: read)'));
      if (r.body.enabled === false) return na('GitHub Actions is disabled for this repository');
      return r.body.allowed_actions === 'all' ? [{ resource: res(ctx, 'allowed-actions'), detail: 'allowed_actions is "all".' }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-fork-pr-approval', severity: 'low',
    title: 'Workflow runs from fork pull requests need little approval',
    description: 'Only first-time contributors who are new to GitHub need approval before their pull request runs workflows; anyone with an older account can trigger runs (and consume runners or probe secrets of misconfigured workflows).',
    remediation: 'Require approval for all outside collaborators (Settings → Actions → General → Fork pull request workflows).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await call(ctx, '/actions/permissions/fork-pr-contributor-approval');
      if (r.status === 404) return na('this GitHub version or repository does not expose the fork pull-request approval setting');
      if (r.status !== 200) return unassessed(describe(r, 'fork pull-request approval policy (needs Administration: read)'));
      return r.body.approval_policy === 'first_time_contributors_new_to_github' ? [{ resource: res(ctx, 'fork-pr-approval'), detail: `approval_policy is "${r.body.approval_policy}".` }] : [];
    },
  }),

  // ── security features ────────────────────────────────────────────────────

  rule({
    ...base, id: 'repo-gh-secret-scanning-disabled', severity: 'medium',
    title: 'Secret scanning is disabled',
    description: 'GitHub is not scanning the repository for committed credentials, so a leaked token is only found if someone else finds it first.',
    remediation: 'Settings → Code security: enable secret scanning (free for public repositories; GitHub Secret Protection for private ones).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const sa = (await ctx.repoInfo()).body.security_and_analysis;
      if (!sa || !sa.secret_scanning) return unassessed('the repository record did not include security_and_analysis (the token needs Administration: read on the repository)');
      return sa.secret_scanning.status === 'disabled' ? [{ resource: res(ctx, 'secret-scanning'), detail: 'secret_scanning status is "disabled".' }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-push-protection-disabled', severity: 'medium',
    title: 'Secret-scanning push protection is disabled',
    description: 'Pushes that contain a recognisable credential are not blocked, so the secret reaches the repository (and its history) before anyone is warned.',
    remediation: 'Enable "Push protection" under Settings → Code security so a push containing a supported secret is rejected at the source.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const sa = (await ctx.repoInfo()).body.security_and_analysis;
      if (!sa || !sa.secret_scanning_push_protection) return unassessed('the repository record did not include security_and_analysis (the token needs Administration: read on the repository)');
      return sa.secret_scanning_push_protection.status === 'disabled' ? [{ resource: res(ctx, 'push-protection'), detail: 'secret_scanning_push_protection status is "disabled".' }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-dependabot-alerts-disabled', severity: 'low',
    title: 'Dependabot alerts are disabled',
    description: 'GitHub is not matching the repository\'s dependencies (and actions) against its advisory database, so a newly disclosed vulnerability raises no alert.',
    remediation: 'Settings → Code security: enable the dependency graph and Dependabot alerts (and Dependabot security updates).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await call(ctx, '/vulnerability-alerts');
      if (r.status === 204) return [];
      if (r.status === 404 && /disabled/i.test(String(r.message || ''))) return [{ resource: res(ctx, 'dependabot-alerts'), detail: 'vulnerability alerts are disabled.' }];
      return unassessed(describe(r, 'Dependabot alerts status (needs Administration: read)'));
    },
  }),

  rule({
    ...base, id: 'repo-gh-secret-alerts-open', severity: 'high',
    title: 'Open secret-scanning alerts',
    description: 'GitHub has detected credentials in the repository and the alerts are still open, so the secrets are either still valid and exposed, or nobody has confirmed they were revoked.',
    remediation: 'Revoke each credential at its provider, then close the alert as revoked; do not close alerts as false positives without checking.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await callAll(ctx, '/secret-scanning/alerts', { state: 'open' });
      if (r.status === 404) return na('secret scanning is not enabled for this repository, or its alerts are not visible to this token');
      if (r.status !== 200 || !r.items) return unassessed(describe(r, 'secret-scanning alerts (needs Secret scanning alerts: read)'));
      if (!r.items.length) return [];
      const types = [...new Set(r.items.map((a) => a.secret_type_display_name || a.secret_type).filter(Boolean))];
      return [{ resource: res(ctx, 'secret-scanning-alerts'), detail: `${r.items.length}${r.truncated ? '+' : ''} open alert(s): ${types.slice(0, 5).join(', ')}${types.length > 5 ? ', …' : ''}.` }];
    },
  }),

  // ── environments and keys ────────────────────────────────────────────────

  rule({
    ...base, id: 'repo-gh-environments-unprotected', severity: 'medium',
    title: 'Production-like environment has no required reviewers',
    description: 'A deployment environment whose name suggests production (or release) can be deployed to by any workflow run, without a person approving it, so a compromised workflow reaches production secrets directly.',
    remediation: 'Add required reviewers (and a deployment-branch restriction) to the environment, and keep its secrets in the environment rather than the repository.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await call(ctx, '/environments');
      if (r.status === 404) return na('deployment environments are not available for this repository');
      if (r.status !== 200) return unassessed(describe(r, 'environments'));
      const out = [];
      for (const e of (r.body && r.body.environments) || []) {
        if (!/prod|live|release|deploy/i.test(e.name || '')) continue;
        const reviewers = (e.protection_rules || []).some((x) => x.type === 'required_reviewers');
        if (!reviewers) out.push({ resource: res(ctx, `environment/${e.name}`), detail: `Environment "${e.name}" has no required reviewers${e.deployment_branch_policy ? '' : ' and no deployment-branch restriction'}.` });
      }
      return out;
    },
  }),

  rule({
    ...base, id: 'repo-gh-deploy-keys-write', severity: 'medium',
    title: 'Deploy key with write access',
    description: 'A deploy key can push to the repository without any user behind it: no MFA, no SSO, and it keeps working when people leave. A leaked private key is a direct way to change the code.',
    remediation: 'Remove keys that are no longer used; make the rest read-only, or replace them with a GitHub App or short-lived tokens that can be scoped and audited.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await callAll(ctx, '/keys');
      if (r.status !== 200 || !r.items) return unassessed(describe(r, 'deploy keys (needs Administration: read)'));
      return r.items.filter((k) => k.read_only === false).map((k) => ({ resource: res(ctx, `deploy-key/${k.id}`), detail: `Key "${k.title || k.id}" (added ${String(k.created_at || '').slice(0, 10) || 'unknown'}${k.last_used ? `, last used ${String(k.last_used).slice(0, 10)}` : ''}) can write.` }));
    },
  }),
];
