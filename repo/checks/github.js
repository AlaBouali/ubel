'use strict';
// Rules about settings that live on GitHub, not in the repository: branch protection, Actions defaults, security features,
// environments, deploy keys, open secret-scanning alerts. They run only with --github-token, through read-only GET calls.
//   no token / --offline    the rule is "not applicable" and the report says so (it was not looked at);
//   a call GitHub refuses   the rule is "not assessed" with GitHub's own reason (a missing permission, a rate limit …),
//                           so a refused call is never read as "nothing wrong".

import { rule, na, unassessed } from './util.js';
import { describe, planLimited } from '../lib/github.js';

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
      : planLimited(classicRes) ? { state: 'unavailable', reason: classicRes.message }
      : { state: 'unknown', reason: describe(classicRes, `classic branch protection of ${branch}`) };
    const rules = rulesRes.status === 200 && Array.isArray(rulesRes.body) ? { state: 'known', list: rulesRes.body }
      : planLimited(rulesRes) ? { state: 'unavailable', reason: rulesRes.message }
      : { state: 'unknown', reason: describe(rulesRes, `rulesets for ${branch}`) };
    // Workaround for a plan limit: "Upgrade to GitHub Pro or make this repository public" is GitHub saying branch protection and rulesets are not
    // offered for this repository. The plain branch record is not plan-gated and carries a `protected` flag, so ask it: false confirms there is no
    // protection at all (a verified finding, not a skipped check); true means a rule exists whose details GitHub will not show.
    let plan = false;
    if (classic.state === 'unavailable' || rules.state === 'unavailable') {
      plan = true;
      const b = await call(ctx, `/branches/${enc}`);
      if (b.status === 200 && b.body && typeof b.body.protected === 'boolean') {
        if (b.body.protected === false) {
          if (classic.state === 'unavailable') { classic.state = 'none'; classic.via = 'branch'; }
          if (rules.state === 'unavailable') { rules.state = 'known'; rules.list = []; rules.via = 'branch'; }
        } else {
          const why = `the branch is protected, but GitHub does not show its rules for this plan (${classic.reason || rules.reason})`;
          if (classic.state === 'unavailable') { classic.state = 'unknown'; classic.reason = why; }
          if (rules.state === 'unavailable') { rules.state = 'unknown'; rules.reason = why; }
        }
      }
    }
    return { branch, classic, rules, plan };
  });
}
const ruleTypes = (p) => (p.rules.state === 'known' ? p.rules.list.map((r) => r.type) : []);
const isProtected = (p) => p.classic.state === 'protected' || ruleTypes(p).length > 0;
/** True when no protection applies AND that is certain: each source either says "none" / "empty" or is not offered by the plan. */
const certainlyUnprotected = (p) => !isProtected(p) && ['none', 'unavailable'].includes(p.classic.state) && ['known', 'unavailable'].includes(p.rules.state);
const viaBranch = (p) => p.classic.via === 'branch' || p.rules.via === 'branch';
/** na() / unassessed() when the protection state cannot support a verdict about a detail, else null. */
function needProtected(p) {
  if (isProtected(p)) return null;
  if (certainlyUnprotected(p)) return na(`the default branch (${p.branch}) has no protection at all${p.plan ? ' (and its GitHub plan does not offer it)' : ''}; see repo-gh-branch-unprotected`);
  return unassessed([p.classic.state === 'unknown' ? p.classic.reason : null, p.rules.state === 'unknown' ? p.rules.reason : null].filter(Boolean).join('; ') || 'branch protection could not be read');
}

/** A call GitHub refused: na() when the repository's plan simply does not offer the feature, otherwise "not assessed" with GitHub's own reason. */
const refused = (r, what) => (planLimited(r) ? na(`${what}: not offered for this repository on its GitHub plan (${r.message})`) : unassessed(describe(r, what)));

/** The security_and_analysis record: { sa } when present; na() when the token is an administrator but GitHub still omits it (the plan has no such feature); else "not assessed". */
async function securitySettings(ctx, key) {
  const info = await ctx.repoInfo();
  const sa = info.body && info.body.security_and_analysis;
  if (sa && sa[key]) return { sa };
  const admin = info.body && info.body.permissions && info.body.permissions.admin === true;
  return { result: admin
    ? na(`GitHub does not expose "${key}" for this repository although the token administers it: the feature is not offered on its plan`)
    : unassessed('the repository record did not include security_and_analysis (the token needs Administration: read on the repository)') };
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
      if (certainlyUnprotected(p)) {
        const plan = p.plan;
        return [{ resource: res(ctx, `branch/${p.branch}`), detail: `No protection rule and no ruleset applies to "${p.branch}"${plan ? ` (GitHub reports protected: false for the branch, and does not offer branch protection or rulesets for this repository on its current plan)` : ''}.`, ...(plan ? { remediation: 'Branch protection and rulesets are not available for this repository on its current GitHub plan: make the repository public, move it to a plan that includes them (GitHub Pro / Team / Enterprise), or enforce review and checks outside GitHub (for example a server-side hook on a self-hosted remote).' } : {}) }];
      }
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
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : refused(r, 'Actions workflow permissions (needs Administration: read)');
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
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : refused(r, 'Actions workflow permissions (needs Administration: read)');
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
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : refused(r, 'Actions permissions (needs Administration: read)');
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
      if (r.status !== 200) return refused(r, 'fork pull-request approval policy (needs Administration: read)');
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
      const { sa, result } = await securitySettings(ctx, 'secret_scanning'); if (result) return result;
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
      const { sa, result } = await securitySettings(ctx, 'secret_scanning_push_protection'); if (result) return result;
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
      return refused(r, 'Dependabot alerts status (needs Administration: read)');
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
      if (r.status !== 200 || !r.items) return refused(r, 'secret-scanning alerts (needs Secret scanning alerts: read)');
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
      if (r.status !== 200) return refused(r, 'environments');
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
      if (r.status !== 200 || !r.items) return refused(r, 'deploy keys (needs Administration: read)');
      return r.items.filter((k) => k.read_only === false).map((k) => ({ resource: res(ctx, `deploy-key/${k.id}`), detail: `Key "${k.title || k.id}" (added ${String(k.created_at || '').slice(0, 10) || 'unknown'}${k.last_used ? `, last used ${String(k.last_used).slice(0, 10)}` : ''}) can write.` }));
    },
  }),

  // ── more branch rules ────────────────────────────────────────────────────

  rule({
    ...base, id: 'repo-gh-branch-signed-commits', severity: 'low',
    title: 'Default branch does not require signed commits',
    description: 'Commits that reach the default branch need not carry a verified signature, so a commit can be made to look like it came from a maintainer by anyone who can push (or whose token is stolen).',
    remediation: 'Require signed commits in the branch protection rule or ruleset ("Require signed commits") and have contributors sign with a GPG, SSH or S/MIME key.',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx); const n = needProtected(p); if (n) return n;
      if (p.rules.state === 'unknown' || p.classic.state === 'unknown') return unassessed([p.classic.reason, p.rules.reason].filter(Boolean).join('; '));
      const classic = p.classic.state === 'protected' && p.classic.body.required_signatures && p.classic.body.required_signatures.enabled === true;
      if (classic || ruleTypes(p).includes('required_signatures')) return [];
      return [{ resource: res(ctx, `branch/${p.branch}:signed-commits`), detail: `"${p.branch}" is protected but does not require signed commits.` }];
    },
  }),

  rule({
    ...base, id: 'repo-gh-branch-stale-approvals', severity: 'low',
    title: 'Approvals stay valid after new commits are pushed',
    description: 'Approving reviews are not dismissed when new commits are pushed to the pull request, so a change can be approved while harmless and then altered before it is merged.',
    remediation: 'Turn on "Dismiss stale pull request approvals when new commits are pushed" (or the ruleset option) and consider "Require approval of the most recent reviewable push".',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const p = await protection(ctx); const n = needProtected(p); if (n) return n;
      if (p.rules.state === 'unknown' || p.classic.state === 'unknown') return unassessed([p.classic.reason, p.rules.reason].filter(Boolean).join('; '));
      const cr = p.classic.state === 'protected' ? p.classic.body.required_pull_request_reviews : null;
      const pr = p.rules.state === 'known' ? p.rules.list.filter((r) => r.type === 'pull_request') : [];
      if (!cr && !pr.length) return na(`"${p.branch}" requires no pull request; see repo-gh-branch-no-reviews`);
      const dismisses = (cr && cr.dismiss_stale_reviews === true) || pr.some((r) => (r.parameters || {}).dismiss_stale_reviews_on_push === true);
      return dismisses ? [] : [{ resource: res(ctx, `branch/${p.branch}:stale-approvals`), detail: `"${p.branch}" requires reviews but does not dismiss approvals when new commits are pushed.` }];
    },
  }),

  // ── more Actions / security settings ─────────────────────────────────────

  rule({
    ...base, id: 'repo-gh-sha-pinning-not-required', severity: 'low',
    title: 'Repository does not enforce SHA pinning of actions',
    description: 'GitHub can refuse to run any workflow whose actions are not pinned to a full commit SHA, but this repository does not turn that on, so one unpinned "uses:" added in a pull request is enough to run a movable tag with the workflow\'s secrets.',
    remediation: 'Settings → Actions → General → "Require actions to be pinned to a full-length commit SHA" (organisation policy, or the repository setting where offered).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      if (!ctx.osvUses().length) return na('the workflows use no third-party action');
      const r = await once(ctx, 'actperms', () => call(ctx, '/actions/permissions'));
      if (r.status !== 200) return r.status === 404 ? na('GitHub Actions is not enabled for this repository') : refused(r, 'Actions permissions (needs Administration: read)');
      if (r.body.enabled === false) return na('GitHub Actions is disabled for this repository');
      if (typeof r.body.sha_pinning_required !== 'boolean') return na('this GitHub version does not expose the SHA-pinning policy');
      return r.body.sha_pinning_required ? [] : [{ resource: res(ctx, 'sha-pinning-required'), detail: 'sha_pinning_required is false.' }];
    },
  }),

  rule({
    ...base, id: 'repo-gh-private-vuln-reporting', severity: 'low',
    title: 'Private vulnerability reporting is disabled',
    description: 'A public repository without private vulnerability reporting gives a researcher no confidential way to report a flaw from GitHub, so they may open a public issue or disclose it elsewhere.',
    remediation: 'Settings → Code security → "Private vulnerability reporting": enable it (and keep a SECURITY.md that says how reports are handled).',
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const info = await ctx.repoInfo();
      if (info.body && (info.body.private === true || info.body.visibility === 'private' || info.body.visibility === 'internal')) return na('the repository is not public: nobody outside the organisation can report to it');
      if (info.body && info.body.archived) return na('the repository is archived');
      const r = await call(ctx, '/private-vulnerability-reporting');
      if (r.status === 404) return na('this GitHub version does not offer private vulnerability reporting');
      if (r.status !== 200 || !r.body) return refused(r, 'private vulnerability reporting status');
      return r.body.enabled === false ? [{ resource: res(ctx, 'private-vulnerability-reporting'), detail: `Disabled${ctx.exists('SECURITY.md') || ctx.exists('.github/SECURITY.md') ? ' (a SECURITY.md exists)' : ' and there is no SECURITY.md either'}.` }] : [];
    },
  }),

  rule({
    ...base, id: 'repo-gh-dependabot-alerts-open', severity: 'high',
    title: 'Open critical or high Dependabot alerts',
    description: 'GitHub has matched dependencies of this repository against published advisories and the alerts are still open: a known-vulnerable (or malicious) package version is in use and nobody has fixed or dismissed it.',
    remediation: 'Update each package to the patched version listed (Dependabot security updates can open the pull request), or dismiss the alert with a reason if the code path is not used.',
    cap: 100,
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await callAll(ctx, '/dependabot/alerts', { state: 'open' });
      if (r.status === 404) return na('Dependabot alerts are not enabled for this repository, or are not visible to this token');
      if (r.status !== 200 || !r.items) return refused(r, 'Dependabot alerts (needs Dependabot alerts: read)');
      const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
      const by = new Map();
      for (const a of r.items) {
        const sev = String((a.security_advisory && a.security_advisory.severity) || (a.security_vulnerability && a.security_vulnerability.severity) || '').toLowerCase();
        if (sev !== 'critical' && sev !== 'high') continue;
        const pkg = (a.dependency && a.dependency.package) || (a.security_vulnerability && a.security_vulnerability.package) || {};
        const key = `${pkg.ecosystem || 'unknown'}/${pkg.name || 'unknown'}`;
        const e = by.get(key) || { sev, ids: [], patched: new Set(), manifest: (a.dependency && a.dependency.manifest_path) || null };
        if ((RANK[sev] ?? 9) < (RANK[e.sev] ?? 9)) e.sev = sev;
        e.ids.push((a.security_advisory && a.security_advisory.ghsa_id) || `#${a.number}`);
        const fixed = a.security_vulnerability && a.security_vulnerability.first_patched_version && a.security_vulnerability.first_patched_version.identifier;
        if (fixed) e.patched.add(fixed);
        by.set(key, e);
      }
      return [...by.entries()].map(([key, e]) => ({ resource: res(ctx, `dependabot/${key}`), severity: e.sev, detail: `${e.ids.length} open ${e.sev === 'critical' ? 'critical/high' : 'high'} alert(s) (${e.ids.slice(0, 4).join(', ')}${e.ids.length > 4 ? ', …' : ''})${e.manifest ? ` in ${e.manifest}` : ''}${e.patched.size ? `; patched in ${[...e.patched].slice(0, 3).join(', ')}` : '; no patched version listed'}.` }));
    },
  }),

  rule({
    ...base, id: 'repo-gh-code-scanning-alerts-open', severity: 'high',
    title: 'Open code-scanning alerts',
    description: 'GitHub code scanning (CodeQL or an uploaded SARIF report) has findings on the default branch that are still open: a weakness the scanner is confident enough about to report is in the code and nobody has fixed or dismissed it.',
    remediation: 'Fix each alert (the alert page shows the data flow and a suggested fix) or dismiss it with a reason; require the code-scanning check to pass before merging.',
    cap: 100,
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await callAll(ctx, '/code-scanning/alerts', { state: 'open' });
      if (r.status === 404) return na('code scanning is not set up for this repository (no analysis uploaded), or its alerts are not visible to this token');
      if (r.status !== 200 || !r.items) return refused(r, 'code-scanning alerts (needs Code scanning alerts: read)');
      const MAP = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
      const by = new Map();
      for (const a of r.items) {
        const rule = a.rule || {};
        const sev = MAP[String(rule.security_severity_level || '').toLowerCase()] || ({ error: 'medium', warning: 'low', note: 'info' })[String(rule.severity || '').toLowerCase()] || 'low';
        const key = rule.id || `alert-${a.number}`;
        const e = by.get(key) || { sev, desc: rule.description || rule.name || key, n: 0, files: new Set(), tool: (a.tool && a.tool.name) || '' };
        e.n++;
        const f = a.most_recent_instance && a.most_recent_instance.location && a.most_recent_instance.location.path;
        if (f) e.files.add(f);
        by.set(key, e);
      }
      return [...by.entries()].map(([key, e]) => ({ resource: res(ctx, `code-scanning/${key}`), severity: e.sev, detail: `${e.n} open alert(s) for "${e.desc}"${e.tool ? ` (${e.tool})` : ''}${e.files.size ? ` in ${[...e.files].slice(0, 3).join(', ')}${e.files.size > 3 ? ', …' : ''}` : ''}.` }));
    },
  }),

  rule({
    ...base, id: 'repo-gh-webhooks-insecure', severity: 'medium',
    title: 'Webhook delivers over an insecure channel',
    description: 'A repository webhook is sent without TLS verification (insecure_ssl) or over plain http://, so the payload (commit metadata, and for some events secrets-adjacent data) can be read or forged on the way; a hook without a secret cannot prove that a delivery really came from GitHub.',
    remediation: 'Point the webhook at an https:// URL with a valid certificate, set "SSL verification" to enabled and configure a secret that the receiver checks (X-Hub-Signature-256).',
    cap: 50,
    async evaluate(ctx) {
      const g = await gate(ctx); if (g) return g;
      const r = await callAll(ctx, '/hooks');
      if (r.status === 404) return na('no webhook information is visible to this token');
      if (r.status !== 200 || !r.items) return refused(r, 'webhooks (needs Webhooks: read)');
      const out = [];
      for (const h of r.items) {
        const c = h.config || {};
        let origin = 'unknown host', http = false;
        try { const u = new URL(String(c.url || '')); origin = u.origin; http = u.protocol === 'http:'; } catch { /* no URL */ }   // only the origin: a hook URL may carry a token
        const insecure = String(c.insecure_ssl) === '1' || c.insecure_ssl === 1 || c.insecure_ssl === true;
        const noSecret = c.url && !c.secret && !http && !insecure;
        if (!insecure && !http && !noSecret) continue;
        if (h.active === false) continue;
        out.push({ resource: res(ctx, `webhook/${h.id}`), severity: insecure || http ? 'medium' : 'low', detail: `Webhook ${h.name || h.id} to ${origin}: ${[insecure ? 'TLS verification is disabled (insecure_ssl)' : null, http ? 'plain http://' : null, noSecret ? 'no secret is configured' : null].filter(Boolean).join('; ')}.` });
      }
      return out;
    },
  }),
];
