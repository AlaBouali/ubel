'use strict';
// profile.js — labels and area descriptions of ubel-repo, embedded in every report (see ../vm/lib/html_report.js).

export const REPO_PROFILE = {
  key: 'repo',
  tool: 'repo-scanner',
  title: 'Repository Security Report',
  exec_title: 'Repository & CI/CD Security Posture — Executive Summary',
  logo: 'R',
  subject_noun: 'repository',
  scope_label: 'Workflow file',
  scopes_label: 'Workflow files',
  statement: 'Produced by a read-only review of the repository folder it was run in (git configuration, workflow files, history) and, only when a GitHub token was supplied, of the repository\'s settings on GitHub through read-only API calls. It reflects the state at the time of the scan.',
  scope_description: 'ubel-repo audits one git repository: the GitHub Actions workflows and composite actions in it (permissions, untrusted input in scripts, pull-request triggers, runners, how actions are pinned, and the advisories OSV.dev holds for the actions in use), its git posture (remotes and configuration, credentials and risky settings in .git/config, hooks, committed and historical secret-bearing files, missing lockfiles, committed binaries, signatures, secrets in history, maintenance files) and — with --github-token — the settings and alerts kept on GitHub (branch protection, Actions defaults, secret scanning, Dependabot and code-scanning alerts, webhooks, environments, deploy keys; features the GitHub plan does not offer are reported as not applicable). It never changes the repository or its settings.',
  discovery: 'The repository is the git working tree that contains the folder the tool runs in (or --path). Workflow files are read from .github/workflows and composite actions from .github/actions and action.yml. The GitHub repository is taken from the "origin" remote (or --remote / --repo). Checks that need GitHub\'s own settings run only with --github-token; without it they are reported as not applicable, and with --offline nothing leaves the machine.',
  method_steps: [
    { step: 'Read the repository', detail: 'The git directory, .git/config, .gitmodules, the working tree\'s workflow files and the list of tracked and untracked files are read locally. Git is run only for read-only commands, with configuration that could execute programs switched off.' },
    { step: 'Analyse the workflows', detail: 'Every workflow and composite action is parsed. Permissions, triggers, runners, steps, scripts and `uses:` references are examined statically; nothing is executed.' },
    { step: 'Look the actions up in OSV.dev', detail: 'Each third-party action (owner/repo) is queried in the "GitHub Actions" ecosystem of OSV.dev, by release tag or commit where the reference identifies one. Only action names, versions and commit hashes are sent. A lookup that fails is reported as not assessed, never as clean.' },
    { step: 'Read GitHub-side settings (optional)', detail: 'With --github-token the tool issues read-only GET requests for branch protection and rulesets, Actions settings, security features, environments, deploy keys and open secret-scanning alerts. A refused call (missing permission, rate limit) makes its check not assessed.' },
    { step: 'Evaluate each check', detail: 'Every check reports passed, failed, not applicable (for example GitHub-side checks without a token) or not assessed (it applies but could not be evaluated); a check that could not run is never counted as a pass. Only failed checks (and coverage gaps) appear in the findings list.' },
    { step: 'Compare with the previous scan', detail: 'The Diffs tab lists findings that are new, still present or fixed since the previous report of the same repository.' },
  ],
  limitations: [
    'Workflow analysis is static and pattern-based: it does not evaluate expressions, expand matrices, follow reusable workflows into other repositories, or know the repository\'s default token permissions (a GitHub-side setting, read only with a token). Line numbers are the first match of the construct in the file.',
    'Action advisories come from OSV.dev. A release is matched by OSV itself (by tag or commit); a branch, a major-version tag (v3) or a commit that is not tied to a release cannot be matched, and is reported separately as unresolved. Absence of an advisory is not proof an action is safe.',
    'Settings stored on GitHub (branch protection, repository and organisation policies, secret scanning, environments) are not visible without --github-token, and organisation-level policies and rulesets set above the repository are only seen where the API returns them for this repository.',
    'Commit signatures are checked for presence, not verified; secret scanning of history covers the most recent commits (--max-commits) and a shallow clone hides older ones.',
    'The tool reads one repository. It does not scan the code, the dependencies (use ubel-sast, ubel-npm and friends) or the container images the workflows build.',
  ],
  glossary: [
    { term: 'GITHUB_TOKEN', meaning: 'The short-lived credential GitHub gives every workflow run; its permissions decide what a compromised step can change.' },
    { term: 'Pinned action', meaning: 'An action referenced by its full commit SHA, which cannot be changed afterwards, unlike a tag or branch.' },
    { term: 'Script injection', meaning: 'Attacker-controlled text (a pull-request title, a branch name) pasted into a script before it runs, so it executes as code.' },
    { term: 'pull_request_target', meaning: 'A workflow trigger that runs with the base repository\'s secrets even for pull requests from forks; dangerous if it also runs the pull request\'s code.' },
    { term: 'Branch protection / ruleset', meaning: 'GitHub rules that decide who can push to a branch and what must happen (reviews, checks) before a change is merged.' },
    { term: 'OSV.dev', meaning: 'An open vulnerability database that covers, among other ecosystems, GitHub Actions.' },
  ],
  areas: {
    workflows: { label: 'Workflow configuration', plain: 'How the workflow files are written: token permissions, triggers, runners, scripts that handle untrusted input and credentials in the files.', owner: 'Engineering / DevOps' },
    actions: { label: 'Action supply chain', plain: 'Which third-party actions the pipeline runs, whether they are pinned to an immutable commit and whether known advisories affect them.', owner: 'Engineering / security team' },
    git: { label: 'Git posture', plain: 'The repository\'s git configuration, files that should never be committed, signatures, secrets in history and maintenance files.', owner: 'Engineering / security team' },
    github: { label: 'GitHub settings', plain: 'Settings kept on GitHub: branch protection, Actions defaults, secret scanning, environments and deploy keys.', owner: 'Repository administrators / platform team' },
  },
};
