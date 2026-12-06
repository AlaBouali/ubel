# ubel-repo — repository, GitHub Actions and git posture audit

`ubel-repo` audits **one git repository**: the **GitHub Actions workflows** in it, its **git posture**, and — only when you give it a token — the
**settings GitHub keeps for it**. It writes a JSON and an HTML report with **diffs against the previous scan, compliance mapping (OWASP Top 10
CI/CD Security Risks, NIST, PCI DSS, ISO 27001 …) and detailed stats** — the same report model as `ubel-vm`, `ubel-k8s` and `ubel-cloud`.

- **Local by default.** Run it inside a clone: it reads `.github/workflows`, composite actions, `.git/config`, `.gitmodules`, the file lists
  and history through read-only `git` commands. No token, no account, nothing is changed.
- **Node.js built-ins only.** The YAML reader, the GitHub client and the OSV client are in-process (`node:https`). The one external program is
  `git` itself, used for read-only commands with `core.fsmonitor` switched off; when it is missing the checks that need it are *not assessed*.
- **OSV.dev for the actions you use.** Every third-party action (`owner/repo`) is looked up in the **"GitHub Actions"** ecosystem of OSV.dev.
- **Optional GitHub token.** `--github-token` unlocks the checks that read settings stored on GitHub, through **GET requests only**.
- **Honest coverage.** Every check ends as **passed**, **failed**, **not applicable** or **not assessed** (it applies but could not be
  evaluated — a lookup that failed, a call GitHub refused). Not assessed is never a pass and makes the run exit `3` unless `--allow-partial`.

```bash
ubel-repo                                            # the repository in the current folder; local checks + OSV.dev lookups
ubel-repo --offline                                  # no network request at all
ubel-repo --github-token env:GITHUB_TOKEN            # also read branch protection, Actions settings, secret scanning ... from GitHub
ubel-repo --path ../other-clone --max-commits 2000
ubel-repo --repo acme/widgets --github-token file:./token.txt     # when no remote points at GitHub
ubel-repo --api-url https://ghe.example.com/api/v3 --github-token env:GHE_TOKEN   # GitHub Enterprise Server
ubel-repo --list-checks
```

## What runs without a token

| Needs | Checks |
|---|---|
| nothing leaves the machine | all **workflow**, **git** and local **action pinning** checks |
| network to OSV.dev (action names, release tags and commit hashes are sent, nothing else) | `repo-action-known-vulnerable`, `repo-action-advisories-unresolved` |
| a GitHub token | every `repo-gh-*` check and `repo-action-pin-mismatch` |

Without a token the GitHub-side checks are reported as **not applicable** — never as passed — and the report says how many were not looked
at. With `--offline` the OSV.dev checks are not applicable too.

## Using the token

`--github-token <value>` takes one of:

| Form | Meaning |
|---|---|
| `env:NAME` | read the token from environment variable `NAME` (recommended, e.g. `env:GITHUB_TOKEN`) |
| `file:PATH` | read it from a file |
| a literal token | works, but is visible to other users in the process list — the report notes it |

Rules the tool keeps:

- **GET only.** Nothing on GitHub is created, changed or deleted.
- The token is sent **only to the API host** (`https://api.github.com`, or `--api-url` / `$UBEL_GITHUB_API_URL` for GitHub Enterprise Server,
  which must be `https://`; `http://` is accepted for `localhost` only). A redirect to another origin is not followed with the token.
- The token is never written to a report, a log or an error message. Secret values that GitHub's secret-scanning API returns are not copied.
- Use a **read-only** token. A fine-grained token with read access to the repository's *Metadata*, *Administration*, *Actions* and
  *Secret scanning alerts*, *Dependabot alerts*, *Code scanning alerts* and *Webhooks* covers the checks; a classic token needs `repo`. The workflow's own `GITHUB_TOKEN` can read only part of these
  settings. Which permission each endpoint needs is decided by GitHub: a call it refuses makes that check **not assessed** with GitHub's own
  message, so you can see exactly what to add.
- Calls per run are few (about a dozen, plus one or two per pinned action that carries a version comment); the number made and the remaining
  rate limit are written in the report's notes.

The GitHub repository is taken from the `origin` remote (`--remote <name>` picks another, `--repo owner/name` overrides it). If the remote is
not on `github.com`, pass `--api-url`.

## Features your GitHub plan does not offer

On a private repository of a free account GitHub refuses some calls with `403 Upgrade to GitHub Pro or make this repository public to enable
this feature.` That is not a missing token permission and not an error of the scan: the feature does not exist for the repository, so it is
**never** reported as *not assessed* (exit `3`). Instead:

- **Branch protection and rulesets** — the plain branch record (`GET /branches/{branch}`) is not plan-gated and carries a `protected` flag, so the
  scan asks that. `protected: false` is a verified result: `repo-gh-branch-unprotected` is reported as a finding (with the plan limit named and a
  remediation that says so) and the checks that need a rule to exist (`…-no-reviews`, `…-force-push`, `…-no-status-checks`, `…-admins-bypass`,
  `…-signed-commits`, `…-stale-approvals`) are *not applicable*. `protected: true` with rules GitHub will not show stays *not assessed*.
- **Everything else** (environments, code scanning, secret scanning, push protection, …) — *not applicable*, with GitHub's message as the reason.
- A `403` for any other reason (missing permission, rate limit) is still *not assessed*, so a refused call is never read as a clean result.

## OSV.dev: actions with known advisories

Each distinct action is queried exactly as OSV names it:

```json
{ "package": { "name": "aquasecurity/setup-trivy", "ecosystem": "GitHub Actions" } }
```

What decides whether an advisory *applies* depends on what the `uses:` reference says; OSV itself does the version / commit matching:

| Reference | What is asked | Result |
|---|---|---|
| `owner/repo@v1.2.3` (a full release tag) | `{package, version}` in both `v1.2.3` and `1.2.3` spellings | advisories that affect that release → `repo-action-known-vulnerable` |
| `owner/repo@<40-hex sha> # v1.2.3` | the commit (`{commit}`) **and** the release named in the comment | same |
| `owner/repo@<40-hex sha>` (no comment) | the commit | GIT-range advisories match; others are listed at `info` in `repo-action-advisories-unresolved` |
| `owner/repo@v3`, `@main`, `@master` | nothing version-specific: the reference moves | every advisory on record is listed in `repo-action-advisories-unresolved` |

A compromised or malicious release (OSV `MAL-` records, CWE-506, "compromised" advisories) is reported as **critical**. A moving ref (branch or
major tag) with such an advisory on record is **high**, because it may be running the bad code or may already have been fixed — the report cannot
tell which, and says so. Withdrawn advisories are ignored. If OSV cannot be reached the two checks are **not assessed**; `UBEL_OSV_ENDPOINT`
points them at a mirror.

`repo-action-pin-mismatch` (token required) checks that a SHA pin and the release in its comment agree: it reads the action repository's tag and
reports a pin whose tag points elsewhere or does not exist (a stale comment, a moved tag, or an "impostor" commit from a fork).

## Options

| Option | Meaning |
|---|---|
| `--path <dir>` | the repository folder (default: the current folder); reports go to `--working-dir`, which defaults to it |
| `--github-token <token\|env:NAME\|file:PATH>` | enable the GitHub-side checks |
| `--repo <owner/name>` | the GitHub repository, when the remotes do not say |
| `--remote <name>` | which remote to take it from (default `origin`) |
| `--branch <name>` | branch whose protection is checked (default: the repository's default branch) |
| `--api-url <url>` | GitHub API base for GitHub Enterprise Server (`https://HOST/api/v3`); `$UBEL_GITHUB_API_URL` also works |
| `--offline` | no network request at all (no OSV.dev, no GitHub) |
| `--max-commits <n>` | commits of history inspected (default 500 for secrets, 200 for signatures; signatures never look at more than 1000) |
| `--timeout <seconds>` | per-request timeout (default 30) |
| `--working-dir`, `--min-severity`, `--fail-on`, `--only`, `--skip`, `--list-checks`, `--allow-partial`, `--verbose`, `--quiet` | common to the posture scanners (`ubel-repo --help`) |

Exit codes: `0` ok, `2` the `--fail-on` gate tripped (default: a critical finding) or bad arguments, `3` part of the assessment could not be
evaluated (add `--allow-partial` to accept it), `1` fatal error. `asset-id`, `set-asset-id` and `version` work as in every UBEL CLI.

In GitHub Actions use `command: repo` of the UBEL action (see `action.yml`). Check out with `fetch-depth: 0` so the history checks see everything.

## Reports

Every run writes `latest.repo.json` and `latest.repo.html` under `<working-dir>/.ubel/reports/` and a timestamped zip under
`$HOME/.ubel/history/<asset_id>/`. The report's asset is the project folder, so it is the **same asset as the project's `ubel-npm`, `ubel-sast`
… scans** (`asset_type: codebase`). Each finding names the file and line (`.github/workflows/ci.yml:42`), the job and step, and the fix; findings
about git or GitHub objects use `git:…`, `github:<owner/repo>:…` or `repository:…` resources. Secrets that are found (embedded in a remote URL, in
a workflow, in history) are shown masked, never in clear. **The findings list contains findings only:** a check that passed is not listed as a
finding (it still counts in the checks table, the coverage and the pass rate); a check that applies but could not be evaluated is listed as a
low-severity coverage gap, so an incomplete scan is never mistaken for a clean one. The Diffs tab compares with the previous report of the same repository.

## Compliance mapping

Findings carry the usual category mapping (OWASP Top 10 2021, NIST SP 800-53, PCI DSS, SOC 2, ISO 27001, CIS Controls …) plus the
**OWASP Top 10 CI/CD Security Risks** (CICD-SEC-1 … 10) where a check maps onto one — for example script injection and pull-request
checkouts onto CICD-SEC-4 (poisoned pipeline execution), token permissions onto CICD-SEC-5, credentials onto CICD-SEC-6, unpinned actions
onto CICD-SEC-3 / 8. This is best-effort guidance, not a certified assessment.

## What it checks


### Workflow configuration (`workflows`)

| Check | Severity | What it flags |
|---|---|---|
| `repo-wf-permissions-missing` | medium | Workflow does not limit the GITHUB_TOKEN permissions |
| `repo-wf-permissions-write-all` | high | Workflow grants write-all permissions |
| `repo-wf-permissions-workflow-write` | medium | Write permission granted to every job of a workflow |
| `repo-wf-pwn-request` | critical | Privileged workflow checks out code from a pull request |
| `repo-wf-script-injection` | high | Untrusted input is expanded inside a script |
| `repo-wf-env-write-untrusted` | high | Untrusted input is written to GITHUB_ENV or GITHUB_PATH |
| `repo-wf-secrets-inherit` | medium | Reusable workflow receives every secret (secrets: inherit) |
| `repo-wf-self-hosted-runner` | high | Self-hosted runner used by a workflow that outsiders can trigger |
| `repo-wf-curl-pipe-shell` | medium | Script downloaded from the internet is piped into a shell |
| `repo-wf-persist-credentials` | low | Checkout keeps the GITHUB_TOKEN in the working copy |
| `repo-wf-unsafe-commands` | high | Workflow uses disabled or deprecated workflow commands |
| `repo-wf-hardcoded-secrets` | high | Credential written in a workflow file |
| `repo-wf-secrets-in-script` | low | Secret is expanded directly inside a script |
| `repo-wf-insecure-tls` | medium | Workflow turns off TLS certificate verification |
| `repo-wf-privileged-cache` | medium | Privileged workflow uses a shared cache |
| `repo-wf-artifact-poisoning` | high | workflow_run job downloads an artifact and then runs code |
| `repo-wf-debug-logging` | low | Workflow switches on debug logging |

### Action supply chain (`actions`)

| Check | Severity | What it flags |
|---|---|---|
| `repo-action-unpinned` | medium | Action or reusable workflow is not pinned to a commit |
| `repo-action-known-vulnerable` | high | Action version has a published advisory (OSV.dev) |
| `repo-action-advisories-unresolved` | medium | Action has published advisories that cannot be matched to the pinned ref |
| `repo-action-pin-mismatch` | high | Pinned commit does not match the release named in its comment |

### Git posture (`git`)

| Check | Severity | What it flags |
|---|---|---|
| `repo-git-remote-credentials` | high | Credential embedded in a git remote or submodule URL |
| `repo-git-insecure-remote` | medium | Remote or submodule fetched over an unencrypted protocol |
| `repo-git-ssl-verify-disabled` | high | TLS certificate verification is turned off for git |
| `repo-git-exec-config` | medium | Repository git configuration runs a command or hooks from outside the repository |
| `repo-git-credential-store` | medium | Git credentials are stored in plain text |
| `repo-git-tracked-sensitive-files` | high | File that normally holds secrets is committed |
| `repo-git-unignored-sensitive-files` | medium | Secret-bearing file is present but not ignored by git |
| `repo-git-commit-signing` | low | Recent commits are not signed |
| `repo-git-history-secrets` | high | Secret found in git history |
| `repo-git-dependency-updates` | low | No automated dependency or action updates |
| `repo-git-security-policy` | low | No security policy (SECURITY.md) |
| `repo-git-codeowners` | low | No CODEOWNERS file |
| `repo-git-config-credentials` | high | Credential stored in the repository git configuration (`http.extraheader`, `insteadOf`, proxy) |
| `repo-git-protocol-allow` | medium | Git allows risky transport protocols (`protocol.allow = always`) |
| `repo-git-safe-directory` | medium | Git ownership check disabled with `safe.directory = *` |
| `repo-git-active-hooks` | low | Repository has active (non-sample) git hooks |
| `repo-git-history-sensitive-files` | medium | Secret-bearing file was committed in the past and is no longer tracked |
| `repo-git-lockfile-missing` | medium | Dependency manifest has no committed lockfile |
| `repo-git-tracked-binaries` | low | Compiled binary or package committed to the repository |
| `repo-git-gitignore-missing` | low | No `.gitignore` file |

### GitHub settings (`github`) — need `--github-token`

| Check | Severity | What it flags |
|---|---|---|
| `repo-gh-branch-unprotected` | high | Default branch has no protection |
| `repo-gh-branch-no-reviews` | medium | Default branch does not require pull-request approval |
| `repo-gh-branch-force-push` | high | Default branch allows force pushes or deletion |
| `repo-gh-branch-no-status-checks` | medium | Default branch does not require status checks |
| `repo-gh-branch-admins-bypass` | low | Branch protection does not apply to administrators |
| `repo-gh-actions-token-default-write` | medium | Workflows get a read-write GITHUB_TOKEN by default |
| `repo-gh-actions-can-approve-prs` | medium | Workflows may approve pull requests |
| `repo-gh-actions-allow-all` | low | Any action from anywhere may run |
| `repo-gh-fork-pr-approval` | low | Workflow runs from fork pull requests need little approval |
| `repo-gh-secret-scanning-disabled` | medium | Secret scanning is disabled |
| `repo-gh-push-protection-disabled` | medium | Secret-scanning push protection is disabled |
| `repo-gh-dependabot-alerts-disabled` | low | Dependabot alerts are disabled |
| `repo-gh-secret-alerts-open` | high | Open secret-scanning alerts |
| `repo-gh-environments-unprotected` | medium | Production-like environment has no required reviewers |
| `repo-gh-deploy-keys-write` | medium | Deploy key with write access |
| `repo-gh-branch-signed-commits` | low | Default branch does not require signed commits |
| `repo-gh-branch-stale-approvals` | low | Approvals stay valid after new commits are pushed |
| `repo-gh-sha-pinning-not-required` | low | Repository does not enforce SHA pinning of actions |
| `repo-gh-private-vuln-reporting` | low | Private vulnerability reporting is disabled (public repositories) |
| `repo-gh-dependabot-alerts-open` | high | Open critical or high Dependabot alerts (one finding per package) |
| `repo-gh-code-scanning-alerts-open` | high | Open code-scanning alerts (one finding per rule) |
| `repo-gh-webhooks-insecure` | medium | Webhook delivers over an insecure channel (no TLS verification, `http://`, no secret) |

## Limits worth knowing

- **Workflow analysis is static and pattern-based.** Expressions are not evaluated, matrices are not expanded, reusable workflows in other
  repositories are not followed, and the repository's default token permissions are a GitHub-side setting (read only with a token). Line
  numbers are the first match of the construct in the file.
- **Only `.github/workflows/*.yml`, `.github/actions/**/action.yml` and a root `action.yml`** are read. Other CI systems are not covered.
- **Action advisories come from OSV.dev.** A moving ref cannot be tied to a release, so it is reported as unresolved rather than as vulnerable or
  clean; no advisory is not proof that an action is safe. The pin-mismatch check needs a version comment next to the SHA.
- **Commit signatures are checked for presence, not verified** (verification needs the signer's key; the check never starts `gpg`).
- **Secrets in history** covers the latest `--max-commits` commits; a **shallow clone** hides older ones (the report says so).
- **Organisation-level policy** (organisation rulesets, required workflows, enterprise settings) is only seen where the repository-level API
  returns it for this repository.
- **Not a code scanner.** Use `ubel-sast`, `ubel-secrets` and the dependency scanners for the code and dependencies; `ubel-repo` covers how the
  repository and its pipeline are set up.
