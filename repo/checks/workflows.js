'use strict';
// Rules for the workflow files (.github/workflows/*.yml) and composite actions of the repository. Static: nothing is executed
// and nothing leaves the machine.

import { scanText, loadIgnoreConfig } from '../../sca/secrets.js';
import { rule, na, noWorkflows, overWorkflows, where, stepLabel } from './util.js';
import { expressionsIn, taintOf, parseUses, isObj, PR_TRIGGERS, OUTSIDER_TRIGGERS } from '../lib/workflows.js';

const fixInject = 'Do not put ${{ }} expressions that an outsider can influence inside a script. Pass the value through an environment variable ' +
  '(env: TITLE: ${{ github.event.issue.title }}) and read it quoted in the shell ("$TITLE"); in actions/github-script read it from process.env.';

// A step's text that can run code: `run:` and the script of actions/github-script.
function scriptsOf(step) {
  const out = [];
  if (step.run) out.push({ kind: 'run', text: step.run });
  if (step.uses && /^actions\/github-script@/i.test(step.uses) && typeof step.with.script === 'string') out.push({ kind: 'github-script', text: step.with.script });
  return out;
}

/** Calls fn(model, job, step) for every step of every job. */
function eachStep(ctx, fn) { for (const m of ctx.models()) for (const j of m.jobs) for (const s of j.steps) fn(m, j, s); }

const SENSITIVE_WRITE = new Set(['contents', 'packages', 'actions', 'id-token', 'deployments', 'security-events', 'attestations']);

function permEntries(p) { return isObj(p) ? Object.entries(p).map(([k, v]) => [String(k), String(v)]) : []; }

export default [
  rule({
    id: 'repo-wf-permissions-missing', area: 'workflows', severity: 'medium',
    title: 'Workflow does not limit the GITHUB_TOKEN permissions',
    description: 'No permissions: block is set at the workflow level or on every job, so the GITHUB_TOKEN gets the repository\'s default permissions, which can be read and write on everything.',
    remediation: 'Add "permissions: contents: read" (or "permissions: {}") at the top of the workflow and grant extra scopes only to the job that needs them.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        if (m.kind !== 'workflow' || m.hasPermissions) continue;
        const jobs = m.jobs.filter((j) => !j.hasPermissions);
        if (!jobs.length) continue;
        out.push({ resource: where(m.file.rel, m.file.findLine((l) => /^jobs\s*:/.test(l)) || 0), detail: `Job(s) without their own permissions: ${jobs.map((j) => j.id).slice(0, 8).join(', ')}${jobs.length > 8 ? ', …' : ''}.` });
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-permissions-write-all', area: 'workflows', severity: 'high',
    title: 'Workflow grants write-all permissions',
    description: '"permissions: write-all" gives the GITHUB_TOKEN write access to every scope (contents, packages, actions, pull requests, …) for the whole workflow or job.',
    remediation: 'Replace write-all with the specific scopes the job needs, each as read unless it must write.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        const flag = (p, label) => { if (typeof p === 'string' && p.trim().toLowerCase() === 'write-all') out.push({ resource: where(m.file.rel, m.file.findLine((l) => /permissions\s*:\s*write-all/i.test(l)) || 0), detail: `${label} sets permissions: write-all.` }); };
        flag(m.permissions, 'The workflow');
        for (const j of m.jobs) flag(j.permissions, `Job "${j.id}"`);
      }
      const seen = new Set();   // two write-all lines resolve to the same first line; keep one per line
      return overWorkflows(ctx, out.filter((v) => (seen.has(v.resource) ? false : seen.add(v.resource))));
    },
  }),

  rule({
    id: 'repo-wf-permissions-workflow-write', area: 'workflows', severity: 'medium',
    title: 'Write permission granted to every job of a workflow',
    description: 'A write scope set at the top of the workflow applies to every job, including ones that run third-party actions or code from pull requests.',
    remediation: 'Set the workflow-level permissions to read and move each write scope to the single job that needs it.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        const w = permEntries(m.permissions).filter(([, v]) => v.toLowerCase() === 'write');
        if (!w.length) continue;
        const sens = w.filter(([k]) => SENSITIVE_WRITE.has(k));
        out.push({
          resource: where(m.file.rel, m.file.findLine((l) => /^permissions\s*:/.test(l)) || 0),
          severity: sens.length ? 'medium' : 'low',
          detail: `Workflow-level write scopes: ${w.map(([k]) => k).join(', ')}.`,
        });
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-pwn-request', area: 'workflows', severity: 'critical',
    title: 'Privileged workflow checks out code from a pull request',
    description: 'A workflow started by pull_request_target or workflow_run runs with the base repository\'s secrets and a write-capable token, but this step checks out the pull request\'s own (untrusted) code. Anything that then builds, installs or runs it gives the pull request author those secrets ("pwn request").',
    remediation: 'Do not check out the pull request head in a privileged workflow. Use the unprivileged pull_request trigger for building and testing, and pass only data (not code) to a separate workflow_run job; if you must check it out, never run it and give the job no secrets and read-only permissions.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const HEAD = /github\.event\.pull_request\.(?:head\.(?:sha|ref)|merge_commit_sha)|github\.head_ref|refs\/pull\/|github\.event\.workflow_run\.head_(?:sha|branch)|github\.event\.number/i;
      const REPO = /github\.event\.pull_request\.head\.repo\.full_name|github\.event\.workflow_run\.head_repository\.full_name/i;
      for (const m of ctx.models()) {
        const priv = m.triggers.filter((t) => PR_TRIGGERS.has(t));
        if (!priv.length) continue;
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) {
          const co = s.uses && /^actions\/checkout@/i.test(s.uses) && (HEAD.test(String(s.with.ref ?? '')) || REPO.test(String(s.with.repository ?? '')));
          const gh = s.run && /\bgh\s+pr\s+checkout\b/.test(s.run);
          if (!co && !gh) continue;
          const line = m.file.find(co ? 'actions/checkout' : 'gh pr checkout', from); from = line || from;
          const wr = priv.includes('workflow_run') && !priv.includes('pull_request_target');
          out.push({ resource: where(m.file.rel, line), severity: wr ? 'high' : 'critical', detail: `Job "${j.id}", step "${stepLabel(s)}": checks out the pull request head in a workflow triggered by ${priv.join(' / ')}.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-script-injection', area: 'workflows', severity: 'high',
    title: 'Untrusted input is expanded inside a script',
    description: 'A ${{ }} expression whose value an outsider controls (issue or pull-request title / body, branch name, commit message, comment, …) is pasted into a run: script or github-script before the script starts, so crafted input becomes code in the runner ("script injection").',
    remediation: fixInject,
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) for (const sc of scriptsOf(s)) {
          const hits = expressionsIn(sc.text).map((e) => ({ ...e, taint: taintOf(e.expr) })).filter((e) => e.taint);
          if (!hits.length) continue;
          const first = hits[0];
          const line = m.file.find(first.whole, from) || m.file.find(sc.text.split('\n').find((l) => l.trim()) || sc.kind, from);
          from = line || from;
          const untrusted = hits.filter((h) => h.taint === 'untrusted');
          out.push({
            resource: where(m.file.rel, line), severity: untrusted.length ? 'high' : 'medium',
            detail: `Job "${j.id}", step "${stepLabel(s)}" (${sc.kind}): ${[...new Set(hits.map((h) => '${{ ' + h.expr + ' }}'))].slice(0, 4).join(', ')}${untrusted.length ? '' : ' — a workflow input, controlled by whoever can start the workflow'}.`,
          });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-env-write-untrusted', area: 'workflows', severity: 'high',
    title: 'Untrusted input is written to GITHUB_ENV or GITHUB_PATH',
    description: 'A step appends text containing an outsider-controlled expression to $GITHUB_ENV or $GITHUB_PATH. A value with a newline can define any environment variable (LD_PRELOAD, NODE_OPTIONS, PATH …) for every later step of the job.',
    remediation: 'Do not write untrusted values to GITHUB_ENV / GITHUB_PATH. If a later step needs the value, pass it with that step\'s env: and validate it first (for example against a strict pattern).',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const W = />>?\s*["']?\$?\{?(?:env[:.])?\{?GITHUB_(?:ENV|PATH)\b/i;
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) {
          if (!s.run || !W.test(s.run)) continue;
          const hit = expressionsIn(s.run).find((e) => taintOf(e.expr));
          if (!hit) continue;
          const line = m.file.find(hit.whole, from); from = line || from;
          out.push({ resource: where(m.file.rel, line), detail: `Job "${j.id}", step "${stepLabel(s)}": writes \${{ ${hit.expr} }} to the environment file.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-secrets-inherit', area: 'workflows', severity: 'medium',
    title: 'Reusable workflow receives every secret (secrets: inherit)',
    description: '"secrets: inherit" hands every secret of the calling repository or organisation to the called workflow, not just the ones it needs.',
    remediation: 'Pass only the required secrets by name under secrets:, or scope them to an environment.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) {
          if (typeof j.secrets !== 'string' || j.secrets.trim() !== 'inherit') continue;
          const line = m.file.findLine((l) => /secrets\s*:\s*inherit/.test(l), from); from = line || from;
          const local = j.uses && parseUses(j.uses).kind === 'local';
          out.push({ resource: where(m.file.rel, line), severity: local ? 'low' : 'medium', detail: `Job "${j.id}" calls ${j.uses || 'a reusable workflow'}${local ? ' (in this repository)' : ' (outside this repository)'} with secrets: inherit.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-self-hosted-runner', area: 'workflows', severity: 'high',
    title: 'Self-hosted runner used by a workflow that outsiders can trigger',
    description: 'Jobs on a self-hosted runner execute on a machine that keeps its state between runs. When the workflow is started by pull requests, issues or comments, an outsider\'s code can run there (and persist, or reach the network behind it) — in a public repository this is a well-known foothold.',
    remediation: 'Use GitHub-hosted (or ephemeral, just-in-time) runners for workflows that outsiders can trigger; require approval for runs from forks; keep self-hosted runners for trusted push / dispatch workflows in private repositories.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        if (m.kind !== 'workflow') continue;
        const outsider = m.triggers.filter((t) => OUTSIDER_TRIGGERS.has(t));
        if (!outsider.length) continue;
        let from = 1;
        for (const j of m.jobs) {
          if (!j.runsOn.some((r) => /self-hosted/i.test(r))) continue;
          const line = m.file.findLine((l) => /self-hosted/i.test(l), from); from = line || from;
          out.push({ resource: where(m.file.rel, line), detail: `Job "${j.id}" runs on ${j.runsOn.join(', ')} and the workflow is triggered by ${outsider.join(', ')}.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-curl-pipe-shell', area: 'workflows', severity: 'medium',
    title: 'Script downloaded from the internet is piped into a shell',
    description: 'A run: step pipes a download (curl / wget) straight into a shell or interpreter. Whatever the server returns at that moment runs with the job\'s token and secrets, with no pin and no integrity check.',
    remediation: 'Download to a file, verify a pinned checksum or signature, then run it — or use a pinned action or a package from a registry with a lockfile.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const PIPE = /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k|c)?sh\b|\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b/i;
      eachStep(ctx, (m, j, s) => {
        if (!s.run) return;
        const hit = s.run.split('\n').find((l) => PIPE.test(l));
        if (!hit) return;
        out.push({ resource: where(m.file.rel, m.file.find(hit.trim())), detail: `Job "${j.id}", step "${stepLabel(s)}": ${hit.trim().slice(0, 140)}` });
      });
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-persist-credentials', area: 'workflows', severity: 'low',
    title: 'Checkout keeps the GITHUB_TOKEN in the working copy',
    description: 'actions/checkout stores the job\'s token in the local git configuration by default, where every later step (including third-party actions) can read it — and where an uploaded artifact of the working copy can leak it.',
    remediation: 'Set "persist-credentials: false" on actions/checkout unless a later step has to push with that token.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) {
          const uploadsTree = j.steps.some((s) => s.uses && /^actions\/upload-artifact@/i.test(s.uses) && /(^|\n)\s*(?:\.|\.\/|\*\*?|\.\/\*\*?|\.git\/?)\s*($|\n)/.test(String(s.with.path ?? '')));
          for (const s of j.steps) {
            if (!(s.uses && /^actions\/checkout@/i.test(s.uses))) continue;
            const line = m.file.find(s.uses, from); from = line || from;
            const pc = s.with['persist-credentials'];
            if (pc === false || String(pc).toLowerCase() === 'false') continue;
            out.push({ resource: where(m.file.rel, line), severity: uploadsTree ? 'medium' : 'low', detail: `Job "${j.id}"${uploadsTree ? ' also uploads the working tree as an artifact, which can include the token' : ''}.` });
          }
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-unsafe-commands', area: 'workflows', severity: 'high',
    title: 'Workflow uses disabled or deprecated workflow commands',
    description: '::set-env and ::add-path were disabled because any text a step prints could change the environment or PATH of later steps; ACTIONS_ALLOW_UNSECURE_COMMANDS turns them back on. ::set-output and ::save-state are deprecated.',
    remediation: 'Write to the $GITHUB_ENV, $GITHUB_PATH, $GITHUB_OUTPUT and $GITHUB_STATE files instead, and remove ACTIONS_ALLOW_UNSECURE_COMMANDS.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        const envs = [['workflow', m.env], ...m.jobs.flatMap((j) => [[`job "${j.id}"`, j.env], ...j.steps.map((s) => [`step "${stepLabel(s)}"`, s.env])])];
        for (const [label, env] of envs) {
          if (isObj(env) && String(env.ACTIONS_ALLOW_UNSECURE_COMMANDS ?? '').toLowerCase() === 'true') out.push({ resource: where(m.file.rel, m.file.findLine((l) => /ACTIONS_ALLOW_UNSECURE_COMMANDS/.test(l)) || 0), detail: `${label} sets ACTIONS_ALLOW_UNSECURE_COMMANDS: true.` });
        }
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) {
          if (!s.run) continue;
          const hard = /::(?:set-env|add-path)\b/.test(s.run), soft = /::(?:set-output|save-state)\b/.test(s.run);
          if (!hard && !soft) continue;
          const line = m.file.findLine((l) => /::(?:set-env|add-path|set-output|save-state)\b/.test(l), from); from = line || from;
          out.push({ resource: where(m.file.rel, line), severity: hard ? 'high' : 'low', detail: `Job "${j.id}", step "${stepLabel(s)}": uses ${hard ? '::set-env / ::add-path (disabled by GitHub)' : '::set-output / ::save-state (deprecated)'}.` });
        }
      }
      const seen = new Set();
      return overWorkflows(ctx, out.filter((v) => (seen.has(v.resource + v.detail) ? false : seen.add(v.resource + v.detail))));
    },
  }),

  rule({
    id: 'repo-wf-hardcoded-secrets', area: 'workflows', severity: 'high',
    title: 'Credential written in a workflow file',
    description: 'A token, key or password appears in clear text in a workflow or action file. Anyone who can read the repository (and every fork) has it.',
    remediation: 'Revoke the credential, then move it to an encrypted secret (${{ secrets.NAME }}) or use OIDC for cloud access. Removing it from the file does not undo the exposure; it stays in git history.',
    cap: 50,
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      let ignore; try { ignore = loadIgnoreConfig(ctx.root); } catch { ignore = undefined; }
      const out = [];
      for (const f of ctx.workflows().files) {
        let found; try { found = scanText(f.lines, f.rel, ignore ? { ignore } : {}); } catch (e) { return na(`the secret rules could not run: ${e.message}`); }
        for (const s of found) {
          if (/\$\{\{\s*secrets\./i.test(f.lines[s.line - 1] || '')) continue;   // a reference to a secret is the fix, not the problem
          out.push({ resource: where(f.rel, s.line), severity: ['critical', 'high', 'medium', 'low'].includes(s.severity) ? s.severity : 'high', detail: `${s.secret_type || s.title} (${s.match_preview || 'redacted'}).` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-secrets-in-script', area: 'workflows', severity: 'low',
    title: 'Secret is expanded directly inside a script',
    description: 'A ${{ secrets.NAME }} expression is pasted into a run: script or github-script text. The value becomes part of the script before it runs, so it is not masked reliably when it contains quotes, newlines or an encoding of itself, shows up in the shell\'s trace and process arguments, and a value with shell metacharacters changes what the script does.',
    remediation: 'Pass the secret through the step\'s env: (env: API_KEY: ${{ secrets.API_KEY }}) and read it as "$API_KEY" (process.env.API_KEY in github-script) instead of expanding it in the script text.',
    cap: 100,
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) for (const sc of scriptsOf(s)) {
          const hits = expressionsIn(sc.text).filter((e) => /(?:^|[^\w.])secrets\.(?!GITHUB_TOKEN\b)[\w-]+/i.test(e.expr) || /(?:^|[^\w.])secrets\[/.test(e.expr));
          if (!hits.length) continue;
          const line = m.file.find(hits[0].whole, from); from = line || from;
          const echoed = sc.text.split('\n').some((l) => /\b(?:echo|printf|Write-Host|Write-Output|console\.log)\b/.test(l) && /\$\{\{\s*secrets\./i.test(l));
          out.push({ resource: where(m.file.rel, line), severity: echoed ? 'medium' : 'low', detail: `Job "${j.id}", step "${stepLabel(s)}" (${sc.kind}): ${[...new Set(hits.map((h) => '${{ ' + h.expr + ' }}'))].slice(0, 4).join(', ')}${echoed ? ' — and a line that prints it' : ''}.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-insecure-tls', area: 'workflows', severity: 'medium',
    title: 'Workflow turns off TLS certificate verification',
    description: 'A step downloads or installs with certificate checking disabled (curl -k, wget --no-check-certificate, NODE_TLS_REJECT_UNAUTHORIZED=0, GIT_SSL_NO_VERIFY, pip --trusted-host, strict-ssl false …). Anyone on the network path between the runner and the server can substitute what is fetched, and the job runs it with its token and secrets.',
    remediation: 'Remove the flag and trust the right CA instead (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, git config http.sslCAInfo). If an internal server has a bad certificate, fix the certificate.',
    cap: 100,
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const RUN = [
        [/\bcurl\b[^\n|;&]*\s(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?=\s|$)/, 'curl --insecure / -k'],
        [/\bwget\b[^\n|;&]*--no-check-certificate\b/, 'wget --no-check-certificate'],
        [/\bgit\b[^\n]*\bhttp\.sslVerify(?:\s+|=)false\b/i, 'git http.sslVerify false'],
        [/\b(?:pip3?|python3? -m pip|uv pip)\b[^\n]*--trusted-host\b/, 'pip --trusted-host'],
        [/\b(?:npm|yarn|pnpm)\b[^\n]*\bstrict-ssl(?:\s+|=)false\b/i, 'strict-ssl false'],
        [/\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0\b/, 'NODE_TLS_REJECT_UNAUTHORIZED=0'],
        [/\bGIT_SSL_NO_VERIFY\s*=\s*["']?(?:1|true)\b/i, 'GIT_SSL_NO_VERIFY'],
        [/\bPYTHONHTTPSVERIFY\s*=\s*["']?0\b/, 'PYTHONHTTPSVERIFY=0'],
        [/-SkipCertificateCheck\b/, 'PowerShell -SkipCertificateCheck'],
      ];
      const ENV = [['NODE_TLS_REJECT_UNAUTHORIZED', (v) => String(v).trim() === '0'], ['GIT_SSL_NO_VERIFY', (v) => /^(?:1|true)$/i.test(String(v).trim())], ['PYTHONHTTPSVERIFY', (v) => String(v).trim() === '0']];
      for (const m of ctx.models()) {
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) {
          const reasons = [];
          if (s.run) for (const [re, label] of RUN) if (re.test(s.run)) reasons.push(label);
          for (const e of [m.env, j.env, s.env]) for (const [k, bad] of ENV) if (isObj(e) && k in e && bad(e[k])) reasons.push(`${k} set`);
          if (!reasons.length) continue;
          const line = m.file.findLine((l) => RUN.some(([re]) => re.test(l)) || ENV.some(([k]) => l.includes(k)), from) || m.file.find(stepLabel(s), from); from = line ? line + 1 : from;
          out.push({ resource: where(m.file.rel, line), detail: `Job "${j.id}", step "${stepLabel(s)}": ${[...new Set(reasons)].join(', ')}.` });
        }
      }
      const seen = new Set();
      return overWorkflows(ctx, out.filter((v) => (seen.has(v.resource + v.detail) ? false : seen.add(v.resource + v.detail))));
    },
  }),

  rule({
    id: 'repo-wf-privileged-cache', area: 'workflows', severity: 'medium',
    title: 'Privileged workflow uses a shared cache',
    description: 'A workflow started by pull_request_target or workflow_run restores or saves a cache (actions/cache, or a setup action\'s cache option). Caches are shared across workflows of the repository: a pull request that can write an entry under a key the privileged workflow restores (cache poisoning) gets its files executed with the privileged token and secrets.',
    remediation: 'Do not use caches in workflows that run with secrets or a write token and process untrusted input. Restore caches only in unprivileged pull_request workflows, or scope the key to something the pull request cannot choose and never restore anything an untrusted run could have written.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const m of ctx.models()) {
        const priv = m.triggers.filter((t) => PR_TRIGGERS.has(t));
        if (!priv.length) continue;
        let from = 1;
        for (const j of m.jobs) for (const s of j.steps) {
          if (!s.uses) continue;
          const direct = /^actions\/cache(?:\/(?:restore|save))?@/i.test(s.uses);
          const viaSetup = /^actions\/setup-[\w-]+@/i.test(s.uses) && s.with.cache !== undefined && String(s.with.cache).toLowerCase() !== 'false';
          if (!direct && !viaSetup) continue;
          const line = m.file.find(s.uses, from); from = line ? line + 1 : from;
          out.push({ resource: where(m.file.rel, line), detail: `Job "${j.id}", step "${stepLabel(s)}": ${direct ? s.uses.split('@')[0] : `${s.uses.split('@')[0]} with cache: ${s.with.cache}`} in a workflow triggered by ${priv.join(' / ')}.` });
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-artifact-poisoning', area: 'workflows', severity: 'high',
    title: 'workflow_run job downloads an artifact and then runs code',
    description: 'A workflow_run workflow runs with the base repository\'s secrets and a write-capable token, but the artifact it downloads was produced by a run of the (possibly fork) pull request. A later run: step that executes, unpacks into a trusted path or sources anything from that artifact lets the pull request author run code with those secrets ("artifact poisoning").',
    remediation: 'Treat the artifact as data only: read it with a fixed-format parser, validate every field and never execute, source or install from it. Keep the privileged job free of run steps that touch the artifact, or give it no secrets and read-only permissions.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const DL = /^(?:actions\/download-artifact|dawidd6\/action-download-artifact|dawidd6\/action-download-artifact|actions-cool\/[\w-]*download[\w-]*|nick-fields\/[\w-]*download[\w-]*)@/i;
      for (const m of ctx.models()) {
        if (m.kind !== 'workflow' || !m.triggers.includes('workflow_run')) continue;
        let from = 1;
        for (const j of m.jobs) {
          let dl = null;
          for (const s of j.steps) {
            if (!dl && ((s.uses && DL.test(s.uses)) || (s.run && /\bgh\s+run\s+download\b/.test(s.run)))) { dl = s; continue; }
            if (dl && s.run && s.run.trim()) {
              const line = m.file.find(s.uses || (dl.run ? 'gh run download' : dl.uses), from); from = line ? line + 1 : from;
              out.push({ resource: where(m.file.rel, line), detail: `Job "${j.id}": step "${stepLabel(dl)}" downloads an artifact of the triggering run, and step "${stepLabel(s)}" runs a script afterwards.` });
              break;
            }
          }
        }
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-wf-debug-logging', area: 'workflows', severity: 'low',
    title: 'Workflow switches on debug logging',
    description: 'ACTIONS_STEP_DEBUG / ACTIONS_RUNNER_DEBUG (or RUNNER_DEBUG) set in the workflow make every step print its inputs, environment and internals into logs that anyone with read access (everyone, in a public repository) can open; values that were not registered as secrets are printed in clear.',
    remediation: 'Remove the setting from the workflow file and enable debug logging only for a single re-run from the GitHub UI when you need it.',
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      const KEYS = ['ACTIONS_STEP_DEBUG', 'ACTIONS_RUNNER_DEBUG', 'RUNNER_DEBUG'];
      const on = (v) => /^(?:true|1)$/i.test(String(v).trim());
      for (const m of ctx.models()) {
        const envs = [['workflow', m.env], ...m.jobs.flatMap((j) => [[`job "${j.id}"`, j.env], ...j.steps.map((s) => [`step "${stepLabel(s)}"`, s.env])])];
        for (const [label, env] of envs) for (const k of KEYS) if (isObj(env) && k in env && on(env[k])) out.push({ resource: where(m.file.rel, m.file.findLine((l) => l.includes(k)) || 0), detail: `${label} sets ${k}: ${env[k]}.` });
      }
      const seen = new Set();
      return overWorkflows(ctx, out.filter((v) => (seen.has(v.resource + v.detail) ? false : seen.add(v.resource + v.detail))));
    },
  }),
];
