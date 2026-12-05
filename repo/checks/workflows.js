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
];
