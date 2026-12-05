'use strict';
// Rules about the actions a repository's workflows pull in (the supply chain of the pipeline): pinning, known advisories from
// OSV.dev (ecosystem "GitHub Actions"), and — with a token — whether a pinned SHA is really the release its comment claims.

import { rule, na, unassessed, noWorkflows, overWorkflows, where } from './util.js';
import { describe } from '../lib/github.js';
import { SHA_RE } from '../lib/workflows.js';

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const worst = (list) => list.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'low');
const keyOf = (u) => `${u.name}@${u.ref ?? ''}`;
const short = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));

/** One advisory as a short readable phrase. */
function phrase(a) {
  const alias = a.aliases.find((x) => /^CVE-/.test(x));
  const fix = a.fixed.length ? `; fixed in ${a.fixed.slice(0, 3).join(', ')}` : '; no fixed version listed';
  return `${a.id}${alias ? ` / ${alias}` : ''} (${a.malicious ? 'compromised or malicious' : (a.severity || 'severity unknown')}${a.summary ? `: ${short(a.summary, 90)}` : ''}${fix})`;
}
const list = (ids, details, max = 3) => ids.slice(0, max).map((id) => phrase(details.get(id) || { id, aliases: [], fixed: [], summary: '', severity: null })).join('; ') + (ids.length > max ? `; +${ids.length - max} more` : '');
const sevOf = (id, details) => { const d = details.get(id); return d ? (d.malicious ? 'critical' : (d.severity || 'medium')) : 'medium'; };
const live = (ids, details) => ids.filter((id) => !(details.get(id) && details.get(id).withdrawn));

export default [
  rule({
    id: 'repo-action-unpinned', area: 'actions', severity: 'medium',
    title: 'Action or reusable workflow is not pinned to a commit',
    description: 'The reference points at a tag, a branch or an image tag. Anyone who can move that tag or branch (a compromised maintainer account, a stolen token) changes the code your pipeline runs — with your secrets — and nothing in this repository changes. Only a full-length commit SHA (or an image digest) is immutable.',
    remediation: 'Pin to the full 40-character commit SHA of a reviewed release and keep the version as a comment (uses: owner/repo@<sha> # v1.2.3); let Dependabot or Renovate update the pin. A repository setting can also require SHA pinning.',
    cap: 200,
    evaluate(ctx) {
      const g = noWorkflows(ctx); if (g) return g;
      const out = [];
      for (const u of ctx.uses()) {
        if (u.kind === 'local' || !u.line && !u.raw) continue;
        if (u.kind === 'docker') {
          if (u.refKind === 'digest') continue;
          out.push({ resource: where(u.file, u.line), severity: 'medium', detail: `Job "${u.jobId}": ${u.raw} is referenced by tag (no @sha256 digest).` });
          continue;
        }
        if (u.refKind === 'sha' || u.refKind === 'none') continue;
        const mutable = u.refKind === 'branch';
        const sev = u.firstParty ? (mutable ? 'medium' : 'low') : (mutable ? 'high' : 'medium');
        out.push({ resource: where(u.file, u.line), severity: sev, detail: `Job "${u.jobId}": ${u.raw} (${mutable ? 'a branch — it changes with every push' : 'a tag — it can be moved'}${u.firstParty ? '; GitHub-owned action' : ''}).` });
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-action-known-vulnerable', area: 'actions', severity: 'high',
    title: 'Action version has a published advisory (OSV.dev)',
    description: 'OSV.dev (ecosystem "GitHub Actions") lists an advisory that affects the release or commit this workflow uses: a vulnerability in the action, or a release that was compromised or published maliciously.',
    remediation: 'Move to a fixed release and pin it to its commit SHA; if the advisory describes a compromise, treat the secrets that workflow could read as exposed and rotate them.',
    cap: 100,
    async evaluate(ctx) {
      if (ctx.opts.offline) return na('--offline: no OSV.dev lookup was made');
      const g = noWorkflows(ctx); if (g) return g;
      const uses = ctx.osvUses();
      if (!uses.length) return na('the workflows use no third-party action');
      let r; try { r = await ctx.advisories(); } catch (e) { return unassessed(`the OSV.dev lookup could not be completed: ${e.message}`); }
      const out = [];
      for (const u of uses) {
        const ids = live([...(r.affecting.get(keyOf(u)) || [])].sort(), r.details);
        if (!ids.length) continue;
        out.push({
          resource: where(u.file, u.line), severity: worst(ids.map((id) => sevOf(id, r.details))),
          detail: `Job "${u.jobId}": ${u.raw}${u.refKind === 'sha' && u.versionHint ? ` (comment: ${u.versionHint})` : ''} — ${list(ids, r.details)}.`,
        });
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-action-advisories-unresolved', area: 'actions', severity: 'medium',
    title: 'Action has published advisories that cannot be matched to the pinned ref',
    description: 'OSV.dev holds advisories for this action, but the reference (a branch, a major-version tag such as v3, or a commit that is not tied to a release) does not say which release runs, so it cannot be shown to be outside the affected versions. A moving ref may run the vulnerable (or compromised) code or may already have been fixed.',
    remediation: 'Pin to the commit SHA of a release that is newer than every fixed version listed, and add the release as a comment (# v1.2.3) so it can be checked against the advisories.',
    cap: 100,
    async evaluate(ctx) {
      if (ctx.opts.offline) return na('--offline: no OSV.dev lookup was made');
      const g = noWorkflows(ctx); if (g) return g;
      const uses = ctx.osvUses();
      if (!uses.length) return na('the workflows use no third-party action');
      let r; try { r = await ctx.advisories(); } catch (e) { return unassessed(`the OSV.dev lookup could not be completed: ${e.message}`); }
      const out = [];
      for (const u of uses) {
        const key = keyOf(u);
        const all = live(r.packages.get(u.name) || [], r.details);
        if (!all.length) continue;
        const exact = u.refKind === 'semver' || (u.refKind === 'sha' && u.versionHint);
        if (exact && r.evaluated.has(key)) continue;                        // OSV judged this exact release: the advisories that apply are in repo-action-known-vulnerable
        const hit = r.affecting.get(key) || new Set();
        const ids = all.filter((id) => !hit.has(id)).sort();
        if (!ids.length) continue;
        const pinned = u.refKind === 'sha';
        const sev = pinned ? 'info' : (ids.some((id) => (r.details.get(id) || {}).malicious) ? 'high' : (['critical', 'high'].includes(worst(ids.map((id) => sevOf(id, r.details)))) ? 'medium' : 'low'));
        out.push({
          resource: where(u.file, u.line), severity: sev,
          detail: `Job "${u.jobId}": ${u.raw} — ${pinned ? 'pinned to a commit with no release comment, so release-based advisories cannot be checked' : 'the ref moves'}; ${ids.length} advisor${ids.length === 1 ? 'y' : 'ies'} on record: ${list(ids, r.details)}.`,
        });
      }
      return overWorkflows(ctx, out);
    },
  }),

  rule({
    id: 'repo-action-pin-mismatch', area: 'actions', severity: 'high',
    title: 'Pinned commit does not match the release named in its comment',
    description: 'The workflow pins an action to a commit SHA and says in a comment which release that is, but the action repository\'s tag of that name points somewhere else (or does not exist). Either the comment is stale, the tag was moved, or the SHA is a commit that is not part of that release — for example an "impostor" commit from a fork that GitHub serves under the original repository\'s name.',
    remediation: 'Look the SHA up in the action\'s own repository. Re-pin to the commit the tag points to (or to a release you have reviewed) and fix the comment.',
    cap: 60,
    async evaluate(ctx) {
      if (ctx.opts.offline) return na('--offline: GitHub was not queried');
      if (!ctx.gh) return na('needs --github-token (the tags of the action repositories are read from the GitHub API)');
      const g = noWorkflows(ctx); if (g) return g;
      const pins = ctx.osvUses().filter((u) => u.refKind === 'sha' && u.versionHint && SHA_RE.test(u.ref));
      if (!pins.length) return na('no SHA-pinned action carries a version comment');
      const cache = new Map();
      const resolveTag = async (name, tag) => {
        const k = `${name}#${tag}`;
        if (cache.has(k)) return cache.get(k);
        const [owner, repo] = name.split('/');
        let res = await ctx.gh.get(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/ref/tags/${encodeURIComponent(tag)}`);
        let val;
        if (res.status === 200 && res.body && res.body.object) {
          let obj = res.body.object;
          if (obj.type === 'tag') {   // annotated tag: one more hop to the commit
            const t = await ctx.gh.get(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/tags/${obj.sha}`);
            if (t.status !== 200) val = { error: describe(t, `tag ${tag} of ${name}`) };
            else obj = t.body.object;
          }
          if (!val) val = { sha: String(obj.sha).toLowerCase() };
        } else if (res.status === 404) val = { missing: true };
        else val = { error: describe(res, `tag ${tag} of ${name}`) };
        cache.set(k, val);
        return val;
      };
      const out = [];
      const errors = [];
      let checked = 0;
      for (const u of pins) {
        if (++checked > 60) break;
        let found = null, errored = null;
        for (const tag of [`v${u.versionHint}`, u.versionHint]) {
          const v = await resolveTag(u.name, tag);
          if (v.error) { errored = v.error; break; }
          if (v.sha) { found = { tag, sha: v.sha }; break; }
        }
        if (errored) { errors.push(errored); continue; }
        if (!found) { out.push({ resource: where(u.file, u.line), severity: 'medium', detail: `Job "${u.jobId}": ${u.name}@${u.ref.slice(0, 7)} says "${u.versionHint}", but ${u.name} has no tag v${u.versionHint} / ${u.versionHint}.` }); continue; }
        if (found.sha !== u.ref.toLowerCase()) out.push({ resource: where(u.file, u.line), severity: 'high', detail: `Job "${u.jobId}": ${u.name}@${u.ref.slice(0, 7)} says "${u.versionHint}", but tag ${found.tag} points to ${found.sha.slice(0, 7)}.` });
      }
      if (!out.length && errors.length) return unassessed(errors[0] + (errors.length > 1 ? ` (and ${errors.length - 1} more call(s) failed)` : ''));
      return overWorkflows(ctx, out);
    },
  }),
];
