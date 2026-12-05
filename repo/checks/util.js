'use strict';
import { na, unassessed } from '../../vm/lib/engine.js';

export { na, unassessed };
export const rule = (r) => r;

/** na() when the repository has no workflow files at all. */
export function noWorkflows(ctx) {
  return ctx.workflows().files.length ? null : na('no GitHub Actions workflow or action file in the repository (.github/workflows, .github/actions, action.yml)');
}

/** A rule's result over parsed workflow files: violations as they are; a clean result is "not assessed" when some file could not be parsed. */
export function overWorkflows(ctx, violations) {
  const bad = ctx.workflows().parseErrors;
  if (violations.length || !bad.length) return violations;
  const list = bad.slice(0, 3).map((e) => `${e.file} (${e.message})`).join('; ') + (bad.length > 3 ? `; … ${bad.length - 3} more` : '');
  return unassessed(`${bad.length} workflow file(s) could not be parsed: ${list}`);
}

export const where = (file, line) => (line ? `${file}:${line}` : file);

/** Text of a step for evidence: its name, or its first line. */
export const stepLabel = (s) => s.name || s.id || (s.uses ? s.uses : `step ${s.index + 1}`);
