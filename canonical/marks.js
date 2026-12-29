'use strict';
// canonical/marks.js — which entries of a scanner's OWN payload are on the ignore list, for its terminal, SARIF and SBOM output.
// canonical/ignored.js records them (writeCanonical), so these answer only after the canonical report is built. No dependencies.

export const IGNORED = new WeakMap();           // payload entry → ignoring reason (string or null)
export const IGNORED_LICENSE = new WeakMap();   // SCA inventory item → reason: its LICENSE finding is ignored, not the component

/** The ignoring reason (string or null) of an ignored entry; undefined when it is not ignored. */
export function ignoredReason(e) {
  if (!e || typeof e !== 'object') return undefined;
  if (e.is_ignored === true) return e.ignoring_reason ?? null;   // marked by the SCA engine itself
  if (IGNORED.has(e)) return IGNORED.get(e);
  return e.vuln ? IGNORED.get(e.vuln) : undefined;
}

export const ignoredTag = (e) => (ignoredReason(e) === undefined ? '' : '  [IGNORED]');

/** Copies the marks of a payload that was canonicalized from a JSON copy back to the objects the scanner holds. */
export function adoptIgnored(copy, original) {
  if (!copy || !original || typeof copy !== 'object' || typeof original !== 'object') return;
  for (const marks of [IGNORED, IGNORED_LICENSE]) if (marks.has(copy)) marks.set(original, marks.get(copy));
  for (const k of Object.keys(copy)) adoptIgnored(copy[k], original[k]);
}
