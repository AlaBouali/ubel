'use strict';
// SAST (ubel-sast analyze) and malware (ubel-mal) → canonical.
// Original keys used: meta{…}, results[] (one per code chunk; findings[] inside), executive_summary, diffs.
//
// rule_id:    static engine  → the finding's own rule_id (e.g. "sqli-js")
//             LLM engine     → a rule derived from the vulnerability class   ("llm.<class-slug>")
//             malware        → a rule derived from the malware class         ("mal.<class-slug>")
// finding_id: sha256(rule_id, chunk id without its "#partN" suffix [, the snippet with its whitespace collapsed, for a secret]). A chunk is a
//             function, so the id survives lines moving around it; a long function split into parts keeps its id when the split moves.
//             Two findings of one rule in one function are told apart by the code each quotes (`id_discriminator`: code_snippet, whitespace
//             collapsed; common.js normalizeReport), not by their order, so fixing one never hands its id to the other. Only findings that
//             collide use it; a finding alone keeps the plain id. Findings that quote the same code are numbered in report order. Two secrets
//             are told apart by what was found (in the id itself).
// type:       malware → "mal"; hardcoded secrets → "secret"; every other SAST finding → "vuln"
// component:  id = chunk id (relative path); name = "<file name>: (<class>.)<function>". Each chunk is under its file (inventory `file`).
import path from 'node:path';
import { arr, first, mkFinding, observe, mkInventory, makeRel, sha, slug, uniq, TYPES } from '../common.js';

export const family = 'sast';

const MAL_RE = /malware|malicious/i;

// The same rule id for the same class, every run (so a finding is stable across reports).
export function llmRuleId(vulnClass, malware) {
  return `${malware ? 'mal' : 'llm'}.${slug(vulnClass || 'unclassified')}`;
}

const chunkBase = (cid) => String(cid).replace(/#part\d+$/, '');

function chunkParts(r, R) {
  const file = R.rel(r.file || '');
  const idRaw = String(r.id ?? '');
  const part = idRaw.match(/#part(\d+)$/);
  const base = idRaw.replace(/#part\d+$/, '');
  const abs = String(r.file || '');
  // relative chunk id: swap the (absolute) file prefix for the relative one
  const cid = (abs && base.startsWith(abs) ? file + base.slice(abs.length) : R.text(base)) + (part ? `#part${part[1]}` : '');
  const fn = r.name || (base.split(':').pop() ?? '');
  const label = `${path.basename(file || abs) || file}: ${r.class ? `${r.class}.` : ''}${fn}${part ? ` (part ${part[1]})` : ''}`;
  return { cid, label, file };
}

// Some chunks were not analysed in full (cut by the chunk cap, partial model output, files too large): findings may be missing.
function partialScan(m) {
  const cov = m.scan_options || {};
  return !!(cov.chunks_dropped_by_cap || cov.chunks_partial_output || arr(cov.files_skipped_too_large).length);
}

function gate(failOn, malware) {
  const f = String(failOn || 'any');
  return (x) => {
    if (malware) { if (f === 'confirmed') return x.is_valid === true; return true; }
    const exploitable = x.taint?.exploitable === true;
    if (f === 'exploitable') return exploitable;
    if (f === 'valid') return x.is_valid === true || exploitable;
    return x.is_valid !== false;
  };
}

export function translate(p, opts, H) {
  const m = p.meta || {};
  const malware = MAL_RE.test(String(m.scan_type || '')) || MAL_RE.test(String(m.scan_options?.mode || ''));
  const R = makeRel(first(m.workingDir, opts.cwd));
  const violates = gate(m.scan_options?.fail_on, malware);
  const out = { findings: [], inventory: [], scopes: [] };
  const files = new Map();

  for (const r of arr(p.results)) {
    const { cid, label, file } = chunkParts(r, R);
    const fl = arr(r.findings).filter((x) => x && !x._parse_error);
    if (file) {
      if (!files.has(file)) files.set(file, { type: 'file', name: file, path: file, language: r.language ?? null, chunks: 0, findings: 0, statuses: [], violates: false });
      const e = files.get(file); e.chunks++; e.findings += fl.length;
    }
    for (const f of fl) {
      // static engine findings carry their own rule_id; LLM findings get a derived one
      const ruleId = f.rule_id || llmRuleId(f.vuln_class || f.vuln_name, malware);
      // malware findings are always "mal" (a "credential theft" class is malicious code, not a hardcoded secret)
      const isSecret = !malware && /secret|credential/i.test(`${f.vuln_class || ''} ${ruleId}`);
      // a secret is also told apart by what was found (the original has no fingerprint: the snippet, whitespace collapsed, stands in; it is hashed)
      const fp = isSecret ? String(f.fingerprint ?? f.code_snippet ?? '').replace(/\s+/g, ' ').trim() : '';

      out.findings.push(mkFinding({
        finding_id: sha(ruleId, chunkBase(cid), fp),
        id_discriminator: String(f.code_snippet ?? '').replace(/\s+/g, ' ').trim().slice(0, 400),
        rule_id: ruleId,
        title: first(f.vuln_name, f.vuln_class, ruleId),
        component_id: cid,
        component_name: label,
        component_type: 'code',
        severity: f.severity,
        confidence: f.confidence,
        violate_policy: violates(f),
        type: malware ? TYPES.MAL : (isSecret ? TYPES.SECRET : TYPES.VULN),
        details: R.deep(f),
      }));
    }
    const status = r.error ? 'error' : (fl.length ? (fl.some((x) => x.is_valid === false) && fl.every((x) => x.is_valid === false) ? 'dismissed' : 'vulnerable') : 'clean');
    const vp = fl.length ? fl.some((x) => violates(x)) : (r.error ? null : false);   // a chunk that could not be analysed was not evaluated
    if (file) { const e = files.get(file); e.statuses.push(status); e.violates = e.violates || vp; }
    out.inventory.push(mkInventory({
      component_id: cid, component_name: label, status,
      violate_policy: vp,
      type: 'code',
      parent_component_id: file || null,
      details: R.deep({ ...r, id: cid, file }),
    }));
  }
  // the files the chunks belong to (also the `file` scopes below)
  // a file is as bad as its worst chunk: vulnerable when one is, partly assessed when one could not be analysed, clean otherwise
  for (const e of files.values()) {
    const status = e.statuses.includes('vulnerable') ? 'vulnerable' : e.statuses.includes('error') ? 'partially_assessed' : 'clean';
    out.inventory.push(mkInventory({ component_id: e.path, component_name: e.path, status, violate_policy: e.violates, type: 'file', details: { path: e.path, language: e.language, chunks: e.chunks, findings: e.findings } }));
  }

  // Code the engine could not analyse (observations, appended last so the findings above keep their positions): a clean list over
  // chunks that failed must not read as "all clear".
  for (const r of arr(p.results)) {
    if (!r.error) continue;
    const { cid, label, file } = chunkParts(r, R);
    out.findings.push(observe({
      finding_id: sha(cid, 'coverage.chunk-error'), rule_id: 'coverage.chunk-error', title: 'Code chunk could not be analysed',
      component_id: cid, component_name: label, component_type: 'code', severity: 'low', type: TYPES.COVERAGE,
      details: R.deep({ file, chunk_id: cid, error: typeof r.error === 'string' ? r.error : (r.error?.message ?? JSON.stringify(r.error)), description: 'The analyser returned an error for this chunk, so any weakness in it is not in this report.' }),
    }));
  }

  out.scopes.push({ type: 'filesystem', name: '.', status: partialScan(m) ? 'partial' : 'scanned', path: '.', include_folders: m.scan_options?.include_folders ?? null, skip_folders: m.scan_options?.skip_folders ?? null, languages: m.scan_options?.languages ?? null });
  out.scopes.push(...[...files.values()].map(({ statuses: _s, violates: _v, ...e }) => ({ ...e, status: 'scanned' })));

  const langs = uniq(arr(p.results).map((r) => r.language));
  const partial = partialScan(m);
  const meta = H.buildMetadata({
    payload: p, opts, os_meta: m.osMetadata, git: m.gitMetadata,
    runtime: { arch: m.arch, node_version: m.runtime_version },
    scan: {
      generated_at: m.generated_at || p.generated_at, status: partial ? 'partial' : 'completed',
      scan_type: malware ? 'malware' : (m.scan_type || 'analyze'), scan_scope: 'codebase', ecosystems: langs, vulnerability_scan: true,
      report_id: m.report_id, asset_id: m.asset_id, asset_name: m.asset_name, asset_type: m.asset_type, machine_id: m.machine_id, tool_version: m.tool_version,
    },
  });
  return {
    metadata: meta,
    policy: { gate: { fail_on: m.scan_options?.fail_on ?? 'any' }, flags: m.scan_options ?? {}, engine: { provider: m.provider ?? null, model: m.model ?? null } },
    ...out,
    stats_extra: { source: m.scan_stats ?? null },
    diffs: p.diffs ?? null,
    compliance_summary: m.compliance_summary ?? null,
    executive_summary: p.executive_summary ?? null,
  };
}
