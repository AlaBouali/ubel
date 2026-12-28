'use strict';
// integrations/minerva/findings.js — an SCA report's findings → the findings service named in the scan's UBEL-KEY.
// What is sent: one JSONL file (the client's uploadFindings()), one object per finding of the canonical report:
//   {"finding_id":"…","rule_id":"…","affected_component_id":"pkg:npm/lodash@4.17.20","affected_component_name":"lodash (npm) : 4.17.20",
//    "affected_component_type":"dependency","severity":"high","confidence":"high","violate_policy":true,"status":"reachable",
//    "type":"sc_vuln","observation":false,"fixes":[{"version":"4.17.21","recommended":true,"compatibility_level":"high"}]}
// then one per package or dependency the engine recommends versions for (its `suggested_fixes`; a line with `recommendations`):
//   {"component_id":"pkg:npm/lodash@4.17.20","component_name":"lodash (npm) : 4.17.20","component_type":"dependency",
//    "recommendations":[{"version":"4.17.21","range":"4.17.x","scope":"minor","count":2,"vulnerabilities":["GHSA-…"]}]}
// The report, organization, asset and machine ids are not sent: the service reads them from the key.
// `fixes` is the engine's ranked fix versions, for dependency findings only. No prose is sent: the console words the advice (in the
// reader's language), including all of it for the findings that are not about a dependency (secrets, licenses).
import { isObj, sha } from '../../canonical/common.js';
import { openReportId } from '../../sca/report_naming.js';
import { scanSession } from './session.js';

// SCA dependency scans: sca, os_sca, docker_sca, agent_sca, <editor>_sca. Not firewall, secrets-only or license-only reports.
const SCA_TAG_RE = /^(?:[A-Za-z0-9]+_)*sca$/;
const DEPENDENCY_TYPES = new Set(['sc_vuln', 'sc_infection']);

function rankedFixes(details) {
  const ranked = isObj(details) && Array.isArray(details.fix_versions_ranked) ? details.fix_versions_ranked : [];
  return ranked.filter((r) => isObj(r) && r.version != null && String(r.version)).map((r) => ({
    version: String(r.version),
    recommended: r.recommended === true,
    compatibility_level: r.compatibility_level || '',
    ...(r.release_confidence ? { release_confidence: r.release_confidence } : {}),
  }));
}

/** A canonical report's findings as the findings service takes them. */
export function findingItems(canon) {
  return (Array.isArray(canon?.findings) ? canon.findings : []).filter(isObj).map((f) => ({
    finding_id: f.finding_id,
    rule_id: f.rule_id,
    affected_component_id: f.affected_component_id,
    affected_component_name: f.affected_component_name,
    affected_component_type: f.affected_component_type,
    severity: f.severity,
    confidence: f.confidence ?? null,
    violate_policy: f.violate_policy ?? null,
    status: f.status,
    type: f.type,
    observation: f.observation === true,
    fixes: DEPENDENCY_TYPES.has(f.type) ? rankedFixes(f.details) : [],
  }));
}

/**
 * A canonical report's recommended upgrades as the findings service takes them: one per inventory entry the engine suggests versions for.
 * The engine plans them for the findings that violate the policy, so `count` and `vulnerabilities` are about those.
 */
export function upgradeItems(canon) {
  return (Array.isArray(canon?.inventory) ? canon.inventory : []).filter(isObj).map((c) => {
    const fixes = c.details?.suggested_fixes?.fixes;
    return {
      component_id: c.component_id,
      component_name: c.component_name,
      component_type: c.type,
      recommendations: (Array.isArray(fixes) ? fixes : []).filter((f) => isObj(f) && f.version).map((f) => ({
        version: String(f.version),
        range: f.range?.label || '',
        scope: f.range?.scope || '',
        count: Number.isInteger(f.count) ? f.count : 0,
        vulnerabilities: [...new Set((Array.isArray(f.vulnerabilities) ? f.vulnerabilities : []).map((v) => v?.id).filter(Boolean))],
        ...(f.release_confidence ? { release_confidence: f.release_confidence } : {}),
      })),
    };
  }).filter((u) => u.recommendations.length);
}

/** Whether a report's findings are logged: an SCA scan that looked for vulnerabilities (one that did not would hide the known ones). */
export function sendsFindings(scanType, canon) {
  const si = canon?.metadata?.scan_info || {};
  return SCA_TAG_RE.test(String(scanType)) && si.scan_family === 'sca' && si.vulnerability_scan !== false;
}

/**
 * Best effort, never throws. Nothing is sent for a report that is not an SCA scan, or when the key names no findings service.
 * @returns {Promise<{findings?:{domain:string, count:number, upgrades:number}, findings_error?:string}>}
 */
export async function sendFindings(client, { reportId, scanType, canon }) {
  try {
    if (!sendsFindings(scanType, canon)) return {};
    const items = findingItems(canon), upgrades = upgradeItems(canon);
    const domain = await client.uploadFindings(reportId, [...items, ...upgrades]);
    return domain ? { findings: { domain, count: items.length, upgrades: upgrades.length } } : {};
  } catch (e) { return { findings_error: e.message }; }
}

/**
 * Sets `is_ignored` and `ignoring_reason` on the vulnerabilities of an SCA scan, before the policy is applied. Never throws: when the
 * list cannot be read, nothing is ignored.
 */
export async function markIgnored(vulnerabilities, { reportTag, assetId }) {
  if (!SCA_TAG_RE.test(String(reportTag))) return;
  let ignored = new Map();
  try {
    const reportId = openReportId(reportTag, assetId);
    const session = scanSession(reportId);
    if (session) ignored = new Map((await session.client.ignoredFindings(reportId)).map((i) => [i.finding_id, i.reason]));
  } catch (e) { console.warn(`[ubel] Ignored findings not read: ${e.message}`); }
  for (const v of vulnerabilities) {
    // the finding_id of the canonical report (canonical/adapters/sca.js)
    const id = sha(`${v.id}-${v.ecosystem ?? 'unknown'}-${v.affected_dependency ?? 'unknown'}@${v.affected_dependency_version ?? ''}`);
    v.is_ignored = ignored.has(id);
    v.ignoring_reason = ignored.get(id) ?? null;
  }
}
