'use strict';
// integrations/minerva/findings.js — a report's findings (every scanner) → the findings service named in the scan's UBEL-KEY.
// What is sent: one JSONL file (the client's uploadFindings()), one object per finding of the canonical report:
//   {"finding_id":"…","rule_id":"…","affected_component_id":"pkg:npm/lodash@4.17.20","affected_component_name":"lodash (npm) : 4.17.20",
//    "affected_component_type":"dependency","severity":"high","confidence":"high","violate_policy":true,"status":"reachable",
//    "type":"sc_vuln","observation":false,"is_ignored":false,"ignoring_reason":null,"fixes":[{"version":"4.17.21","recommended":true,"compatibility_level":"high"}]}
// then one per package or dependency the engine recommends versions for (its `suggested_fixes`; a line with `recommendations`):
//   {"component_id":"pkg:npm/lodash@4.17.20","component_name":"lodash (npm) : 4.17.20","component_type":"dependency",
//    "recommendations":[{"version":"4.17.21","range":"4.17.x","scope":"minor","count":2,"vulnerabilities":["GHSA-…"]}]}
// The report, organization, asset and machine ids are not sent: the service reads them from the key.
// The key also says which finding types may go (typeFilter()): the others are sent neither here nor as states or upgrade advisories.
// `fixes` is the engine's ranked fix versions, for packages / dependencies (a purl or a CPE) only; an empty list otherwise. No prose is sent apart from `ignoring_reason`: the console words the advice (in the
// reader's language), including all of it for the findings that are not about a dependency (secrets, licenses).
import { isObj, sha } from '../../canonical/common.js';
import { openReportId } from '../../sca/report_naming.js';
import { scanSession } from './session.js';

// SCA dependency scans: sca, os_sca, docker_sca, agent_sca, <editor>_sca.
const SCA_TAG_RE = /^(?:[A-Za-z0-9]+_)*sca$/;
// a purl or a CPE (also behind the "<type>:" prefix normalizeReport() gives a colliding id)
const PACKAGE_ID_RE = /^(?:[a-z_]+:)?(?:pkg|cpe):/i;
const isPackage = (f, c) => [f.affected_component_id, f.details?.affected_package_id, f.details?.purl, f.details?.cpe, c?.details?.purl, c?.details?.cpe]
  .some((x) => typeof x === 'string' && PACKAGE_ID_RE.test(x));

function rankedFixes(details) {
  const ranked = isObj(details) && Array.isArray(details.fix_versions_ranked) ? details.fix_versions_ranked : [];
  return ranked.filter((r) => isObj(r) && r.version != null && String(r.version)).map((r) => ({
    version: String(r.version),
    recommended: r.recommended === true,
    compatibility_level: r.compatibility_level || '',
    ...(r.release_confidence ? { release_confidence: r.release_confidence } : {}),
  }));
}

/**
 * Which finding types the claims of a scan's UBEL-KEY let go to the findings service:
 *   sending_licences_findings  license findings go only when it is true (an absent claim is false), whatever the lists say
 *   allowed_findings_types     ["all"] (also when absent or empty) is every type, else only those listed
 *   excluded_findings_types    never those listed, even when allowed
 * @returns {(type:string) => boolean}
 */
export function typeFilter(claims) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const allowed = list(claims?.allowed_findings_types);
  const excluded = new Set(list(claims?.excluded_findings_types));
  const every = !allowed.length || allowed.includes('all');
  const licenses = claims?.sending_licences_findings === true;
  return (type) => (type !== 'license' || licenses) && !excluded.has(type) && (every || allowed.includes(type));
}

const everyType = () => true;

/** A canonical report's findings as the findings service takes them: those of a type `admits` (typeFilter()). */
export function findingItems(canon, admits = everyType) {
  const components = new Map((Array.isArray(canon?.inventory) ? canon.inventory : []).filter(isObj).map((c) => [c.component_id, c]));
  return (Array.isArray(canon?.findings) ? canon.findings : []).filter((f) => isObj(f) && admits(f.type)).map((f) => ({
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
    is_ignored: f.is_ignored === true,
    ignoring_reason: f.is_ignored === true ? f.ignoring_reason ?? null : null,
    fixes: isPackage(f, components.get(f.affected_component_id)) ? rankedFixes(f.details) : [],
  }));
}

/**
 * A canonical report's recommended upgrades as the findings service takes them: one per inventory entry the engine suggests versions for.
 * The engine plans them for the findings that violate the policy, so `count` and `vulnerabilities` are about those.
 * They name advisories: those ignored or of a type that is not `admits`-ed are taken out, and none go when no advisory type is.
 */
export function upgradeItems(canon, admits = everyType) {
  if (!admits('sc_vuln') && !admits('sc_infection')) return [];
  return (Array.isArray(canon?.inventory) ? canon.inventory : []).filter(isObj).map((c) => {
    const hidden = new Set((Array.isArray(canon.findings) ? canon.findings : [])
      .filter((f) => f && (f.is_ignored === true || !admits(f.type)) && f.affected_component_id === c.component_id)
      .map((f) => f.details?.id).filter(Boolean));
    const fixes = (Array.isArray(c.details?.suggested_fixes?.fixes) ? c.details.suggested_fixes.fixes : []).map((f) => {
      const all = Array.isArray(f?.vulnerabilities) ? f.vulnerabilities : [];
      const left = all.filter((v) => !hidden.has(v?.id));
      if (left.length === all.length) return f;
      return left.length ? { ...f, vulnerabilities: left, count: left.length } : null;
    }).filter(Boolean);
    return {
      component_id: c.component_id,
      component_name: c.component_name,
      component_type: c.type,
      recommendations: fixes.filter((f) => isObj(f) && f.version).map((f) => ({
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

/**
 * The state of every finding against the previous report, read from the canonical report: `diffs.canonical` new → "new", existing →
 * "unchanged", fixed → "fixed". A first scan has no `diffs.canonical`: every finding is "new". A partial scan marks nothing "fixed":
 * what it could not look at is missing from it too. Only findings of a type `admits`-ed are marked; each line names its type, so
 * that the service can apply the same filter.
 */
export function findingStates(canon, admits = everyType) {
  const diff = canon?.diffs?.canonical;
  const existing = new Set((diff?.existing ?? []).map((e) => e.finding_id));
  const fixed = canon?.metadata?.scan_info?.status === 'partial' ? [] : diff?.fixed ?? [];
  const mark = (f, finding_state) => ({
    finding_id: f.finding_id,
    rule_id: f.rule_id ?? '',
    affected_component_id: f.affected_component_id,
    affected_component_name: f.affected_component_name ?? '',
    affected_component_type: f.affected_component_type ?? '',
    severity: f.severity,
    type: f.type ?? '',
    finding_state,
  });
  return [
    ...(Array.isArray(canon?.findings) ? canon.findings : []).filter((f) => isObj(f) && admits(f.type))
      .map((f) => mark(f, existing.has(f.finding_id) ? 'unchanged' : 'new')),
    ...fixed.filter((f) => f.affected_component_id && admits(f.type)).map((f) => mark(f, 'fixed')),
  ];
}

/** Whether a report's findings are logged: every report, but an SCA scan that did not look for vulnerabilities (it would hide the known ones). */
export function sendsFindings(scanType, canon) {
  return !(SCA_TAG_RE.test(String(scanType)) && canon?.metadata?.scan_info?.vulnerability_scan === false);
}

/**
 * The findings and upgrades, then the finding states (a second file: the service takes it for a report it has). Best effort, never throws.
 * Nothing is sent when the key names no findings service.
 * @returns {Promise<{findings?:{domain:string, count:number, upgrades:number}, findings_error?:string, states?:number, states_error?:string}>}
 */
export async function sendFindings(client, { reportId, scanType, canon }) {
  try {
    if (!sendsFindings(scanType, canon)) return {};
    const admits = typeFilter(client.keyClaims(reportId));
    const items = findingItems(canon, admits), upgrades = upgradeItems(canon, admits);
    const domain = await client.uploadFindings(reportId, [...items, ...upgrades]);
    if (!domain) return {};
    const findings = { domain, count: items.length, upgrades: upgrades.length };
    try {
      const states = findingStates(canon, admits);
      await client.uploadFindingStates(reportId, states);
      return { findings, states: states.length };
    } catch (e) { return { findings, states_error: e.message }; }
  } catch (e) { return { findings_error: e.message }; }
}

/**
 * The ignored findings of the scan of a report, finding_id → reason. Never throws: when the list cannot be read, nothing is ignored.
 * @returns {Promise<Map<string,string>>}
 */
export async function fetchIgnored(reportId) {
  try {
    const session = scanSession(reportId);
    if (session) return new Map((await session.client.ignoredFindings(reportId)).map((i) => [i.finding_id, i.reason]));
  } catch (e) { console.warn(`[ubel] Ignored findings not read: ${e.message}`); }
  return new Map();
}

/** Sets `is_ignored` and `ignoring_reason` on the vulnerabilities of a scan of the SCA engine, before the policy is applied. */
export async function markIgnored(vulnerabilities, { reportTag, assetId }) {
  const ignored = await fetchIgnored(openReportId(reportTag, assetId));
  for (const v of vulnerabilities) {
    // the finding_id of the canonical report (canonical/adapters/sca.js)
    const id = sha(`${v.id}-${v.ecosystem ?? 'unknown'}-${v.affected_dependency ?? 'unknown'}@${v.affected_dependency_version ?? ''}`);
    v.is_ignored = ignored.has(id);
    v.ignoring_reason = ignored.get(id) ?? null;
  }
}
