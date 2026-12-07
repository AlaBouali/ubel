'use strict';
// integrations/minerva/report.js — canonical report → what Minerva asks for, and the push itself.
//
// The scanner has the zip IN MEMORY (a Buffer from sca/zip_writer.js buildZip) and the canonical report as one of its entries; both go
// to the console without being read back from disk:
//   1. POST /api/v1/scans                       asset + `in_progress` report
//   2. POST /api/v1/reports/{id}/upload-url     size + sha256 of the Buffer
//   3. PUT  <presigned url>                     the Buffer
//   4. POST /api/v1/reports/{id}/complete       verdict + numbers computed here from the canonical report
import os from 'node:os';
import { isObj, isObservation } from '../../canonical/common.js';
import { MinervaClient, MinervaError, MAX_ZIP_BYTES, sha256Hex } from './client.js';
import { loadCredentials } from './credentials.js';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const ASSET_ID_RE = /^[0-9a-f]{32}$/;
const sevBucket = (s) => { const v = String(s ?? '').toLowerCase(); return SEVS.includes(v) ? v : v === 'moderate' ? 'medium' : 'info'; };   // none / informational / unknown count as info: the console has no other level
const zeroSev = () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

/** The canonical report among a bundle's entries: `report.<tag>.json` (the SBOM / SARIF entries have more dots), as a parsed object. */
export function canonicalFromEntries(entries) {
  for (const e of Array.isArray(entries) ? entries : []) {
    if (!e || !/^report\.[A-Za-z0-9_]+\.json$/.test(String(e.name))) continue;
    try {
      const j = JSON.parse(Buffer.isBuffer(e.data) ? e.data.toString('utf8') : String(e.data));
      if (isObj(j) && Array.isArray(j.findings) && Array.isArray(j.inventory) && isObj(j.metadata)) return j;
    } catch { /* not the canonical report */ }
  }
  return null;
}

/**
 * The body of POST /complete: the canonical report's own counts, sent as they are (nothing is filtered out).
 *   findings / severity   stats.findings.total / by_severity: every finding of the report, observations and false positives included
 *   observations          how many of those findings are observations
 *   categories            the same findings by type, each with its severity counts
 *   kev / violating_policy   stats.findings.by_kev.kev / violating_policy
 *   components / component_types   stats.inventory.total / by_type
 * Reports whose `stats` block is missing are counted here the same way. The console takes the numbers as sent and never opens the zip.
 */
export function buildCompletePayload(canon, size) {
  const si = canon.metadata?.scan_info || {};
  const all = canon.findings.filter(isObj);
  const inv = canon.inventory.filter(isObj);
  const fs_ = isObj(canon.stats?.findings) ? canon.stats.findings : null;
  const is_ = isObj(canon.stats?.inventory) ? canon.stats.inventory : null;

  const own = zeroSev(), byType = new Map();
  let kev = 0, violating = 0, observations = 0;
  for (const f of all) {
    const s = sevBucket(f.severity);
    own[s]++;
    const t = String(f.type ?? 'unknown');
    if (!byType.has(t)) byType.set(t, zeroSev());
    byType.get(t)[s]++;
    if (f.details?.is_kev === true) kev++;
    if (f.violate_policy === true) violating++;
    if (f.observation === true || isObservation(f)) observations++;
  }
  const severity = zeroSev();
  for (const k of SEVS) severity[k] = Number.isFinite(fs_?.by_severity?.[k]) ? fs_.by_severity[k] : own[k];

  const types = new Map();
  if (is_ && isObj(is_.by_type)) for (const [name, count] of Object.entries(is_.by_type)) types.set(name, count);
  else for (const c of inv) { const t = String(c.type ?? 'unknown'); types.set(t, (types.get(t) || 0) + 1); }

  const blocked = si.is_blocked === true;
  const violatingPolicy = Number.isFinite(fs_?.violating_policy) ? fs_.violating_policy : violating;
  return {
    size,
    status: blocked ? 'BLOCKED' : 'PASSED',
    type: String(si.scan_type ?? si.scan_family ?? 'unknown'),
    partial: si.status === 'partial',
    block_reasons: blocked ? blockReasons(canon, violatingPolicy) : [],
    kev: Number.isFinite(fs_?.by_kev?.kev) ? fs_.by_kev.kev : kev,
    stats: {
      findings: Number.isFinite(fs_?.total) ? fs_.total : all.length,
      observations,
      severity,
      categories: [...byType].map(([type, sv]) => ({ type, severity: sv })),
      violating_policy: violatingPolicy,
      components: Number.isFinite(is_?.total) ? is_.total : inv.length,
      component_types: [...types].map(([name, count]) => ({ name, count })),
    },
  };
}

function blockReasons(canon, violating) {
  const policy = canon.policy || {};
  const reason = policy.decision?.reason;
  const out = [];
  if (typeof reason === 'string' && reason.trim()) out.push(reason.trim());
  else if (Array.isArray(reason)) for (const r of reason) if (typeof r === 'string' && r.trim()) out.push(r.trim());
  if (!out.length) {
    const fo = policy.gate?.fail_on;
    out.push(violating ? `${violating} finding${violating === 1 ? '' : 's'} violate${violating === 1 ? 's' : ''} the policy${fo ? ` (fail-on ${typeof fo === 'string' ? fo : JSON.stringify(fo)})` : ''}` : 'blocked by policy');
  }
  return out;
}

/**
 * Pushes one report. Resolves `{ ok:true, status }` or `{ ok:false, step, error }`; never throws (a scan must not fail because a console is
 * down), and says nothing about it itself: the caller decides what to print.
 * @param {{zip:Buffer, canon:object, creds:{domain:string, scheme?:string, token:string}, client?:MinervaClient}} o
 */
export async function pushReport({ zip, canon, creds, client }) {
  let step = 'prepare';
  try {
    const si = canon.metadata?.scan_info || {};
    if (!ASSET_ID_RE.test(String(si.asset_id ?? ''))) throw new Error('the report has no valid asset_id (32 hex characters)');
    if (!si.report_id) throw new Error('the report has no report_id');
    if (!zip.length || zip.length > MAX_ZIP_BYTES) throw new Error(`the zip is ${zip.length} bytes; the console accepts 1..${MAX_ZIP_BYTES}`);
    const c = client || new MinervaClient(creds);
    const env = canon.metadata?.environment || {};

    step = 'scans';
    await c.createScan({
      asset_id: si.asset_id, asset_name: si.asset_name || si.asset_id, report_id: si.report_id,
      ...(si.machine_id ? { machine_id: si.machine_id } : {}),
      os_name: env.os_name || os.type(), os_version: env.os_version || os.release(),
    });
    step = 'upload-url';
    const upload = await c.uploadUrl(si.report_id, { size: zip.length, sha256: sha256Hex(zip) });
    step = 'upload';
    await c.putZip(upload, zip);
    step = 'complete';
    const done = await c.complete(si.report_id, buildCompletePayload(canon, zip.length));
    return { ok: true, status: done?.status ?? null, report_id: si.report_id };
  } catch (e) {
    return { ok: false, step, error: e instanceof MinervaError || e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Called for every report a scanner writes (canonical/index.js writeBundle): pushes it when `ubel-console join` has saved credentials.
 * No credentials: nothing happens. A failure is a warning; the report is already saved locally.
 * @returns {Promise<{ok:boolean, skipped?:boolean}>}
 */
export async function reportToConsole({ zip, entries, cli = 'ubel', log = console.error, creds = loadCredentials() } = {}) {
  if (!creds) return { ok: false, skipped: true };
  const canon = canonicalFromEntries(entries);
  if (!canon) return { ok: false, skipped: true };
  const r = await pushReport({ zip, canon, creds });
  if (r.ok) log(`[${cli}] Console        : report ${r.report_id} sent to ${creds.domain}${r.status ? ` (${r.status})` : ''}`);
  else console.warn(`[${cli}] Console upload failed at "${r.step}": ${r.error}`);
  return r;
}
