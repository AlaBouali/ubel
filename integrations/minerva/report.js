'use strict';
// integrations/minerva/report.js — canonical report → what Minerva asks for, and the push itself.
//
// The scanner has the zip IN MEMORY (a Buffer from sca/zip_writer.js buildZip) and the canonical report as one of its entries; both go
// to the console without being read back from disk:
//   1. POST /api/v1/scans                       asset + `in_progress` report (first sent when the scan starts: ./session.js)
//   2. POST /api/v1/reports/{id}/upload-url     size + sha256 of the Buffer
//   3. PUT  <presigned url>                     the Buffer
//   4. (machines only) the report's JSON, zipped alone, replaces the machine's latest zip for this asset + report type
//                                               — the baseline the next scan's diffs are made against (see ./baseline.js)
//   5. POST /api/v1/reports/{id}/complete       verdict + numbers computed here from the canonical report
//   6. the inventory, as JSONL, to the scan's watchlist, when its key names one (./watchlist.js)
//   7. the report's findings, as JSONL, to the scan's findings service, when its key names one (./findings.js)
//   8. then each finding's state (new / fixed / unchanged), as a second JSONL file, to the same service
import os from 'node:os';
import { isObj } from '../../canonical/common.js';
import { MinervaClient, MinervaError, MAX_ZIP_BYTES, sha256Hex } from './client.js';
import { loadCredentials } from './credentials.js';
import { forgetLatest, keepsLatest } from './baseline.js';
import { buildZip } from '../../sca/zip_writer.js';
import { scanSession, endScan, forceConsole } from './session.js';
import { sendToWatchlist } from './watchlist.js';
import { sendFindings } from './findings.js';

const ASSET_ID_RE = /^[0-9a-f]{32}$/;
const CANONICAL_ENTRY_RE = /^report\.([A-Za-z0-9_]+)\.json$/;

/** The canonical report among a bundle's entries: `report.<tag>.json` (the SBOM / SARIF entries have more dots), as a parsed object. */
export function canonicalFromEntries(entries) {
  for (const e of Array.isArray(entries) ? entries : []) {
    if (!e || !CANONICAL_ENTRY_RE.test(String(e.name))) continue;
    try {
      const j = JSON.parse(Buffer.isBuffer(e.data) ? e.data.toString('utf8') : String(e.data));
      if (isObj(j) && Array.isArray(j.findings) && Array.isArray(j.inventory) && isObj(j.metadata)) return j;
    } catch { /* not the canonical report */ }
  }
  return null;
}

/** The latest zip of a bundle: only the canonical `report.<tag>.json`, zipped. `{ tag, zip }`, or null when the bundle has none. */
export function latestZipFromEntries(entries) {
  const e = (Array.isArray(entries) ? entries : []).find((x) => x && CANONICAL_ENTRY_RE.test(String(x.name)));
  return e ? { tag: String(e.name).match(CANONICAL_ENTRY_RE)[1], zip: buildZip([{ name: e.name, data: e.data }]) } : null;
}

/**
 * The body of POST /complete. `type` is the scan type the scan was started with (the report tag: sca, os_sca, secrets, npm_firewall, …),
 * which the console keeps as the report's type. `stats` is the canonical report's own `stats` attribute, sent exactly as it is; `kev` is its
 * `stats.findings.by_kev.kev`. The console takes the numbers as sent and never opens the zip.
 */
export function buildCompletePayload(canon, size, tag) {
  const si = canon.metadata?.scan_info || {};
  const stats = isObj(canon.stats) ? canon.stats : {};
  const blocked = si.is_blocked === true;
  return {
    size,
    status: blocked ? 'BLOCKED' : 'PASSED',
    type: String(tag ?? si.scan_family ?? si.scan_type ?? 'unknown'),
    partial: si.status === 'partial',
    block_reasons: blocked ? blockReasons(canon, Number(stats.findings?.violating_policy) || 0) : [],
    kev: Number(stats.findings?.by_kev?.kev) || 0,
    stats,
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
 * Before `complete`, a machine's key also replaces the machine's latest zip (best effort: a failure is `latest_error`, the push is still ok).
 * After `complete`, the packages go to the watchlist (best effort: `watchlist`, or `watchlist_error`) and the report's findings go to
 * the findings service (best effort: `findings`, or `findings_error`), then their states (best effort: `states`, or `states_error`).
 * @param {{zip:Buffer, canon:object, entries?:object[], creds:{domain:string, scheme?:string, token:string, machine_id?:string|null}, client?:MinervaClient}} o
 */
export async function pushReport({ zip, canon, entries, creds, client }) {
  let step = 'prepare';
  let stopKeepAlive;
  try {
    const si = canon.metadata?.scan_info || {};
    if (!ASSET_ID_RE.test(String(si.asset_id ?? ''))) throw new Error('the report has no valid asset_id (32 hex characters)');
    if (!si.report_id) throw new Error('the report has no report_id');
    if (!zip.length || zip.length > MAX_ZIP_BYTES) throw new Error(`the zip is ${zip.length} bytes; the console accepts 1..${MAX_ZIP_BYTES}`);
    const session = scanSession(si.report_id);   // started with the scan
    const c = client || session?.client || new MinervaClient(creds);
    const env = canon.metadata?.environment || {};

    step = 'scans';
    const latest = latestZipFromEntries(entries);
    const payload = buildCompletePayload(canon, zip.length, session?.scan.scan_type ?? latest?.tag);
    const scan = session?.scan ?? {
      asset_id: si.asset_id, asset_name: si.asset_name || si.asset_id, report_id: si.report_id, scan_type: latest?.tag ?? payload.type,
      ...(si.machine_id ? { machine_id: si.machine_id } : {}),
      os_name: env.os_name || os.type(), os_version: env.os_version || os.release(),
      ...(forceConsole() ? { force: true } : {}),
    };
    await c.createScan(scan);
    if (!session) stopKeepAlive = c.keepAlive(scan);
    step = 'upload-url';
    const upload = await c.uploadUrl(si.report_id, { size: zip.length, sha256: sha256Hex(zip) });
    step = 'upload';
    await c.putZip(upload, zip, si.report_id);
    let latest_error;
    if (creds.machine_id && latest && keepsLatest(latest.tag)) {
      step = 'latest';
      try {
        const up = await c.latestUploadUrl(si.report_id, { report_type: latest.tag, size: latest.zip.length, sha256: sha256Hex(latest.zip) });
        await c.putZip(up, latest.zip, si.report_id);
        forgetLatest();
      } catch (e) { latest_error = e.message; }
    }
    step = 'complete';
    const done = await c.complete(si.report_id, payload);
    const listed = await sendToWatchlist(c, { reportId: si.report_id, scanType: scan.scan_type, canon });
    const logged = await sendFindings(c, { reportId: si.report_id, scanType: scan.scan_type, canon });
    return { ok: true, status: done?.status ?? null, report_id: si.report_id, ...(latest_error ? { latest_error } : {}), ...listed, ...logged };
  } catch (e) {
    return { ok: false, step, error: e instanceof MinervaError || e instanceof Error ? e.message : String(e) };
  } finally {
    stopKeepAlive?.();
    endScan(canon.metadata?.scan_info?.report_id);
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
  const r = await pushReport({ zip, canon, entries, creds });
  if (r.ok) {
    log(`[${cli}] Console        : report ${r.report_id} sent to ${creds.domain}${r.status ? ` (${r.status})` : ''}`);
    if (r.latest_error) console.warn(`[${cli}] Console latest report not updated: ${r.latest_error}`);
    if (r.watchlist) log(`[${cli}] Watchlist      : ${r.watchlist.packages} package${r.watchlist.packages === 1 ? '' : 's'} sent to ${r.watchlist.domain}`);
    if (r.watchlist_error) console.warn(`[${cli}] Watchlist not updated: ${r.watchlist_error}`);
    if (r.findings) log(`[${cli}] Findings       : ${r.findings.count} finding${r.findings.count === 1 ? '' : 's'}, ${r.findings.upgrades} recommended upgrade${r.findings.upgrades === 1 ? '' : 's'} sent to ${r.findings.domain}`);
    if (r.findings_error) console.warn(`[${cli}] Findings not sent: ${r.findings_error}`);
    if (r.states_error) console.warn(`[${cli}] Finding states not sent: ${r.states_error}`);
  } else console.warn(`[${cli}] Console upload failed at "${r.step}": ${r.error}`);
  return r;
}
