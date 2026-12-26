'use strict';
// integrations/minerva/baseline.js — the baseline of the diffs, from the console.
//
// When this machine has joined a console, the previous report that a scan is compared with is the machine's latest zip for the asset and
// report type, downloaded from the console (a presigned URL from POST /api/v1/scans) and held IN MEMORY: nothing is written to disk.
// The loaders of the previous report (`loadPreviousReport` …) are async and `await remoteBaseline()` first.
//
// No latest in the cloud, the machine has not joined, a firewall report, or the console is unreachable (short timeouts): null, and the
// loader looks in the local history exactly as before.
import path from 'node:path';
import { startScan, scanSession } from './session.js';
import { openReportId, baseScaTag } from '../../sca/report_naming.js';
import { loadCredentials } from './credentials.js';
import { MinervaClient } from './client.js';

const URL_TIMEOUT_MS = 20_000;
const ZIP_TIMEOUT_MS = 20_000;
const cache = new Map();   // `${asset_id}.${tag}` → Promise<Buffer|null>: a scan asks twice, it downloads once

/** Forgets the downloaded latest (the scan just replaced it in the console). */
export const forgetLatest = () => cache.clear();

/**
 * Firewall (install / check gate) reports run on every install, and their packages may never be installed: they are not kept in the console's
 * latest, have no cloud baseline and do not go to the watchlist. Neither does a `ubel-resbom` of one (`<tag>_firewall_resbom`).
 */
export const keepsLatest = (tag) => /^[A-Za-z0-9_]{1,64}$/.test(String(tag)) && !baseScaTag(tag).endsWith('_firewall');

async function download(creds, asset_id, tag) {
  try {
    const c = new MinervaClient(creds);
    const url = await c.latestUrl({ asset_id, report_type: tag }, { timeoutMs: URL_TIMEOUT_MS });
    if (!url) return null;
    // the download needs the scan's key: the scanner started the scan already (this is a no-op then)
    await startScan(tag, null, { creds, asset: { asset_id, asset_name: asset_id, machine_id: creds.machine_id } });
    const report_id = openReportId(tag, asset_id);
    const keyed = scanSession(report_id)?.client || c;
    return await keyed.getZip(url, { timeoutMs: ZIP_TIMEOUT_MS, reportId: report_id });
  } catch { return null; }   // unreachable or refused: the local history decides
}

/**
 * The machine's latest zip in the console for the asset of `zipPath` ($HOME/.ubel/history/<asset_id>/<timestamp>.<tag>.zip) and `tag`.
 * Never throws; does nothing unless this machine joined a console.
 * @returns {Promise<Buffer|null>}
 */
export async function remoteLatestZip(zipPath, tag, creds = loadCredentials()) {
  const asset_id = path.basename(path.dirname(String(zipPath)));
  if (!creds?.machine_id || !/^[0-9a-f]{32}$/.test(asset_id) || !keepsLatest(tag)) return null;
  const key = `${asset_id}.${tag}`;
  if (!cache.has(key)) cache.set(key, download(creds, asset_id, tag));
  return cache.get(key);
}

/**
 * The previous report from the console, in the shape of the loaders: `{ file, report }`, or null.
 * @param {string} zipPath       the zip about to be written for this scan
 * @param {string} tag           report tag
 * @param {string} entryName     report json name inside the zip
 * @param {(zip:Buffer, entry:string)=>Buffer|null} readZipEntry  the loader's own zip entry reader (it accepts a Buffer)
 * @param {(report:object)=>boolean} [accept]  the loader's own test of a usable previous report
 * @returns {Promise<{file:string, report:object}|null>}
 */
export async function remoteBaseline(zipPath, tag, entryName, readZipEntry, accept) {
  try {
    const zip = await remoteLatestZip(zipPath, tag);
    const data = zip && readZipEntry(zip, entryName);
    if (!data) return null;
    const report = JSON.parse(data.toString('utf8'));
    return !accept || accept(report) ? { file: 'minerva:latest', report } : null;
  } catch { return null; }
}
