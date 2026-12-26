'use strict';
// integrations/minerva/session.js — a scan's life on the console: started when the scanner starts, kept alive while it runs, ended by the push.
// The report id is made here and generateReportId() hands the same one to the report. Nothing happens unless this machine joined a console.
import os from 'node:os';
import path from 'node:path';
import { MinervaClient } from './client.js';
import { loadCredentials } from './credentials.js';
import { assetFor, openReportId, closeReportId } from '../../sca/report_naming.js';

const START_TIMEOUT_MS = 10_000;   // a scan must not wait for a console that is down
const sessions = new Map();        // report_id → { client, scan, stop }

export const scanSession = (reportId) => sessions.get(reportId);

/** Stops the keep-alive of a scan and forgets its id. */
export function endScan(reportId) {
  sessions.get(reportId)?.stop();
  sessions.delete(reportId);
  closeReportId(reportId);
}

/**
 * Starts the console's scan for the report of `tag` that is about to be produced. Never throws: a console problem is a warning.
 * @param {string} tag          report tag, sent as the scan_type
 * @param {string} [workingDir] the scanned directory (default: cwd), when `asset` is not given
 * @param {{asset?:object, subject?:string, machineIfNew?:boolean, machineAsset?:boolean, creds?:object}} [o]  asset: as assetFor() returns it (else
 *        subject / machineIfNew are passed to it); machineAsset: the report is filed under the machine
 */
export async function startScan(tag, workingDir, { asset, subject, machineIfNew, machineAsset = false, creds = loadCredentials() } = {}) {
  if (!creds) return;
  try {
    const a = asset || assetFor(tag, path.join(path.resolve(workingDir || process.cwd()), '.ubel'), undefined, { subject, machineIfNew });
    // runtime and developer_platform reports are filed under the machine (canonical/common.js buildMetadata)
    const asset_id = machineAsset || tag === 'runtime' ? a.machine_id : a.asset_id;
    if (!/^[0-9a-f]{32}$/.test(String(asset_id))) return;
    const report_id = openReportId(tag, a.asset_id);
    if (sessions.has(report_id)) return;
    const client = new MinervaClient(creds);
    const scan = {
      asset_id, asset_name: a.asset_name || asset_id, report_id, scan_type: tag,
      ...(a.machine_id ? { machine_id: a.machine_id } : {}), os_name: os.type(), os_version: os.release(),
    };
    sessions.set(report_id, { client, scan, stop: client.keepAlive(scan) });
    await client.createScan(scan, { attempts: 1, timeoutMs: START_TIMEOUT_MS });
  } catch (e) { console.warn(`[ubel] Console scan not started: ${e.message}`); }
}
