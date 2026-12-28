'use strict';
// report.js — the ubel-mcp-client / ubel-mcp-server report, built with the SAME payload builder and HTML template as ubel-mobile, ubel-binary and
// ubel-package (mobile/lib/report.js): dashboard, executive summary, servers, vulnerabilities / secrets / misconfigurations, detailed stats,
// compliance mapping, diff against the previous scan of the same kind, and scan info. The file layout, report id, asset identity and history zip
// are the shared ones too (.ubel/reports/latest.mcp_client.* / latest.mcp_server.*, ~/.ubel/history/<asset>/<timestamp>.<tag>.zip).
//
// Each declared or probed server is one entry of `apps` with platform "mcp". Everything a server or a configuration said is attacker-controlled
// text; the shared template escapes every value it renders.

import fs from 'node:fs';
import path from 'node:path';
import { buildPayload, buildHtml } from '../../mobile/lib/report.js';
import { diffReports, reportIdentity } from '../../mobile/index.js';
import { loadPreviousReport } from '../../cloud/lib/previous_report.js';
import { reportTimestamp, reportFileName, historyZipPath, updateLatestReportZip, atomicWriteFile, assetFor, generateReportId } from '../../sca/report_naming.js';

import { writeCanonical, writeBundle, restoreNative, nativeBaseline } from '../../canonical/index.js';
import { clearGate } from '../../canonical/ignored.js';
/** Tool-definition hashes of the previous scan, by server key, for rug-pull detection. */
export function loadBaseline(workingDir, tag) {
  const map = new Map();
  try {
    const j = JSON.parse(fs.readFileSync(path.join(workingDir, '.ubel', 'reports', reportFileName('latest', tag, 'json')), 'utf8'));
    for (const s of j.apps || j.servers || []) if (s.key && Array.isArray(s.definitions?.tools)) map.set(s.key, { tools: s.definitions.tools });   // a report in the module's own shape (written by an older release)
    // The file is the CANONICAL report: a server is a `remote_mpc_server` entry (its record, key included, is in `details`) and what it told the model is
    // the `remote_mpc_tool` entries under it, each with the hashes of its definition.
    if (Array.isArray(j.inventory)) {
      const tools = new Map();
      for (const c of j.inventory) if (c?.type === 'remote_mpc_tool' && c.details?.kind === 'tool' && c.parent_component_id != null && c.details.name != null) {
        if (!tools.has(c.parent_component_id)) tools.set(c.parent_component_id, []);
        tools.get(c.parent_component_id).push({ name: c.details.name, hash: c.details.hash, description_hash: c.details.description_hash, schema_hash: c.details.schema_hash });
      }
      for (const c of j.inventory) if (c?.type === 'remote_mpc_server' && c.details?.key && tools.has(c.component_id) && !map.has(c.details.key)) map.set(c.details.key, { tools: tools.get(c.component_id) });
      // an agent skill: what it was made of (a SHA-256 per file and one over all of them), for ubel-agent-skill's integrity check
      for (const c of j.inventory) if (c?.type === 'agent_skill' && c.details?.key && c.details.integrity && typeof c.details.integrity === 'object' && !map.has(c.details.key)) map.set(c.details.key, { skill: c.details.integrity });
    }
  } catch { /* first scan, or an unreadable previous report: no baseline */ }
  return map;
}

/**
 * @param {{tag:string, tool:string, meta:object, scan:{servers:object[], findings:object, notes:object, files:object[], scanned:object}, identity:string, workingDir:string, quiet?:boolean}} o
 *   scan.findings is a Findings object whose list is already filtered by --min-severity.
 */
export async function writeReports({ tag, tool, meta, scan, identity, subject, workingDir, quiet }) {
  const ts = reportTimestamp(new Date());
  const latestDir = path.join(workingDir, '.ubel', 'reports');
  fs.mkdirSync(latestDir, { recursive: true });
  const asset = assetFor(tag, path.join(workingDir, '.ubel'), undefined, { subject });
  const zipPath = historyZipPath(ts, tag, asset.asset_id);
  const jsonName = reportFileName('report', tag, 'json');
  const apps = scan.servers.map(s => ({ platform: 'mcp', ...s }));
  const sum = scan.scanned || {};
  const isSkill = tool === 'ubel-agent-skill';
  const isClient = tool === 'ubel-mcp-client';
  const mcp = {
    mode: isSkill ? 'skill' : isClient ? 'client' : 'server', clients: [...new Set(scan.servers.map(s => s.client))].sort(), config_files: scan.files.length, skills: isSkill ? scan.servers.length : 0, sources: scan.servers.filter(s => s.transport === 'source').length,
    probed: scan.servers.filter(s => s.remote?.mcp).length, unauthenticated: scan.servers.filter(s => s.remote?.unauthenticated === true).length,
    tools: scan.servers.reduce((n, s) => n + (s.definitions?.tools?.length || 0), 0), packages: sum.packages || 0, processes: sum.processes || 0,
  };
  const target = {
    file: isSkill ? `Agent skill scan (${apps.length} item${apps.length === 1 ? '' : 's'})` : isClient ? `MCP client configuration (${scan.files.length} file${scan.files.length === 1 ? '' : 's'}, ${apps.length} entr${apps.length === 1 ? 'y' : 'ies'})` : `MCP server scan (${apps.length} target${apps.length === 1 ? '' : 's'})`,
    kind: isSkill ? 'agent-skill' : isClient ? 'mcp-client' : 'mcp-server', size_bytes: 0, sha256: null, identity, mcp, config_files: scan.files,
  };
  const base = { schema: 'ubel-mcp/2', tool, ...meta, report_id: generateReportId(tag, asset.asset_id), asset_id: asset.asset_id, asset_name: asset.asset_name, asset_type: asset.asset_type, machine_id: asset.machine_id };
  // `packages`: the launcher packages that were analysed, with the code chunks the static engines cut; the canonical report files them as `code_mcp_component`
  const build = diffs => ({ ...buildPayload({ meta: base, target, apps, findings: scan.findings, dependencies: [], dependencySummary: null, notes: scan.notes, diffs }), packages: scan.packages || [] });
  let payload = build(null);
  const previous = await loadPreviousReport(zipPath, tag, jsonName, r => { const n = restoreNative(r); return !!n && reportIdentity(n) === reportIdentity(payload); });   // zips hold the canonical report
  const nativePrev = nativeBaseline(previous);   // the module's own payload shape, for its native diff logic
  payload = build(diffReports(nativePrev, payload));
  // The module's own JSON / HTML are not written: the canonical JSON + HTML are the report (latest.<tag>.* and the zip's report.<tag>.*).
  const canonical = await writeCanonical({ payload, tag, cli: tool, cwd: workingDir, latestDir, atomicWrite: atomicWriteFile, log: quiet ? () => {} : console.log, previous });
  clearGate(meta.gate, canonical.verdict);
  await writeBundle({ zipPath, entries: canonical, atomicWrite: atomicWriteFile, cli: tool, log: quiet ? () => {} : undefined });
  updateLatestReportZip(zipPath, tag);
  if (!quiet) {
    console.log(`[${tool}] Bundle      : ${zipPath}`);
  }
  return payload;
}
