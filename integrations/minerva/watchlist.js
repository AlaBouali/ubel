'use strict';
// integrations/minerva/watchlist.js — a finished report's packages → the watchlist named in the scan's UBEL-KEY.
// What is sent: a JSONL file, one object per package (the client's updateWatchlist()):
//   {"id":"pkg:npm/%40babel/core@7.24.0","name":"@babel/core","version":"7.24.0","ecosystem":"npm","license":"MIT"}
// id is the purl or CPE and is never repeated; license is an SPDX expression (sca/license_checker.js), "" when unknown.
// It is sent when a report is pushed (sendToWatchlist()), and on demand by `ubel-console sync` (syncRepoWatchlist(), syncMachineWatchlist()).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isObj } from '../../canonical/common.js';
import { latestReportsRoot, reportFileName, scaReportTag, generateReportId, closeReportId } from '../../sca/report_naming.js';
import { classifyLicense } from '../../sca/license_checker.js';
import { keepsLatest } from './baseline.js';

const OS_TYPES = new Set(['deb', 'rpm', 'apk']);
const QUALIFIERS = new Set(['distro', 'arch', 'epoch']);
const WP_SLUGS = new Map([['sitekit', 'google-site-kit']]);   // the name EASM reads off the page → the wordpress.org slug
// The ecosystem of a purl type, as the collectors name it, for an entry that does not say (any other type is its own name)
const ECOSYSTEMS = new Map([['pypi', 'python'], ['cargo', 'rust'], ['maven', 'java'], ['composer', 'php'], ['gem', 'ruby'], ['nuget', 'dotnet'], ['pub', 'dart']]);

// Percent-decodes until nothing changes: some scanners hand over names that are already encoded ("%2540angular%2Fcore").
function decode(s) {
  for (let i = 0; i < 3; i++) {
    let d;
    try { d = decodeURIComponent(s); } catch { return s; }
    if (d === s) break;
    s = d;
  }
  return s;
}
// Everything but A-Z a-z 0-9 . - _ ~ is percent-encoded, as the vulnerability index writes names ("gtk%2B3.0", "%40angular").
const encode = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

// One purl in the gateway's form and its parts, or null when it cannot be looked up (no version; an OS package without its distro namespace).
// An OS package goes by its SOURCE package when that differs, with the `distro` qualifier of its release (as the SCA engine looks it up).
function fromPurl(purl, details) {
  const [body] = purl.split('#');
  const [path, query = ''] = body.split(/\?(.*)/s);
  const rest = path.slice(4);
  let at = -1;   // the first "@" that does not start a segment: a raw npm scope is part of the name
  for (let i = 1; i < rest.length && at < 0; i++) if (rest[i] === '@' && rest[i - 1] !== '/') at = i;
  if (at < 0) return null;
  let [type, ...name] = rest.slice(0, at).split('/');
  type = type.toLowerCase();
  name = decode(name.join('/')).split('/').filter(Boolean);
  let version = rest.slice(at + 1);
  const qualifiers = query.split('&').filter((q) => QUALIFIERS.has(q.split('=')[0]));
  if (OS_TYPES.has(type)) {
    if (name.length < 2) return null;
    if (details.source_name) { name[name.length - 1] = details.source_name; version = details.source_version || version; }
    if (details.distro && !qualifiers.some((q) => q.startsWith('distro='))) qualifiers.push(`distro=${encode(details.distro)}`);
  }
  // WordPress plugins and themes installed with Composer (wpackagist) are looked up as what they are
  const wp = type === 'composer' && /^wpackagist-(plugin|theme)$/.exec(name[0] || '');
  if (wp) { type = `wordpress_${wp[1]}`; name = name.slice(1); }
  if (!type || !name.length || !/^\S*\d\S*$/.test(version)) return null;   // a version has a digit: not "", "*", "latest"
  const id = `pkg:${type}/${name.map(encode).join('/')}@${version}${qualifiers.length ? `?${qualifiers.join('&')}` : ''}`;
  return { id, type, path: name, version: decode(version) };
}

// A CPE 2.3 name with a real part, vendor, product and version, or null: a wildcard vendor or product matches nothing in the index.
function fromCpe(cpe) {
  const f = cpe.split(/(?<!\\):/);
  const named = (v) => !!v && v !== '*' && v !== '-';
  const ok = !/[\r\n]/.test(cpe) && f.length >= 6 && f.length <= 13 && f[1] === '2.3' && /^[aoh]$/i.test(f[2]) && named(f[3]) && named(f[4]) && named(f[5]);
  const bare = (v) => v.replace(/\\(.)/g, '$1');
  return ok ? { id: cpe, type: null, path: [bare(f[4])], version: bare(f[5]) } : null;
}

function parseId(id, details) {
  const s = typeof id === 'string' ? id.trim() : '';
  if (/^pkg:/i.test(s)) return fromPurl(s, details);
  if (/^cpe:/i.test(s)) return fromCpe(s);
  return null;
}

const text = (v) => (typeof v === 'string' || typeof v === 'number' ? String(v).trim() : '');

// The name the id stands for. An OS package (its source package), a WordPress extension (its slug) and a purl of an EASM finding
// (which is named after the product: "angular" for @angular/core) go by the id's name.
function nameOf({ type, path }, details) {
  if (OS_TYPES.has(type)) return path[path.length - 1];
  if (type?.startsWith('wordpress_') || (type && details.ecosystem === 'web')) return path.join('/');
  return text(details.name) || path.join('/');
}

function ecosystemOf({ type, path }, details) {
  if (type?.startsWith('wordpress_')) return type;
  const own = text(details.ecosystem);
  // EASM calls everything "web": the purl type says more
  if (own && own !== 'unknown' && !(own === 'web' && type)) return own;
  if (!type) return '';
  return OS_TYPES.has(type) ? path[0].toLowerCase() : ECOSYSTEMS.get(type) || type;
}

// The entry's license as an SPDX expression, "" when there is none or it cannot be read (free text, "SEE LICENSE IN …").
function licenseOf(details) {
  const info = classifyLicense(details.license ?? details.licenses);
  return info.spdx ?? (info.category === 'proprietary' ? 'Proprietary' : '');   // npm's "UNLICENSED": no license is granted
}

// Several packages can share an id (the binary packages of one source package): all of their licenses apply. Sorted, so that the
// order the packages were found in changes nothing.
function allOf(licenses) {
  const l = [...licenses].sort();
  return l.length < 2 ? l[0] ?? '' : l.map((x) => (/ OR /.test(x) ? `(${x})` : x)).join(' AND ');
}

// Every identifier of one inventory entry. A WordPress plugin or theme found by EASM is known to the gateway by its slug only.
function idsOf(c) {
  const d = isObj(c.details) ? c.details : {};
  if (d.low_confidence_version === true) return [];   // e.g. a bare "3": it would match the product's whole history
  if (d.wp_kind === 'plugin' || d.wp_kind === 'theme') {
    const name = String(d.name ?? '').trim().toLowerCase();
    return name && d.version ? [`pkg:wordpress_${d.wp_kind}/${encode(WP_SLUGS.get(name) || name)}@${encode(String(d.version))}`] : [];
  }
  return [c.component_id, d.id, ...(Array.isArray(d.ids) ? d.ids : []), d.purl, d.cpe];
}

/**
 * A canonical report's inventory as the watchlist takes it: one `{id, name, version, ecosystem, license}` per purl or CPE, in the form
 * the gateway looks up. All are strings; ecosystem and license can be empty.
 */
export function watchlistItems(canon) {
  const out = new Map();   // id → { item, licenses }
  for (const c of Array.isArray(canon?.inventory) ? canon.inventory : []) {
    if (!isObj(c)) continue;
    const details = isObj(c.details) ? c.details : {};
    for (const raw of idsOf(c)) {
      const p = parseId(raw, details);
      if (!p) continue;
      let seen = out.get(p.id);
      if (!seen) out.set(p.id, seen = { item: { id: p.id, name: nameOf(p, details), version: p.version, ecosystem: ecosystemOf(p, details), license: '' }, licenses: new Set() });
      else seen.item.ecosystem ||= ecosystemOf(p, details);
      const license = licenseOf(details);
      if (license) seen.licenses.add(license);
    }
  }
  return [...out.values()].map(({ item, licenses }) => ({ ...item, license: allOf(licenses) }));
}

// The dependencies of a repository, collected as `ubel-npm health` collects them: every ecosystem under the folder, no OS packages.
// Only the collection: no vulnerability lookup and no report.
async function repoItems(dir) {
  const { NodeManager } = await import('../../sca/node_runner.js');   // the collectors are loaded only for a sync
  const manager = new NodeManager();
  await manager.getInstalled(dir, { full_stack: true, scan_os: false, scan_node: true, scan_scope: 'repository' });
  return watchlistItems({ inventory: manager.inventoryData.map((c) => ({ component_id: c.id, details: c })) });
}

// The OS packages of this machine, collected now as a host scan collects them. Only the collection: no vulnerability lookup and no report.
async function hostItems() {
  let scanner;
  if (process.platform === 'win32') {
    const { WindowsHostScanner } = await import('../../sca/windows_runner.js');
    scanner = new WindowsHostScanner();
  } else {
    const { LinuxHostScanner } = await import('../../sca/linux_runner.js');
    scanner = new LinuxHostScanner();
  }
  await scanner.getInstalled();
  return watchlistItems({ inventory: scanner.inventoryData.map((c) => ({ component_id: c.id, details: c })) });
}

// The SCA tags the scanners give a report: a repository's dependency scan, and a host scan of this machine (os_sca on Windows and Linux).
const repoTag = () => scaReportTag({ checkMode: 'health' });
const hostTag = () => scaReportTag({ checkMode: 'health', scanOs: true });

const latestZipPath = (asset_id, tag) => path.join(latestReportsRoot(), asset_id, reportFileName('latest', tag, 'zip'));

// The packages of the latest report of one scan type that this machine saved for an asset ($HOME/.ubel/latest_reports/<asset_id>/).
async function reportItems(asset_id, tag) {
  const file = latestZipPath(asset_id, tag);
  const { readZipEntry } = await import('../../sca/engine.js');   // imported here: the engine imports this module's importers
  const data = readZipEntry(file, reportFileName('report', tag, 'json'));
  if (!data) throw new Error(`${file} holds no ${tag} report`);
  return watchlistItems(JSON.parse(data.toString('utf8')));
}

// Makes the report id, has the console issue the UBEL-KEY for it and the scan type, and sends the packages. domain null: the key names no watchlist.
async function sendWithNewKey(client, ids, tag, items) {
  if (!items.length) throw new Error(`there are no packages to send for asset ${ids.asset_id}`);   // before the console is asked for a key
  const report_id = generateReportId(tag, ids.asset_id);
  try {
    const { id, claims } = await client.refreshWatchlist({ ...ids, report_id, scan_type: tag });
    const domain = claims.assigned_watchlist_domain;
    if (typeof domain !== 'string' || !domain.trim()) return { domain: null };
    let already = false;
    await client.updateWatchlist(id, items, { onDuplicate: () => { already = true; } });
    return { domain, scan_type: tag, packages: items.length, already };
  } finally { closeReportId(report_id); }
}

/**
 * `ubel-console sync asset`, for repositories / code bases only: collects the dependencies of `dir` now (as `ubel-npm health` does) and sends
 * them to the asset's `sca` list, with a new report id and a UBEL-KEY from the console. Throws when there is nothing it can send.
 * @param {import('./client.js').MinervaClient} client
 * @param {{asset_id:string, asset_name?:string, machine_id:string}} ids  asset_name: registers an asset the console doesn't have yet
 * @param {string} dir  the repository
 * @returns {Promise<{domain:string|null, scan_type?:string, packages?:number, already?:boolean}>} domain null: the key names no watchlist
 */
export async function syncRepoWatchlist(client, ids, dir) {
  const items = await repoItems(dir);
  if (!items.length) throw new Error(`no dependencies found in ${dir} (are they installed?)`);
  return sendWithNewKey(client, ids, repoTag(), items);
}

/**
 * `ubel-console sync machine`: collects the OS packages of this machine now (Windows, Linux) and sends them with a new report id and a
 * UBEL-KEY from the console; no earlier scan is needed. They replace the list of the tag this machine's scans already fill (the saved
 * `os_sca` report, else the saved `sca` one as ubel-apt / -dnf / -yum write, else the host scan's tag). Elsewhere (macOS) there is no
 * OS package collector: the packages of the latest saved report are sent. Throws when there is nothing it can send.
 * @param {import('./client.js').MinervaClient} client
 * @param {string} machine_id  a valid id (it names a folder); as an asset, its asset id is the machine id
 */
export async function syncMachineWatchlist(client, machine_id) {
  const tags = [...new Set([hostTag(), repoTag()])];
  const saved = tags.find((t) => fs.existsSync(latestZipPath(machine_id, t)));
  const live = process.platform === 'win32' || process.platform === 'linux';
  if (!live && !saved) throw new Error(`no ${tags.join(' or ')} report of asset ${machine_id} on this machine: run a scan first`);
  const items = live ? await hostItems() : await reportItems(machine_id, saved);
  return sendWithNewKey(client, { asset_id: machine_id, asset_name: os.hostname(), machine_id }, saved ?? hostTag(), items);
}

/**
 * Best effort, never throws. Nothing is sent for a firewall report (its packages may never be installed), a report with no purl or CPE,
 * or a key that names no watchlist.
 * @returns {Promise<{watchlist?:{domain:string, packages:number}, watchlist_error?:string}>}
 */
export async function sendToWatchlist(client, { reportId, scanType, canon }) {
  try {
    if (!keepsLatest(scanType)) return {};
    const items = watchlistItems(canon);
    if (!items.length) return {};
    const domain = await client.updateWatchlist(reportId, items);
    return domain ? { watchlist: { domain, packages: items.length } } : {};
  } catch (e) { return { watchlist_error: e.message }; }
}
