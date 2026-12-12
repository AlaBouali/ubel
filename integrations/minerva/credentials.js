'use strict';
// integrations/minerva/credentials.js — where `ubel-console join` keeps what the console gave this machine, one folder per organization.
//
//   $HOME/.ubel/console/<org_id>/credentials.json
//   { "domain": "console.example.com", "scheme": "https", "token": "<api key>", "machine_id": "…", "username": "<who joined>",
//     "org_id": "…", "org_name": "…", "org_slug": "…", "joined_at": "<iso>" }
//   $HOME/.ubel/console/current.json
//   { "org_id": "…" }                       the organization the reports are sent to: the one joined last, or the one `ubel-console switch` chose
//
// `domain` is the host (and port, if any) of the console, `token` is the API key sent as `UBEL-API-KEY`. Every report a scanner writes is
// pushed to the current organization's console while its file exists (see ./index.js). Files are private to the user (0600, folders 0700).
// A file at $HOME/.ubel/console/credentials.json (written before organizations had their own folder) is still used while no organization
// is current.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

export const credentialsDir = () => path.join(os.homedir(), '.ubel', 'console');
export const currentOrgPath = () => path.join(credentialsDir(), 'current.json');
export const legacyCredentialsPath = () => path.join(credentialsDir(), 'credentials.json');

// The id comes from the console and becomes a folder name: letters, digits, `. _ -`, not starting with a dot (no `.`, `..`, no separators).
const ORG_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const isValidOrgId = (id) => typeof id === 'string' && ORG_ID_RE.test(id);

/** $HOME/.ubel/console/<org_id>/credentials.json */
export function credentialsPath(orgId) {
  if (!isValidOrgId(orgId)) throw new Error(`invalid organization id: ${orgId}`);
  return path.join(credentialsDir(), orgId, 'credentials.json');
}

// host[:port] only: a name, an IPv4 address or a bracketed IPv6 address. Nothing that could add a path, a query or credentials to the URL.
const DOMAIN_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/;
export const isValidDomain = (d) => typeof d === 'string' && d.length <= 255 && DOMAIN_RE.test(d);

/** Base URL of the console: `<scheme>://<domain>`. */
export const baseUrl = (c) => `${c.scheme === 'http' ? 'http' : 'https'}://${c.domain}`;

// Writes `body` atomically (temp file in the same folder, then rename), readable by the user only.
function writeFileAtomic(file, body) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, body, { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch { /* not supported on this filesystem (Windows) */ }
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* never created */ }
    throw e;
  }
}

const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);

/**
 * One credentials file, or null when it is missing or unusable (a warning says so, once per process, and the scan goes on without a console).
 * @returns {{domain:string, scheme:'http'|'https', token:string, machine_id:string|null, username:string|null, org_id:string|null, org_name:string|null, org_slug:string|null, joined_at:string|null}|null}
 */
let warned = false;
function readCredentialsFile(file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (e) {
    if (e && e.code !== 'ENOENT' && !warned) { warned = true; console.warn(`[ubel-console] cannot read ${file}: ${e.message}`); }
    return null;
  }
  try {
    const j = JSON.parse(raw);
    const domain = typeof j?.domain === 'string' ? j.domain.trim() : '';
    const token = typeof j?.token === 'string' ? j.token.trim() : '';
    if (!isValidDomain(domain) || !token) throw new Error('"domain" and "token" are required');
    return {
      domain, token,
      scheme: j.scheme === 'http' ? 'http' : 'https',
      machine_id: str(j.machine_id),
      username: str(j.username),
      org_id: str(j.org_id),
      org_name: str(j.org_name),
      org_slug: str(j.org_slug),
      joined_at: str(j.joined_at),
    };
  } catch (e) {
    if (!warned) { warned = true; console.warn(`[ubel-console] ignoring ${file}: ${e.message} (run \`ubel-console join <url>\` again)`); }
    return null;
  }
}

/** The id of the current organization (the one joined last, or chosen with `switch`), or null. */
export function currentOrgId() {
  try {
    const id = JSON.parse(fs.readFileSync(currentOrgPath(), 'utf8'))?.org_id;
    return isValidOrgId(id) ? id : null;
  } catch { return null; }
}

/**
 * The credentials the scanners use: the current organization's, or null when this machine has not joined a console. With `file`, that
 * credentials file instead.
 */
export function loadCredentials(file) {
  if (file) return readCredentialsFile(file);
  const org = currentOrgId();
  return readCredentialsFile(org ? credentialsPath(org) : legacyCredentialsPath());
}

/**
 * Writes the credentials of one organization to $HOME/.ubel/console/<org_id>/credentials.json (or `file`). It does not make that
 * organization the current one: see setCurrentOrg(). Returns the path.
 */
export function saveCredentials({ domain, scheme = 'https', token, machine_id = null, username = null, org_id, org_name = null, org_slug = null }, file) {
  if (!isValidDomain(domain)) throw new Error(`invalid domain: ${domain}`);
  if (typeof token !== 'string' || !token) throw new Error('missing token');
  const target = file || credentialsPath(org_id);
  const body = JSON.stringify({
    domain, scheme: scheme === 'http' ? 'http' : 'https', token, machine_id, username,
    org_id, org_name, org_slug, joined_at: new Date().toISOString(),
  }, null, 2) + '\n';
  writeFileAtomic(target, body);
  return target;
}

/** Makes `orgId` the organization the reports go to. Throws when this machine has not joined it. Returns its credentials. */
export function setCurrentOrg(orgId) {
  if (!isValidOrgId(orgId)) throw new Error(`invalid organization id: ${orgId}`);
  const creds = readCredentialsFile(credentialsPath(orgId));
  if (!creds) throw new Error(`this machine has not joined organization ${orgId}`);
  writeFileAtomic(currentOrgPath(), JSON.stringify({ org_id: orgId }, null, 2) + '\n');
  return creds;
}

/**
 * Leaves an organization on this machine: deletes its credentials.json (and its folder, once empty). When it was the current organization,
 * none is current afterwards (the reports stop being sent until `switch` or `join`: they never silently go to another console).
 * Nothing is sent to the console: the machine's API key stays valid there until it is revoked in the console.
 * Throws when this machine has not joined the organization. Returns what was removed.
 */
export function leaveOrg(orgId) {
  if (!isValidOrgId(orgId)) throw new Error(`invalid organization id: ${orgId}`);
  const file = credentialsPath(orgId);
  const creds = readCredentialsFile(file);
  if (!creds) throw new Error(`this machine has not joined organization ${orgId}`);
  const wasCurrent = currentOrgId() === orgId;
  fs.unlinkSync(file);
  try { fs.rmdirSync(path.dirname(file)); } catch { /* something else is in the folder: it stays */ }
  if (wasCurrent) { try { fs.unlinkSync(currentOrgPath()); } catch { /* already gone */ } }
  return { creds, wasCurrent };
}

/**
 * Every organization this machine joined, one per folder of $HOME/.ubel/console, sorted by name. `org_id` is the folder's name.
 * @returns {Array<ReturnType<typeof readCredentialsFile> & {current:boolean}>}
 */
export function listOrgs() {
  let dirs;
  try { dirs = fs.readdirSync(credentialsDir(), { withFileTypes: true }).filter((d) => d.isDirectory() && isValidOrgId(d.name)); } catch { return []; }
  const current = currentOrgId();
  const out = [];
  for (const d of dirs) {
    const c = readCredentialsFile(credentialsPath(d.name));
    if (c) out.push({ ...c, org_id: d.name, current: d.name === current });
  }
  return out.sort((a, b) => String(a.org_name || a.org_id).localeCompare(String(b.org_name || b.org_id)) || a.org_id.localeCompare(b.org_id));
}
