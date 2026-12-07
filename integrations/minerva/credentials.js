'use strict';
// integrations/minerva/credentials.js — where `ubel-console join` keeps what the console gave this machine.
//
//   $HOME/.ubel/console/credentials.json
//   { "domain": "console.example.com", "scheme": "https", "token": "<api key>", "machine_id": "…", "org_id": "…", "joined_at": "<iso>" }
//
// `domain` is the host (and port, if any) of the console, `token` is the API key sent as `UBEL-API-KEY`. Every report a scanner
// writes is pushed to that console while this file exists (see ./index.js). The file is private to the user (0600, folder 0700).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

export const credentialsDir = () => path.join(os.homedir(), '.ubel', 'console');
export const credentialsPath = () => path.join(credentialsDir(), 'credentials.json');

// host[:port] only: a name, an IPv4 address or a bracketed IPv6 address. Nothing that could add a path, a query or credentials to the URL.
const DOMAIN_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/;
export const isValidDomain = (d) => typeof d === 'string' && d.length <= 255 && DOMAIN_RE.test(d);

/** Base URL of the console: `<scheme>://<domain>`. */
export const baseUrl = (c) => `${c.scheme === 'http' ? 'http' : 'https'}://${c.domain}`;

/**
 * The saved credentials, or null when there are none (or the file is unusable: a warning says so, once per process, and the scan goes on
 * without a console).
 * @returns {{domain:string, scheme:'http'|'https', token:string, machine_id:string|null, org_id:string|null, joined_at:string|null}|null}
 */
let warned = false;
export function loadCredentials(file = credentialsPath()) {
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
      machine_id: typeof j.machine_id === 'string' ? j.machine_id : null,
      org_id: typeof j.org_id === 'string' ? j.org_id : null,
      joined_at: typeof j.joined_at === 'string' ? j.joined_at : null,
    };
  } catch (e) {
    if (!warned) { warned = true; console.warn(`[ubel-console] ignoring ${file}: ${e.message} (run \`ubel-console join <url>\` again)`); }
    return null;
  }
}

/** Writes the credentials atomically (temp file in the same folder, then rename), readable by the user only. Returns the path. */
export function saveCredentials({ domain, scheme = 'https', token, machine_id = null, org_id = null }, file = credentialsPath()) {
  if (!isValidDomain(domain)) throw new Error(`invalid domain: ${domain}`);
  if (typeof token !== 'string' || !token) throw new Error('missing token');
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const body = JSON.stringify({ domain, scheme: scheme === 'http' ? 'http' : 'https', token, machine_id, org_id, joined_at: new Date().toISOString() }, null, 2) + '\n';
  const tmp = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, body, { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch { /* not supported on this filesystem (Windows) */ }
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* never created */ }
    throw e;
  }
  return file;
}
