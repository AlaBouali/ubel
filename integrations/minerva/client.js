'use strict';
// integrations/minerva/client.js — the Minerva (UBEL Console) HTTP API, node built-ins only (global fetch, node:crypto).
//
//   POST /api/v1/scans                          createScan()    asset + an `in_progress` report
//   POST /api/v1/reports/{id}/upload-url        uploadUrl()     presigned S3 PUT for the zip (exact size + sha256 are signed)
//   PUT  <presigned url>                        putZip()        the zip goes straight to the bucket, the console never sees the bytes
//   POST /api/v1/reports/{id}/complete          complete()      the verdict and the numbers; the console never opens the zip
//   POST /api/v1/scans  (no report_id)          latestUrl()     presigned GET of this machine's latest zip for an asset + report type, if any
//   GET  <presigned url>                        getZip()        that zip, kept in memory: the baseline of the diffs
//   POST /api/v1/reports/{id}/latest-upload-url latestUploadUrl() presigned PUT that replaces the machine's latest zip
//   GET  /api/v1/reports/{id}                   getReport()
//   POST /api/v1/refresh_watchlist              refreshWatchlist() a UBEL-KEY to sync an asset's watchlist outside a scan (`ubel-console sync`)
//   POST /api/v1/machines/join/{token}          joinMachine()   no API key: the invitation link is the credential; sends the OS username, gets the org id, name and slug
//   POST <watchlist>/v1/watchlist               updateWatchlist() the packages, to the domain named in the UBEL-KEY, with that key only
//   POST <findings>/v1/findings                 uploadFindings()  an SCA report's findings, likewise
//   POST <findings>/v1/finding-states           uploadFindingStates() each finding's state (new / fixed / unchanged), likewise
//   POST <findings>/v1/ignored/lookup           ignoredFindings() the ignored finding ids of a scan, likewise
//
// Starting a scan sends `UBEL-API-KEY` and returns the scan's `UBEL-KEY`, which the upload-url and complete calls send.
// Redirects are never followed on a call that carries a key: a 3xx is an error that names the Location.
import crypto from 'node:crypto';
import { baseUrl, isValidDomain } from './credentials.js';
import { readPkg } from '../../canonical/common.js';

export const MAX_ZIP_BYTES = 33554432;   // upload-url accepts 1..32 MiB
const API_TIMEOUT_MS = 30_000;
const PUT_TIMEOUT_MS = 300_000;
const KEEPALIVE_MS = 30 * 60_000;
const SERVICE_TIMEOUT_MS = 60_000;   // the watchlist and the findings service
// How long one call may take in all, attempts and pauses together: a server that does not answer must not hold up a scan (or an install).
const API_LIMIT_MS = 45_000;
const SERVICE_LIMIT_MS = 90_000;
const LOOPBACK_RE = /^(localhost|127(\.\d{1,3}){3}|\[::1\])(:\d+)?$/i;   // the only hosts reached over plain http

export class MinervaError extends Error {
  /** @param {string} message @param {{status?:number, body?:any, endpoint?:string, cause?:Error}} [o] */
  constructor(message, { status = 0, body = null, endpoint = null, cause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'MinervaError';
    this.status = status;   // 0: no HTTP answer (network, timeout)
    this.body = body;
    this.endpoint = endpoint;
  }
}

const userAgent = () => { try { return `ubel-console/${readPkg().version ?? 'unknown'}`; } catch { return 'ubel-console'; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// What the console says went wrong: its JSON { error | message }, else the first bytes of the body.
function describe(status, text, json) {
  const msg = (json && (json.error || json.message)) || String(text || '').replace(/\s+/g, ' ').trim().slice(0, 200);
  return msg ? `HTTP ${status}: ${msg}` : `HTTP ${status}`;
}

async function request(url, { method, headers, body, timeoutMs, endpoint, fetchImpl }) {
  let res;
  try {
    res = await fetchImpl(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    const reason = e?.name === 'TimeoutError' ? `timed out after ${Math.round(timeoutMs / 1000)}s` : (e?.cause?.code || e?.cause?.message || e?.message || String(e));
    throw new MinervaError(`${endpoint}: ${reason}`, { endpoint, cause: e });
  }
  const text = await res.text().catch(() => '');
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get('location');
    throw new MinervaError(`${endpoint}: HTTP ${res.status} redirect${loc ? ` to ${loc}` : ''} (not followed: use the final address)`, { status: res.status, endpoint });
  }
  if (!res.ok) throw new MinervaError(`${endpoint}: ${describe(res.status, text, json)}`, { status: res.status, body: json ?? text, endpoint });
  return { status: res.status, json, text };
}

// Network errors, timeouts and the answers that mean "try again": 408, 425, 429, 500, 502, 504, and 503 from the bucket.
// (503 from the console means "no S3 bucket configured": retrying cannot help, only the bucket's own 503 SlowDown is retried.)
const transient = (e) => e instanceof MinervaError && (e.status === 0 || [408, 425, 429, 500, 502, 504].includes(e.status) || (e.status === 503 && e.endpoint === 'PUT <bucket>'));
// every call of a push is retried (all of them are safe to repeat): up to 5 attempts, waiting 1 s, 2 s, 4 s, 8 s (baseMs doubling, capped at 8 s).
// With `jitter`, each wait is a random time between half of that and all of it, so machines that failed together do not all come back together.
// With `limitMs`, `fn` gets the time that is left (its timeout must not exceed it), and there is no new attempt when too little would remain.
async function retrying(fn, { attempts = 5, baseMs = 1000, retryable = transient, jitter = false, limitMs = Infinity } = {}) {
  const deadline = Date.now() + limitMs;
  for (let i = 1; ; i++) {
    try { return await fn(Math.max(deadline - Date.now(), baseMs)); } catch (e) {   // a late timer must not leave a timeout of 0 or less
      if (i >= attempts || !retryable(e)) throw e;
      const wait = Math.min(baseMs * 2 ** (i - 1), baseMs * 8);
      const pause = jitter ? (wait * (1 + Math.random())) / 2 : wait;
      if (deadline - Date.now() - pause < baseMs) throw e;
      await sleep(pause);
    }
  }
}
const timedOut = (e) => e?.cause?.name === 'TimeoutError';

// The claims of a UBEL-KEY (its first part); {} when they cannot be read.
function claims(key) {
  try { return JSON.parse(Buffer.from(String(key).split('.')[0], 'base64').toString('utf8')) || {}; } catch { return {}; }
}
const storageType = (key) => claims(key).storage_type || 'cloud';

export class MinervaClient {
  #scanKeys = new Map();   // report_id → UBEL-KEY

  /** @param {{domain:string, scheme?:string, token:string}} creds @param {{fetch?:typeof fetch, retryBaseMs?:number}} [opts] */
  constructor(creds, { fetch: fetchImpl = globalThis.fetch, retryBaseMs = 1000 } = {}) {
    if (!creds?.domain || !creds?.token) throw new Error('MinervaClient needs a domain and a token');
    this.base = baseUrl(creds);
    this.token = creds.token;
    this.fetch = fetchImpl;
    this.retryBaseMs = retryBaseMs;
  }

  #json(method, apiPath, payload, timeoutMs = API_TIMEOUT_MS, auth = { 'UBEL-API-KEY': this.token }) {
    const endpoint = `${method} ${apiPath}`;
    const headers = { ...auth, 'User-Agent': userAgent(), Accept: 'application/json' };
    let body;
    if (payload !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(payload); }
    return request(`${this.base}${apiPath}`, { method, headers, body, timeoutMs, endpoint, fetchImpl: this.fetch });
  }

  // POST /api/v1/reports/{id}/{action}, authenticated by the scan's key (read on every attempt: it may have been renewed).
  #scanPost(reportId, action, payload) {
    return retrying((left) => {
      const key = this.#scanKeys.get(reportId);
      if (!key) throw new MinervaError(`POST ${action}: the scan was not started`, { endpoint: `POST ${action}` });
      return this.#json('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/${action}`, payload, Math.min(API_TIMEOUT_MS, left), { 'UBEL-KEY': key });
    }, { baseMs: this.retryBaseMs, limitMs: API_LIMIT_MS });
  }

  /**
   * Starts a scan: creates the asset when it does not exist and an `in_progress` report. 201 new report, 200 an identical retry.
   * 400 invalid body · 401 bad / revoked key · 403 role (an auditor token is read-only) · 409 `report_id` already used for something else, or another
   * scan of this type is in progress. Sending it again while in progress renews the scan's key. With `force` (--force-console) the console
   * cancels that other scan instead of answering 409.
   * @param {{asset_id:string, asset_name:string, report_id:string, scan_type:string, machine_id?:string, os_name?:string, os_version?:string, force?:boolean}} scan
   * @returns {Promise<{created:boolean}>}
   */
  async createScan(scan, { attempts, timeoutMs = API_TIMEOUT_MS } = {}) {
    // the console takes at most 80 characters of name: keep the end (the repository and branch)
    if (scan.asset_name?.length > 80) scan = { ...scan, asset_name: `…${scan.asset_name.slice(-79)}` };
    const r = await retrying((left) => this.#json('POST', '/api/v1/scans', scan, Math.min(timeoutMs, left)), { attempts, baseMs: this.retryBaseMs, limitMs: API_LIMIT_MS });
    const key = r.json?.ubel_key;
    if (typeof key !== 'string' || !key) throw new MinervaError('POST /api/v1/scans: the console answered without a ubel_key', { status: r.status, body: r.json, endpoint: 'POST /api/v1/scans' });
    this.#scanKeys.set(scan.report_id, key);
    return { created: r.status === 201 };
  }

  /** Re-sends the start of a scan every 30 minutes so it does not expire. Returns the function that stops it. */
  keepAlive(scan, ms = KEEPALIVE_MS) {
    // never forced: if the start never reached the console, a late re-send must not cancel a scan begun since
    const timer = setInterval(() => { this.createScan({ ...scan, force: undefined }).catch(() => {}); }, ms);
    timer.unref();
    return () => clearInterval(timer);
  }

  /**
   * A presigned PUT for the zip. 400 bad size / sha256 · 404 scan not started · 409 report no longer in progress · 503 no bucket configured.
   * @returns {Promise<{url:string, method:string, headers:Record<string,string>, expires_in:number}>}
   */
  async uploadUrl(reportId, { size, sha256 }) {
    const r = await this.#scanPost(reportId, 'upload-url', { size, sha256 });
    const j = r.json;
    if (!j || typeof j.url !== 'string' || !j.url) throw new MinervaError('POST upload-url: the console answered without a url', { status: r.status, body: j, endpoint: 'POST upload-url' });
    return { url: j.url, method: j.method || 'PUT', headers: j.headers && typeof j.headers === 'object' ? j.headers : {}, expires_in: j.expires_in };
  }

  /**
   * Starts nothing: asks where the latest zip of this machine is for an asset and report type (the scanner's report tag). One attempt, no
   * retries: a scan must not wait for a console that is down. Resolves the presigned GET url, or null (no latest, or not a machine's key).
   * @returns {Promise<string|null>}
   */
  async latestUrl({ asset_id, report_type }, { timeoutMs = API_TIMEOUT_MS } = {}) {
    const r = await this.#json('POST', '/api/v1/scans', { asset_id, report_type }, timeoutMs);
    return typeof r.json?.latest?.url === 'string' && r.json.latest.url ? r.json.latest.url : null;
  }

  // What a zip transfer of a scan sends to prove itself: its `UBEL-KEY` when the storage type is not `cloud`, else nothing.
  #storageAuth(reportId) {
    const key = this.#scanKeys.get(reportId);
    return key && storageType(key) !== 'cloud' ? { 'UBEL-KEY': key } : {};
  }

  /** Downloads a zip from a GET url into memory (the API key is never sent; see #storageAuth for the scan's key). */
  async getZip(url, { timeoutMs = API_TIMEOUT_MS, reportId } = {}) {
    let res;
    try {
      res = await this.fetch(url, { method: 'GET', headers: { ...this.#storageAuth(reportId), 'User-Agent': userAgent() }, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) { throw new MinervaError(`GET <bucket>: ${e?.cause?.code || e?.message || e}`, { endpoint: 'GET <bucket>', cause: e }); }
    if (!res.ok) throw new MinervaError(`GET <bucket>: HTTP ${res.status}`, { status: res.status, endpoint: 'GET <bucket>' });
    const buf = Buffer.from(await res.arrayBuffer());
    if (!buf.length || buf.length > MAX_ZIP_BYTES) throw new MinervaError(`GET <bucket>: the zip is ${buf.length} bytes`, { endpoint: 'GET <bucket>' });
    return buf;
  }

  /** A presigned PUT that replaces the latest zip of the report's machine (call before complete()). Same shape as uploadUrl(). */
  async latestUploadUrl(reportId, { report_type, size, sha256 }) {
    const r = await this.#scanPost(reportId, 'latest-upload-url', { report_type, size, sha256 });
    const j = r.json;
    if (!j || typeof j.url !== 'string' || !j.url) throw new MinervaError('POST latest-upload-url: the console answered without a url', { status: r.status, body: j, endpoint: 'POST latest-upload-url' });
    return { url: j.url, method: j.method || 'PUT', headers: j.headers && typeof j.headers === 'object' ? j.headers : {}, expires_in: j.expires_in };
  }

  /**
   * PUTs the zip (a Buffer, kept in memory) to the upload URL with the headers the console returned. When the scan's storage type is
   * not `cloud`, the scan's `UBEL-KEY` goes too. The API key is never sent. A PUT that timed out is not sent again.
   */
  putZip(upload, zip, reportId) {
    return retrying(async () => {
      await request(upload.url, { method: upload.method || 'PUT', headers: { ...upload.headers, ...this.#storageAuth(reportId), 'User-Agent': userAgent() }, body: zip, timeoutMs: PUT_TIMEOUT_MS, endpoint: 'PUT <bucket>', fetchImpl: this.fetch });
    }, { baseMs: this.retryBaseMs, retryable: (e) => transient(e) && !timedOut(e) });
  }

  /**
   * Closes the report with the verdict. 400 invalid body; 409 the zip is not in the bucket, has another size than `size`, or the report
   * failed; 502 the bucket could not be reached (retried). A 409 for an already completed report resolves as success.
   * @param {string} reportId
   * @param {{size:number, status:'PASSED'|'BLOCKED', type:string, partial:boolean, block_reasons:string[], kev:number, stats:object}} body
   * @returns {Promise<{report_id:string, status:string}>}
   */
  async complete(reportId, body) {
    try {
      return (await this.#scanPost(reportId, 'complete', body)).json;
    } catch (e) {
      // a repeat whose first answer was lost: the report is already completed
      if (e.status === 409 && ['PASSED', 'BLOCKED'].includes(e.body?.status)) return { report_id: reportId, status: e.body.status };
      throw e;
    }
  }

  /**
   * Asks for a `UBEL-KEY` to sync the watchlist of an asset outside a scan, with `UBEL-API-KEY`. The `report_id` is made by the scanner and
   * `scan_type` is the SCA tag of what is sent (`sca`; `os_sca` for a machine's host scan); the console puts both in the key, with the
   * organization's watchlist domain. For the machine itself, `asset_id` is the `machine_id`. `asset_name` lets the console register an asset
   * it doesn't have yet. The key is kept under the report_id: pass that to updateWatchlist(). A key for another report or scan type is refused.
   * @param {{asset_id:string, asset_name?:string, machine_id:string, report_id:string, scan_type:string}} req
   * @returns {Promise<{id:string, claims:object}>} claims: what the key says (scan_type, scan_id, assigned_watchlist_domain, …)
   */
  async refreshWatchlist({ asset_id, asset_name, machine_id, report_id, scan_type }) {
    const endpoint = 'POST /api/v1/refresh_watchlist';
    // the console takes at most 80 characters of name: keep the end, as createScan() does
    const name = asset_name?.length > 80 ? `…${asset_name.slice(-79)}` : asset_name;
    const payload = { asset_id, machine_id, report_id, scan_type, ...(name ? { asset_name: name } : {}) };
    const r = await retrying((left) => this.#json('POST', '/api/v1/refresh_watchlist', payload, Math.min(API_TIMEOUT_MS, left)), { baseMs: this.retryBaseMs, limitMs: API_LIMIT_MS });
    const key = r.json?.ubel_key;
    if (typeof key !== 'string' || !key) throw new MinervaError(`${endpoint}: the console answered without a ubel_key`, { status: r.status, body: r.json, endpoint });
    const said = claims(key);
    if (said.scan_id !== report_id || said.scan_type !== scan_type || said.asset_id !== asset_id) throw new MinervaError(`${endpoint}: the console's key is for another report, asset or scan type`, { status: r.status, endpoint });
    this.#scanKeys.set(report_id, key);
    return { id: report_id, claims: said };
  }

  /**
   * Sends the packages, as a JSONL file (one `{id, name, version, ecosystem, license}` per line), to the watchlist the scan's key names in
   * `assigned_watchlist_domain` (see #sendLines).
   * @param {string} reportId
   * @param {{id:string, name:string, version:string, ecosystem:string, license:string}[]} items
   * @param {{onDuplicate?:() => void}} [o]  called when the watchlist answers that it already has the report
   * @returns {Promise<string|null>} the domain it went to; null when the key gives none
   */
  updateWatchlist(reportId, items, o) {
    return this.#sendLines(reportId, { claim: 'assigned_watchlist_domain', apiPath: '/v1/watchlist', service: 'watchlist' }, items, o);
  }

  /** The claims of the UBEL-KEY of a report's scan; {} when there is none. */
  keyClaims(reportId) {
    const key = this.#scanKeys.get(reportId);
    return key ? claims(key) : {};
  }

  /**
   * Sends a report's findings and recommended upgrades, as a JSONL file (one per line, ./findings.js), to the findings service the scan's key names in
   * `assigned_findings_domain` (see #sendLines). An empty list is sent too: the report found nothing.
   * @param {string} reportId
   * @param {object[]} items
   * @returns {Promise<string|null>} the domain it went to; null when the key gives none
   */
  uploadFindings(reportId, items, o) {
    return this.#sendLines(reportId, { claim: 'assigned_findings_domain', apiPath: '/v1/findings', service: 'findings' }, items, o);
  }

  /**
   * Sends the state of each finding of a report (./findings.js findingStates()), as a JSONL file, to the same findings service, after
   * uploadFindings(). Every line also carries the report, asset, organization and machine ids of the scan's key: the service refuses others.
   * @param {string} reportId
   * @param {{finding_id:string, rule_id:string, affected_component_id:string, affected_component_name:string, affected_component_type:string, severity:string, type:string, finding_state:'new'|'fixed'|'unchanged'}[]} items
   * @returns {Promise<string|null>} the domain it went to; null when the key gives none
   */
  uploadFindingStates(reportId, items, o) {
    const key = this.#scanKeys.get(reportId);
    const { asset_id, org_id, machine_id = '' } = key ? claims(key) : {};
    const lines = items.map((item) => ({ report_id: reportId, asset_id, org_id, machine_id, ...item }));
    return this.#sendLines(reportId, { claim: 'assigned_findings_domain', apiPath: '/v1/finding-states', service: 'findings' }, lines, o);
  }

  /**
   * The ignored findings of a scan, as `{finding_id, reason}`, from the findings service the scan's key names; [] when it names none.
   * @param {string} reportId
   * @returns {Promise<{finding_id:string, reason:string}[]>}
   */
  async ignoredFindings(reportId) {
    const key = this.#scanKeys.get(reportId);
    const said = key ? claims(key) : {};
    const domain = said.assigned_findings_domain;
    if (typeof domain !== 'string' || !domain.trim()) return [];
    const endpoint = 'POST <findings>/v1/ignored/lookup';
    if (!isValidDomain(domain)) throw new MinervaError(`${endpoint}: the UBEL-KEY names an invalid domain`, { endpoint });
    const url = `${LOOPBACK_RE.test(domain) ? 'http' : 'https'}://${domain}/v1/ignored/lookup`;
    const { org_id, asset_id, machine_id = '', scan_type } = said;
    const r = await retrying((left) => request(url, {
      method: 'POST', headers: { 'UBEL-KEY': key, 'Content-Type': 'application/json', 'User-Agent': userAgent(), Accept: 'application/json' },
      body: JSON.stringify({ org_id, asset_id, machine_id, scan_type }), timeoutMs: Math.min(10_000, left), endpoint, fetchImpl: this.fetch,
    }), { attempts: 2, baseMs: this.retryBaseMs, limitMs: 20_000 });
    return Array.isArray(r.json?.ignored) ? r.json.ignored : [];
  }

  /**
   * POSTs `items` as JSONL to the service the scan's key names in `claim`, with the header `UBEL-KEY`. The API key is never sent. Nothing
   * is sent unless the key gives a domain name.
   * A failure (no answer, or any error status but 401 / 403) is tried again, up to 3 attempts in 90 s, with jittered waits. An answer that
   * the report was already submitted (a repeat whose first answer was lost) is success.
   */
  async #sendLines(reportId, { claim, apiPath, service }, items, { onDuplicate } = {}) {
    const key = this.#scanKeys.get(reportId);
    const domain = key && claims(key)[claim];
    if (typeof domain !== 'string' || !domain.trim()) return null;
    const endpoint = `POST <${service}>${apiPath}`;
    if (!isValidDomain(domain)) throw new MinervaError(`${endpoint}: the UBEL-KEY names an invalid domain`, { endpoint });
    const url = `${LOOPBACK_RE.test(domain) ? 'http' : 'https'}://${domain}${apiPath}`;
    const jsonl = items.map((item) => `${JSON.stringify(item)}\n`).join('');
    const submitted = (e) => e.status === 409 && /already submitted/i.test(e.message);
    try {
      await retrying((left) => request(url, {
        method: 'POST', headers: { 'UBEL-KEY': key, 'Content-Type': 'application/x-ndjson; charset=utf-8', 'User-Agent': userAgent(), Accept: 'application/json' },
        body: jsonl, timeoutMs: Math.min(SERVICE_TIMEOUT_MS, left), endpoint, fetchImpl: this.fetch,
      }), { attempts: 3, baseMs: this.retryBaseMs, jitter: true, limitMs: SERVICE_LIMIT_MS, retryable: (e) => e.status !== 401 && e.status !== 403 && !submitted(e) });
    } catch (e) {
      if (!submitted(e)) throw e;
      onDuplicate?.();
    }
    return domain;
  }

  /** @returns {Promise<{report_id:string, asset_id:string, machine_id:string|null, status:string, violate_policy:boolean, partial:boolean, block_reasons:string[], error:string|null, stats:object}>} */
  async getReport(reportId) {
    return (await retrying((left) => this.#json('GET', `/api/v1/reports/${encodeURIComponent(reportId)}`, undefined, Math.min(API_TIMEOUT_MS, left)), { baseMs: this.retryBaseMs, limitMs: API_LIMIT_MS })).json;
  }
}

/** `{scheme, domain}` and the secret of an invitation link (`{scheme}://{host}/api/v1/machines/join/{secret}`); throws on anything else. */
export function parseJoinUrl(link) {
  let u;
  try { u = new URL(String(link).trim()); } catch { throw new Error('not a valid URL'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('the link must start with https:// (or http://)');
  if (u.username || u.password) throw new Error('the link must not contain credentials');
  const m = u.pathname.match(/^\/api\/v1\/machines\/join\/([^/]+)\/?$/);
  if (!m) throw new Error('not an invitation link: expected …/api/v1/machines/join/<secret>');
  return { scheme: u.protocol === 'http:' ? 'http' : 'https', domain: u.host, url: `${u.protocol}//${u.host}${u.pathname.replace(/\/$/, '')}` };
}

/**
 * Uses an invitation link: no API key, the link is the credential and is single use. The console creates the machine (a machine that
 * already joined only gets a new key) and returns its key. 404 the link is unknown, used, expired, or its member left the team;
 * 400 invalid body; 405 anything but POST.
 * `username` is the operating-system user who joined on this machine. The console answers with the machine's key and the organization it
 * belongs to: `{ api_key, machine_id, org_id, org_name, org_slug }` (the three org_* may also come as `org: { id, name, slug }`).
 * @param {string} link
 * @param {{machine_id?:string|null, name?:string, username?:string, os_name?:string, os_version?:string}} [body]  machine_id: letters, digits, `. _ -`, max 128
 * @returns {Promise<{api_key:string, machine_id:string, org_id:string, org_name:string, org_slug:string, domain:string, scheme:'http'|'https'}>}
 */
export async function joinMachine(link, body = {}, { fetch: fetchImpl = globalThis.fetch } = {}) {
  const { url, domain, scheme } = parseJoinUrl(link);
  const payload = {};
  for (const [k, v] of Object.entries(body)) if (typeof v === 'string' && v) payload[k] = v;
  const r = await request(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'User-Agent': userAgent(), Accept: 'application/json' },
    body: JSON.stringify(payload), timeoutMs: API_TIMEOUT_MS, endpoint: 'POST /api/v1/machines/join', fetchImpl,
  });
  const j = r.json;
  if (!j || typeof j.api_key !== 'string' || !j.api_key) throw new MinervaError('POST /api/v1/machines/join: the console answered without an api_key', { status: r.status, body: j, endpoint: 'POST /api/v1/machines/join' });
  const org = j.org && typeof j.org === 'object' ? j.org : {};
  const text = (...v) => { const x = v.find((y) => (typeof y === 'string' || typeof y === 'number') && String(y).trim()); return x === undefined ? '' : String(x).trim(); };
  return {
    api_key: j.api_key, machine_id: String(j.machine_id ?? payload.machine_id ?? ''),
    org_id: text(j.org_id, org.id), org_name: text(j.org_name, org.name), org_slug: text(j.org_slug, org.slug),
    domain, scheme,
  };
}
