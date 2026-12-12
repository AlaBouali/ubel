'use strict';
// integrations/minerva/client.js — the Minerva (UBEL Console) HTTP API, node built-ins only (global fetch, node:crypto).
//
//   POST /api/v1/scans                          createScan()    asset + an `in_progress` report
//   POST /api/v1/reports/{id}/upload-url        uploadUrl()     presigned S3 PUT for the zip (exact size + sha256 are signed)
//   PUT  <presigned url>                        putZip()        the zip goes straight to the bucket, the console never sees the bytes
//   POST /api/v1/reports/{id}/complete          complete()      the verdict and the numbers; the console never opens the zip
//   POST /api/v1/scans  (no report_id)          latestUrl()     presigned GET of this machine's latest zip for an asset + report type, if any
//   GET  <presigned url>                        getZip()        that zip, kept in memory: the baseline of the diffs
//   POST /api/v1/reports/{id}/latest-upload-url latestUploadUrl() presigned PUT that replaces the machine's latest zip (after complete)
//   GET  /api/v1/reports/{id}                   getReport()
//   POST /api/v1/machines/join/{token}          joinMachine()   no API key: the invitation link is the credential; sends the OS username, gets the org id, name and slug
//
// Every call but join sends `UBEL-API-KEY: <token>`. Redirects are never followed on a call that carries the key (a redirect would
// re-send it somewhere else): a 3xx is an error that names the Location.
import crypto from 'node:crypto';
import { baseUrl } from './credentials.js';
import { readPkg } from '../../canonical/common.js';

export const MAX_ZIP_BYTES = 33554432;   // upload-url accepts 1..32 MiB
const API_TIMEOUT_MS = 30_000;
const PUT_TIMEOUT_MS = 300_000;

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
// every call of a push is retried (all of them are safe to repeat): up to 5 attempts, waiting 1 s, 2 s, 4 s, 8 s (baseMs doubling, capped at 8 s)
async function retrying(fn, { attempts = 5, baseMs = 1000 } = {}) {
  for (let i = 1; ; i++) {
    try { return await fn(); } catch (e) {
      if (i >= attempts || !transient(e)) throw e;
      await sleep(Math.min(baseMs * 2 ** (i - 1), baseMs * 8));
    }
  }
}

export class MinervaClient {
  /** @param {{domain:string, scheme?:string, token:string}} creds @param {{fetch?:typeof fetch, retryBaseMs?:number}} [opts] */
  constructor(creds, { fetch: fetchImpl = globalThis.fetch, retryBaseMs = 1000 } = {}) {
    if (!creds?.domain || !creds?.token) throw new Error('MinervaClient needs a domain and a token');
    this.base = baseUrl(creds);
    this.token = creds.token;
    this.fetch = fetchImpl;
    this.retryBaseMs = retryBaseMs;
  }

  #json(method, apiPath, payload, timeoutMs = API_TIMEOUT_MS) {
    const endpoint = `${method} ${apiPath}`;
    const headers = { 'UBEL-API-KEY': this.token, 'User-Agent': userAgent(), Accept: 'application/json' };
    let body;
    if (payload !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(payload); }
    return request(`${this.base}${apiPath}`, { method, headers, body, timeoutMs, endpoint, fetchImpl: this.fetch });
  }

  /**
   * Starts a scan: creates the asset when it does not exist and an `in_progress` report. 201 new report, 200 an identical retry.
   * 400 invalid body · 401 bad / revoked key · 403 role (an auditor token is read-only) · 409 `report_id` already used for something else.
   * @param {{asset_id:string, asset_name:string, report_id:string, machine_id?:string, os_name?:string, os_version?:string}} scan
   * @returns {Promise<{created:boolean}>}
   */
  async createScan(scan) {
    const r = await retrying(() => this.#json('POST', '/api/v1/scans', scan), { baseMs: this.retryBaseMs });
    return { created: r.status === 201 };
  }

  /**
   * A presigned PUT for the zip. 400 bad size / sha256 · 404 scan not started · 409 report no longer in progress · 503 no bucket configured.
   * @returns {Promise<{url:string, method:string, headers:Record<string,string>, expires_in:number}>}
   */
  async uploadUrl(reportId, { size, sha256 }) {
    const r = await retrying(() => this.#json('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/upload-url`, { size, sha256 }), { baseMs: this.retryBaseMs });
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

  /** Downloads a zip from a presigned GET url into memory (no API key goes to the bucket). */
  async getZip(url, { timeoutMs = API_TIMEOUT_MS } = {}) {
    let res;
    try {
      res = await this.fetch(url, { method: 'GET', headers: { 'User-Agent': userAgent() }, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) { throw new MinervaError(`GET <bucket>: ${e?.cause?.code || e?.message || e}`, { endpoint: 'GET <bucket>', cause: e }); }
    if (!res.ok) throw new MinervaError(`GET <bucket>: HTTP ${res.status}`, { status: res.status, endpoint: 'GET <bucket>' });
    const buf = Buffer.from(await res.arrayBuffer());
    if (!buf.length || buf.length > MAX_ZIP_BYTES) throw new MinervaError(`GET <bucket>: the zip is ${buf.length} bytes`, { endpoint: 'GET <bucket>' });
    return buf;
  }

  /** A presigned PUT that replaces the latest zip of the report's machine (400 not a machine's key · 409 the report is not completed). Same shape as uploadUrl(). */
  async latestUploadUrl(reportId, { report_type, size, sha256 }) {
    const r = await retrying(() => this.#json('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/latest-upload-url`, { report_type, size, sha256 }), { baseMs: this.retryBaseMs });
    const j = r.json;
    if (!j || typeof j.url !== 'string' || !j.url) throw new MinervaError('POST latest-upload-url: the console answered without a url', { status: r.status, body: j, endpoint: 'POST latest-upload-url' });
    return { url: j.url, method: j.method || 'PUT', headers: j.headers && typeof j.headers === 'object' ? j.headers : {}, expires_in: j.expires_in };
  }

  /** PUTs the zip (a Buffer, kept in memory) to the presigned URL with exactly the headers the console returned. */
  putZip(upload, zip) {
    return retrying(async () => {
      // the presigned URL is the credential for the bucket: no API key goes there
      await request(upload.url, { method: upload.method || 'PUT', headers: { ...upload.headers, 'User-Agent': userAgent() }, body: zip, timeoutMs: PUT_TIMEOUT_MS, endpoint: 'PUT <bucket>', fetchImpl: this.fetch });
    }, { baseMs: this.retryBaseMs });
  }

  /**
   * Closes the report with the verdict. 200 also for a repeat; 400 invalid body; 409 the zip is not in the bucket, has another size than
   * `size`, or the report failed / was completed meanwhile; 502 the bucket could not be reached (retried).
   * @param {string} reportId
   * @param {{size:number, status:'PASSED'|'BLOCKED', type:string, partial:boolean, block_reasons:string[], kev:number, stats:object}} body
   * @returns {Promise<{report_id:string, status:string}>}
   */
  async complete(reportId, body) {
    const r = await retrying(() => this.#json('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/complete`, body), { baseMs: this.retryBaseMs });
    return r.json;
  }

  /** @returns {Promise<{report_id:string, asset_id:string, machine_id:string|null, status:string, violate_policy:boolean, partial:boolean, block_reasons:string[], error:string|null, stats:object}>} */
  async getReport(reportId) {
    return (await retrying(() => this.#json('GET', `/api/v1/reports/${encodeURIComponent(reportId)}`), { baseMs: this.retryBaseMs })).json;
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
