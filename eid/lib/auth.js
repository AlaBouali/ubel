'use strict';
// auth.js — how ubel-eid obtains a Microsoft Graph access token, with Node built-ins only (fetch + node:crypto).
//
// Supported, in the order they are tried when several are given:
//   1. a token you already have            --access-token-file <file> / $EID_ACCESS_TOKEN   (e.g. from `az account get-access-token`)
//   2. client certificate (JWT assertion)  --tenant --client-id --client-cert <pem> [--client-key <pem>]
//   3. client secret                       --tenant --client-id  + $AZURE_CLIENT_SECRET / --client-secret-file
//   4. device code (delegated, interactive) --tenant --client-id --device-code
//   5. managed identity                    --managed-identity     (Azure VM / App Service / Functions / Container Apps)
// Nothing here opens a browser or runs a program. Secrets are never logged and never put on a URL.

import crypto from 'node:crypto';
import fs from 'node:fs';

class AuthError extends Error {}

const CLOUDS = {
  global:   { login: 'https://login.microsoftonline.com', graph: 'https://graph.microsoft.com' },
  usgov:    { login: 'https://login.microsoftonline.us', graph: 'https://graph.microsoft.us' },
  usgovdod: { login: 'https://login.microsoftonline.us', graph: 'https://dod-graph.microsoft.us' },
  china:    { login: 'https://login.partner.microsoftonline.cn', graph: 'https://microsoftgraph.chinacloudapi.cn' },
};

/** Endpoints for a national cloud; $UBEL_EID_LOGIN_ENDPOINT / $UBEL_EID_GRAPH_ENDPOINT override them (tests, proxies). */
function endpoints(cloud = 'global', env = process.env) {
  const c = CLOUDS[cloud];
  if (!c) throw new AuthError(`unknown --cloud "${cloud}" (use ${Object.keys(CLOUDS).join(', ')})`);
  return { login: (env.UBEL_EID_LOGIN_ENDPOINT || c.login).replace(/\/+$/, ''), graph: (env.UBEL_EID_GRAPH_ENDPOINT || c.graph).replace(/\/+$/, '') };
}

const b64url = (b) => Buffer.from(b).toString('base64url');

/** Decodes a JWT payload WITHOUT verifying it. Used only to describe the token in the report (tenant, identity, permissions). */
function decodeJwt(token) {
  try {
    const [, p] = String(token).split('.');
    return JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  } catch { return null; }
}

/** Summary of what a token claims: who it is, which tenant, and which Graph permissions it carries. */
function describeToken(token) {
  const c = decodeJwt(token);
  if (!c) return { identity: null, tenantId: null, permissions: [], appOnly: null, expires: null };
  const perms = Array.isArray(c.roles) ? c.roles : (typeof c.scp === 'string' ? c.scp.split(' ') : []);
  return { identity: c.upn || c.unique_name || c.preferred_username || c.appid || c.azp || null, tenantId: c.tid || null, permissions: perms.sort(), appOnly: Array.isArray(c.roles) || (!c.scp && !!c.appid), expires: c.exp ? new Date(c.exp * 1000) : null };
}

async function postForm(url, params, { timeoutMs = 30000, fetchImpl = fetch } = {}) {
  let res;
  try {
    res = await fetchImpl(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: new URLSearchParams(params).toString(), signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) { throw new AuthError(`cannot reach ${new URL(url).host}: ${e.cause && e.cause.code ? e.cause.code : e.message}`); }
  let body = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  return { status: res.status, ok: res.ok, body: body || {} };
}

const oneLine = (s) => String(s || '').split(/\r?\n/)[0].slice(0, 300);

function tokenError(what, r) {
  const b = r.body;
  return new AuthError(`${what} failed (HTTP ${r.status}${b.error ? `, ${b.error}` : ''})${b.error_description ? `: ${oneLine(b.error_description)}` : ''}`);
}

// ── client certificate ──────────────────────────────────────────────────────────────────────────────────────

/** Reads a PEM file (certificate and private key in one file, or the key from a second file). */
function loadCertificate(certFile, keyFile) {
  let certPem, keyPem;
  try { certPem = fs.readFileSync(certFile, 'utf8'); } catch (e) { throw new AuthError(`--client-cert ${certFile} cannot be read: ${e.message}`); }
  try { keyPem = keyFile ? fs.readFileSync(keyFile, 'utf8') : certPem; } catch (e) { throw new AuthError(`--client-key ${keyFile} cannot be read: ${e.message}`); }
  const cert = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(certPem);
  const key = /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC )?PRIVATE KEY-----/.exec(keyPem);
  if (/ENCRYPTED PRIVATE KEY/.test(keyPem)) throw new AuthError('encrypted private keys are not supported; use an unencrypted PEM key with restrictive file permissions');
  if (!cert) throw new AuthError(`${certFile} contains no PEM certificate (PFX / PKCS#12 files are not supported; convert with openssl pkcs12 -nodes)`);
  if (!key) throw new AuthError(`no PEM private key found in ${keyFile || certFile}`);
  const x509 = new crypto.X509Certificate(cert[0]);
  let privateKey;
  try { privateKey = crypto.createPrivateKey(key[0]); } catch (e) { throw new AuthError(`the private key cannot be parsed: ${e.message}`); }
  if (privateKey.asymmetricKeyType !== 'rsa') throw new AuthError('only RSA client certificates are supported (RS256 assertion)');
  return { x509, privateKey };
}

/** The signed client assertion (RFC 7523) Entra accepts instead of a client secret. */
function buildClientAssertion({ tenant, clientId, audience, x509, privateKey, now = Date.now() }) {
  const header = { alg: 'RS256', typ: 'JWT', 'x5t#S256': b64url(Buffer.from(x509.fingerprint256.replace(/:/g, ''), 'hex')), x5t: b64url(Buffer.from(x509.fingerprint.replace(/:/g, ''), 'hex')) };
  const iat = Math.floor(now / 1000);
  const payload = { aud: audience, iss: clientId, sub: clientId, jti: crypto.randomUUID(), nbf: iat - 30, iat, exp: iat + 540 };
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = crypto.createSign('RSA-SHA256').update(input).sign(privateKey);
  return `${input}.${b64url(sig)}`;
}

// ── token acquisition ───────────────────────────────────────────────────────────────────────────────────────────

/**
 * @param {object} o
 * @param {'token'|'certificate'|'secret'|'device'|'managed'} o.method
 * @param {string} [o.cloud]
 * @param {string} [o.tenant] @param {string} [o.clientId] @param {string} [o.clientSecret] @param {string} [o.token]
 * @param {string} [o.certFile] @param {string} [o.keyFile] @param {boolean} [o.userAssigned] @param {string} [o.managedClientId]
 * @param {(m:string)=>void} [o.prompt]  called with the device-code instructions
 * @param {number} [o.timeoutMs] @param {Function} [o.fetchImpl] @param {Function} [o.sleep] @param {object} [o.env]
 * @returns {Promise<{accessToken:string, method:string, expiresAt:Date|null}>}
 */
async function acquireToken(o) {
  const env = o.env || process.env;
  const ep = endpoints(o.cloud, env);
  const scope = `${ep.graph}/.default`;
  const net = { timeoutMs: o.timeoutMs, fetchImpl: o.fetchImpl };
  const sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));

  if (o.method === 'token') {
    if (!o.token) throw new AuthError('the access token is empty');
    const t = describeToken(o.token);
    if (t.expires && t.expires.getTime() < Date.now()) throw new AuthError(`the supplied access token expired on ${t.expires.toISOString()}`);
    return { accessToken: o.token.trim(), method: 'supplied access token', expiresAt: t.expires };
  }

  if (o.method === 'managed') {
    // App Service / Functions / Container Apps expose IDENTITY_ENDPOINT; a VM exposes the instance metadata service.
    const resource = ep.graph;
    let url, headers;
    if (env.IDENTITY_ENDPOINT && env.IDENTITY_HEADER) {
      url = `${env.IDENTITY_ENDPOINT}?api-version=2019-08-01&resource=${encodeURIComponent(resource)}${o.managedClientId ? `&client_id=${encodeURIComponent(o.managedClientId)}` : ''}`;
      headers = { 'X-IDENTITY-HEADER': env.IDENTITY_HEADER };
    } else {
      url = `${env.UBEL_EID_IMDS_ENDPOINT || 'http://169.254.169.254'}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(resource)}${o.managedClientId ? `&client_id=${encodeURIComponent(o.managedClientId)}` : ''}`;
      headers = { Metadata: 'true' };
    }
    let res;
    try { res = await (o.fetchImpl || fetch)(url, { headers, signal: AbortSignal.timeout(o.timeoutMs || 10000) }); } catch (e) { throw new AuthError(`the managed identity endpoint is not reachable (${e.cause && e.cause.code ? e.cause.code : e.message}); --managed-identity only works on an Azure resource with a managed identity`); }
    const body = await res.json().catch(() => ({}));
    if (!res.ok || !body.access_token) throw new AuthError(`managed identity token request failed (HTTP ${res.status}${body.error ? `, ${body.error}` : ''})`);
    return { accessToken: body.access_token, method: 'managed identity', expiresAt: body.expires_on ? new Date(Number(body.expires_on) * 1000) : null };
  }

  if (!o.tenant) throw new AuthError('--tenant <tenant id or domain> is required for this sign-in method');
  if (!o.clientId) throw new AuthError('--client-id <application (client) id> is required for this sign-in method');
  const tokenUrl = `${ep.login}/${encodeURIComponent(o.tenant)}/oauth2/v2.0/token`;

  if (o.method === 'secret') {
    if (!o.clientSecret) throw new AuthError('the client secret is empty');
    const r = await postForm(tokenUrl, { grant_type: 'client_credentials', client_id: o.clientId, client_secret: o.clientSecret, scope }, net);
    if (!r.ok || !r.body.access_token) throw tokenError('client-secret sign-in', r);
    return { accessToken: r.body.access_token, method: 'client secret', expiresAt: new Date(Date.now() + (r.body.expires_in || 3600) * 1000) };
  }

  if (o.method === 'certificate') {
    const { x509, privateKey } = loadCertificate(o.certFile, o.keyFile);
    const assertion = buildClientAssertion({ tenant: o.tenant, clientId: o.clientId, audience: tokenUrl, x509, privateKey });
    const r = await postForm(tokenUrl, { grant_type: 'client_credentials', client_id: o.clientId, scope, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion }, net);
    if (!r.ok || !r.body.access_token) throw tokenError('certificate sign-in', r);
    return { accessToken: r.body.access_token, method: 'client certificate', expiresAt: new Date(Date.now() + (r.body.expires_in || 3600) * 1000) };
  }

  if (o.method === 'device') {
    const dc = await postForm(`${ep.login}/${encodeURIComponent(o.tenant)}/oauth2/v2.0/devicecode`, { client_id: o.clientId, scope }, net);
    if (!dc.ok || !dc.body.device_code) throw tokenError('device-code request', dc);
    (o.prompt || (() => {}))(dc.body.message || `To sign in, open ${dc.body.verification_uri} and enter the code ${dc.body.user_code}`);
    let interval = Math.max(1, Number(dc.body.interval) || 5);
    const deadline = Date.now() + (Number(dc.body.expires_in) || 900) * 1000;
    while (Date.now() < deadline) {
      await sleep(interval * 1000);
      const r = await postForm(tokenUrl, { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: o.clientId, device_code: dc.body.device_code }, net);
      if (r.ok && r.body.access_token) return { accessToken: r.body.access_token, method: 'device code (delegated)', expiresAt: new Date(Date.now() + (r.body.expires_in || 3600) * 1000) };
      const err = r.body.error;
      if (err === 'authorization_pending') continue;
      if (err === 'slow_down') { interval += 5; continue; }
      throw tokenError('device-code sign-in', r);
    }
    throw new AuthError('device-code sign-in timed out before the code was entered');
  }
  throw new AuthError(`unknown sign-in method "${o.method}"`);
}

export { AuthError, CLOUDS, endpoints, decodeJwt, describeToken, loadCertificate, buildClientAssertion, acquireToken };
