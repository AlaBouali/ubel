'use strict';
// connect.js — how ubel-ad reaches a Domain Controller, and the three small active probes.
//
// Transport policy: LDAPS (636) by default, or LDAP + StartTLS (389). Cleartext LDAP is refused whenever a password
// would travel over it unless --allow-cleartext is given, because a simple bind sends the password as-is.
// Domain controller discovery uses DNS SRV records (_ldap._tcp.dc._msdcs.<domain>) via node:dns.

import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { LdapClient, LdapError, RESULT } from './ldap.js';

class ConnectError extends Error {}

const DEFAULT_PORT = { ldaps: 636, starttls: 389, plain: 389 };

/** "host", "host:389", "[::1]:636" → { host, port|null } */
function parseServer(text) {
  const s = String(text).trim();
  let m = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (m) return { host: m[1], port: m[2] ? Number(m[2]) : null };
  m = /^([^:]+)(?::(\d+))?$/.exec(s);
  if (m) return { host: m[1], port: m[2] ? Number(m[2]) : null };
  throw new ConnectError(`cannot parse server "${text}" (expected host or host:port)`);
}

/** Candidate DCs: --server wins; otherwise the SRV records of --domain / $USERDNSDOMAIN, best priority first. */
async function resolveCandidates({ server, domain, port, mode }, resolveSrv = (n) => dns.promises.resolveSrv(n)) {
  const defPort = port || DEFAULT_PORT[mode];
  if (server) { const p = parseServer(server); return [{ host: p.host, port: p.port || defPort, via: 'argument' }]; }
  const dom = domain || process.env.USERDNSDOMAIN;
  if (!dom) throw new ConnectError('no domain controller given: pass --server <dc.example.com> or --domain <example.com> (DNS SRV discovery)');
  let recs;
  try { recs = await resolveSrv(`_ldap._tcp.dc._msdcs.${dom}`); }
  catch (e) { throw new ConnectError(`DNS SRV lookup for _ldap._tcp.dc._msdcs.${dom} failed (${e.code || e.message}); pass --server <dc> explicitly`); }
  if (!recs || !recs.length) throw new ConnectError(`no domain controllers found in DNS for ${dom}; pass --server <dc> explicitly`);
  recs.sort((a, b) => a.priority - b.priority || b.weight - a.weight);
  return recs.map((r) => ({ host: r.name.replace(/\.$/, ''), port: defPort, via: `DNS SRV (${dom})` }));
}

function readCaFiles(files) {
  const out = [];
  for (const f of files || []) {
    let b;
    try { b = fs.readFileSync(f); } catch (e) { throw new ConnectError(`--ca-file ${f} cannot be read: ${e.message}`); }
    if (!/-----BEGIN CERTIFICATE-----/.test(b.toString('latin1'))) throw new ConnectError(`--ca-file ${f} is not a PEM certificate (export your CA certificate as Base64 / PEM)`);
    out.push(b);
  }
  return out;
}

function tlsHint(message) {
  if (/self[- ]signed|unable to (get local issuer|verify)|UNABLE_TO|certificate chain/i.test(message)) return `${message} — the DC's certificate is not trusted by Node. Pass your enterprise root CA with --ca-file <ca.pem> (or set NODE_EXTRA_CA_CERTS); --insecure-skip-tls-verify disables verification and is reported in the scan.`;
  if (/altnames|hostname/i.test(message)) return `${message} — connect with the DC's DNS name as it appears in its certificate (--server dc01.corp.example.com), or set --tls-server-name.`;
  return message;
}

/**
 * Opens, secures and binds one session.
 * @param {object} cfg { host, port, mode, ca, insecure, servername, timeoutMs, user, password, anonymous }
 */
async function openSession(cfg) {
  if (cfg.mode === 'plain' && !cfg.anonymous && cfg.password && !cfg.allowCleartext) {
    throw new ConnectError('refusing to send a password over cleartext LDAP. Use LDAPS (default) or --starttls; --allow-cleartext overrides this on a network you trust.');
  }
  const client = new LdapClient({ host: cfg.host, port: cfg.port, mode: cfg.mode, ca: cfg.ca, rejectUnauthorized: !cfg.insecure, servername: cfg.servername, timeoutMs: cfg.timeoutMs });
  try {
    await client.connect();
    if (cfg.mode === 'starttls') await client.startTls();
    if (cfg.anonymous) await client.bind('', '');
    else await client.bind(cfg.user, cfg.password);
  } catch (e) {
    await client.close();
    if (e instanceof LdapError) { e.message = tlsHint(e.message); throw e; }
    throw e;
  }
  return client;
}

// ── probes ──────────────────────────────────────────────────────────────────────────────────────────────────

/**
 * Anonymous access: can an unauthenticated session read directory data (beyond the RootDSE every server publishes)?
 * @returns {Promise<{status:'open'|'closed'|'unknown', detail:string}>}
 */
async function probeAnonymous(cfg, baseDn) {
  let c;
  try {
    c = await openSession({ ...cfg, anonymous: true, user: '', password: '' });
    const r = await c.search({ base: baseDn, scope: 'base', filter: '(objectClass=*)', attributes: ['objectClass'] });
    if (r.entries.length) {
      const u = await c.search({ base: baseDn, scope: 'sub', filter: '(objectClass=user)', attributes: ['sAMAccountName'], sizeLimit: 1 }).catch(() => ({ entries: [] }));
      return { status: 'open', detail: u.entries.length ? 'an anonymous session can read the domain object and enumerate user accounts' : 'an anonymous session can read the domain object' };
    }
    return { status: 'closed', detail: 'anonymous session returned no directory data' };
  } catch (e) {
    if (e instanceof LdapError && [RESULT.OPERATIONS_ERROR, RESULT.INSUFFICIENT_ACCESS, RESULT.INAPPROPRIATE_AUTH, RESULT.STRONGER_AUTH_REQUIRED, RESULT.INVALID_CREDENTIALS, RESULT.UNWILLING].includes(e.code)) return { status: 'closed', detail: `anonymous access was refused (LDAP result ${e.code})` };
    return { status: 'unknown', detail: e.message };
  } finally { if (c) await c.close(); }
}

/**
 * LDAP signing: on a cleartext connection, a simple bind with a deliberately bogus account. A DC that requires signing
 * answers "stronger authentication required" (8) before it looks at the credential; a DC that does not answers
 * "invalid credentials" (49) — it evaluated a password sent over an unprotected channel. No real credential is ever sent
 * in this probe, but the failed bind appears in the DC's security log.
 * @returns {Promise<{status:'required'|'not_required'|'unreachable'|'unknown', detail:string}>}
 */
async function probeUnsignedBind(cfg) {
  const port = cfg.plainPort || 389;
  const client = new LdapClient({ host: cfg.host, port, mode: 'plain', timeoutMs: Math.min(cfg.timeoutMs || 30000, 10000) });
  try { await client.connect(); } catch (e) { await client.close(); return { status: 'unreachable', detail: `no cleartext LDAP listener on ${cfg.host}:${port} (${e.message})` }; }
  try {
    await client.bind(`CN=ubel-signing-probe-${crypto.randomBytes(4).toString('hex')},DC=invalid`, crypto.randomBytes(12).toString('hex'));
    return { status: 'unknown', detail: 'the bogus bind unexpectedly succeeded' };
  } catch (e) {
    if (!(e instanceof LdapError)) return { status: 'unknown', detail: e.message };
    if (e.code === RESULT.STRONGER_AUTH_REQUIRED || e.code === RESULT.CONFIDENTIALITY_REQUIRED) return { status: 'required', detail: `the DC rejected a simple bind on an unprotected connection (LDAP result ${e.code})` };
    if (e.code === RESULT.INVALID_CREDENTIALS) return { status: 'not_required', detail: 'the DC evaluated a simple bind received over cleartext LDAP (it answered "invalid credentials" instead of requiring signing / TLS)' };
    return { status: 'unknown', detail: `unexpected LDAP result ${e.code}` };
  } finally { await client.close(); }
}

/**
 * AD CS web enrollment (ESC8 precondition): an unauthenticated GET of /certsrv/ over plain HTTP. A 401 offering
 * NTLM / Negotiate — or any 200 — means credentials can be relayed to the endpoint. HTTPS endpoints are only noted: whether
 * Extended Protection for Authentication is enforced cannot be read without authenticating.
 * @returns {Promise<{host:string, http:'ntlm'|'open'|'closed'|'error', https:'present'|'closed'|'error', detail:string}>}
 */
function probeAdcsWeb(host, timeoutMs = 5000) {
  const once = (lib, port) => new Promise((resolve) => {
    const req = lib.request({ host, port, path: '/certsrv/', method: 'GET', timeout: timeoutMs, rejectUnauthorized: false, headers: { 'User-Agent': 'ubel-ad' } }, (res) => {
      res.resume();
      resolve({ status: res.statusCode, auth: String(res.headers['www-authenticate'] || '') });
    });
    req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
    req.on('error', (e) => resolve({ error: e.code || e.message }));
    req.end();
  });
  return (async () => {
    const h = await once(http, 80);
    const s = await once(https, 443);
    const httpRes = h.error ? (['ECONNREFUSED', 'ETIMEDOUT', 'timeout', 'EHOSTUNREACH'].includes(h.error) ? 'closed' : 'error')
      : (h.status === 401 && /ntlm|negotiate/i.test(h.auth) ? 'ntlm' : (h.status === 404 ? 'closed' : (h.status >= 200 && h.status < 400 ? 'open' : 'closed')));
    const httpsRes = s.error ? (['ECONNREFUSED', 'ETIMEDOUT', 'timeout', 'EHOSTUNREACH'].includes(s.error) ? 'closed' : 'error') : (s.status === 404 ? 'closed' : 'present');
    return { host, http: httpRes, https: httpsRes, detail: `http://${host}/certsrv/ → ${h.error || h.status}${h.auth ? ` (${h.auth.split(',')[0]})` : ''}; https://${host}/certsrv/ → ${s.error || s.status}` };
  })();
}

export { ConnectError, DEFAULT_PORT, parseServer, resolveCandidates, readCaFiles, openSession, probeAnonymous, probeUnsignedBind, probeAdcsWeb, tlsHint };
