'use strict';
// ldap.js — a small LDAPv3 client (RFC 4511) on node:net / node:tls. No third-party code, no external program.
//
// What it does: simple bind (anonymous, or DN / UPN / DOMAIN\user + password), search (base / one-level / subtree)
// with the Simple Paged Results control so Active Directory's 1000-entry page limit never truncates a result, the
// security-descriptor flags control (so nTSecurityDescriptor can be read without SACL privileges), LDAPS and StartTLS,
// and capture of the server's TLS certificate for the report.
//
// What it deliberately does NOT do: SASL (GSSAPI / Kerberos / NTLM / DIGEST) — those need the platform's security
// provider or a full Kerberos / NTLM stack, which cannot be done with Node's built-ins alone — and any write
// operation (add / modify / delete / modifyDN / extended write ops are not even implemented, so nothing in this
// file can change a directory).

import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import {
  BerError, TAG, app, ctx, tlv, integer, enumerated, boolean, octetString, sequence, set,
  readTlv, readAll, decodeInteger, decodeString, MAX_ELEMENT,
} from './ber.js';

class LdapError extends Error {
  /** @param {string} message @param {number} [code] LDAP result code @param {string} [diagnostic] */
  constructor(message, code = -1, diagnostic = '') { super(message); this.code = code; this.diagnostic = diagnostic; }
}

// LDAP protocol operations (RFC 4511 §4.2)
const OP = {
  BIND_REQ: app(0), BIND_RES: app(1), UNBIND_REQ: app(2, false), SEARCH_REQ: app(3), SEARCH_ENTRY: app(4),
  SEARCH_DONE: app(5), SEARCH_REF: app(19), EXT_REQ: app(23), EXT_RES: app(24),
};

const RESULT = {
  SUCCESS: 0, OPERATIONS_ERROR: 1, PROTOCOL_ERROR: 2, TIME_LIMIT: 3, SIZE_LIMIT: 4, REFERRAL: 10, ADMIN_LIMIT: 11,
  UNAVAILABLE_CRITICAL_EXTENSION: 12, CONFIDENTIALITY_REQUIRED: 13, INAPPROPRIATE_MATCHING: 18, NO_SUCH_OBJECT: 32,
  INAPPROPRIATE_AUTH: 48, INVALID_CREDENTIALS: 49, INSUFFICIENT_ACCESS: 50, UNWILLING: 53, STRONGER_AUTH_REQUIRED: 8,
};

const OID = {
  PAGED_RESULTS: '1.2.840.113556.1.4.319',
  SD_FLAGS: '1.2.840.113556.1.4.801',
  START_TLS: '1.3.6.1.4.1.1466.20037',
  NOTICE_OF_DISCONNECTION: '1.3.6.1.4.1.1466.20036',
  MATCH_BIT_AND: '1.2.840.113556.1.4.803',
  MATCH_BIT_OR: '1.2.840.113556.1.4.804',
  MATCH_IN_CHAIN: '1.2.840.113556.1.4.1941',
};

// ── filters (RFC 4515) ──────────────────────────────────────────────────────────────────────────────────────

/** Escapes text for use as an assertion value inside a filter string. */
function escapeFilterValue(value) {
  const b = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
  let out = '';
  for (const byte of b) {
    const isSafe = byte >= 0x20 && byte < 0x7f && ![0x2a, 0x28, 0x29, 0x5c].includes(byte);
    out += isSafe ? String.fromCharCode(byte) : '\\' + byte.toString(16).padStart(2, '0');
  }
  return out;
}

/** Decodes the \hh escapes of a filter value to bytes. */
function unescapeFilterValue(text) {
  const bytes = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      const hex = text.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new LdapError(`invalid escape in filter value: ${text}`);
      bytes.push(parseInt(hex, 16));
      i += 2;
    } else {
      const cp = text.codePointAt(i);
      const s = String.fromCodePoint(cp);
      if (cp > 0xffff) i++;
      for (const b of Buffer.from(s, 'utf8')) bytes.push(b);
    }
  }
  return Buffer.from(bytes);
}

/** Compiles an RFC 4515 filter string into its BER form. */
function compileFilter(text) {
  const s = String(text).trim();
  let pos = 0;
  const fail = (msg) => { throw new LdapError(`invalid LDAP filter (${msg} at position ${pos}): ${text}`); };

  function filter() {
    if (s[pos] !== '(') fail("expected '('");
    pos++;
    let out;
    const c = s[pos];
    if (c === '&' || c === '|') {
      pos++;
      const items = [];
      while (s[pos] === '(') items.push(filter());
      if (!items.length) fail('empty filter set');
      out = set(items, ctx(c === '&' ? 0 : 1, true));
    } else if (c === '!') {
      pos++;
      out = tlv(ctx(2, true), filter());
    } else {
      out = simpleItem();
    }
    if (s[pos] !== ')') fail("expected ')'");
    pos++;
    return out;
  }

  function simpleItem() {
    const end = s.indexOf(')', pos);
    if (end < 0) fail("missing ')'");
    const body = s.slice(pos, end);
    const eq = body.indexOf('=');
    if (eq <= 0 && !body.startsWith(':')) fail('missing attribute');
    if (eq < 0) fail("missing '='");
    pos = end;
    const opChar = body[eq - 1];
    const rawValue = body.slice(eq + 1);

    if (opChar === ':') {
      // extensible match: attr[:dn][:matchingRuleOid]:=value
      const head = body.slice(0, eq - 1);
      const pieces = head.split(':');
      const attr = pieces.shift();
      let dnAttrs = false, rule = null;
      for (const p of pieces) { if (p.toLowerCase() === 'dn') dnAttrs = true; else if (p) rule = p; }
      if (!attr && !rule) fail('extensible match needs an attribute or a matching rule');
      const parts = [];
      if (rule) parts.push(octetString(rule, ctx(1)));
      if (attr) parts.push(octetString(attr, ctx(2)));
      parts.push(octetString(unescapeFilterValue(rawValue), ctx(3)));
      if (dnAttrs) parts.push(boolean(true, ctx(4)));
      return tlv(ctx(9, true), Buffer.concat(parts));
    }

    if (opChar === '~' || opChar === '>' || opChar === '<') {
      const attr = body.slice(0, eq - 1);
      const ava = sequence([octetString(attr), octetString(unescapeFilterValue(rawValue))], ctx(opChar === '>' ? 5 : opChar === '<' ? 6 : 8, true));
      return ava;
    }

    const attr = body.slice(0, eq);
    if (rawValue === '*') return octetString(attr, ctx(7));
    if (rawValue.includes('*')) {
      const parts = rawValue.split('*');
      const subs = [];
      if (parts[0]) subs.push(octetString(unescapeFilterValue(parts[0]), ctx(0)));
      for (const mid of parts.slice(1, -1)) if (mid) subs.push(octetString(unescapeFilterValue(mid), ctx(1)));
      if (parts[parts.length - 1]) subs.push(octetString(unescapeFilterValue(parts[parts.length - 1]), ctx(2)));
      if (!subs.length) fail('empty substring filter');
      return sequence([octetString(attr), sequence(subs)], ctx(4, true));
    }
    return sequence([octetString(attr), octetString(unescapeFilterValue(rawValue))], ctx(3, true));
  }

  const out = filter();
  if (pos !== s.length) fail('unexpected trailing characters');
  return out;
}

// ── controls ────────────────────────────────────────────────────────────────────────────────────────────────

const control = (oid, critical, value) => sequence([
  octetString(oid), ...(critical ? [boolean(true)] : []), ...(value ? [octetString(value)] : []),
]);
const pagedResultsControl = (size, cookie) => control(OID.PAGED_RESULTS, true, sequence([integer(size), octetString(cookie)]));
/** flags: 1 owner, 2 group, 4 DACL, 8 SACL. Asking for 1|4 never needs the SACL privilege. */
const sdFlagsControl = (flags) => control(OID.SD_FLAGS, true, sequence([integer(flags)]));

function parseControls(controlsTlv) {
  const out = [];
  if (!controlsTlv) return out;
  for (const c of readAll(controlsTlv.value)) {
    const parts = readAll(c.value);
    const oid = decodeString(parts[0].value);
    let value = null;
    for (const p of parts.slice(1)) if (p.tag === TAG.OCTET_STRING) value = Buffer.from(p.value);
    out.push({ oid, value });
  }
  return out;
}

// ── result / entry parsing ──────────────────────────────────────────────────────────────────────────────────

function parseLdapResult(value) {
  const parts = readAll(value);
  if (parts.length < 3) throw new BerError('malformed LDAPResult');
  const res = { code: decodeInteger(parts[0].value), matchedDn: decodeString(parts[1].value), diagnostic: decodeString(parts[2].value), referrals: [], responseName: null };
  for (const p of parts.slice(3)) {
    if (p.tag === ctx(3, true)) res.referrals = readAll(p.value).map((r) => decodeString(r.value));
    else if (p.tag === ctx(10)) res.responseName = decodeString(p.value);
  }
  return res;
}

/** A search result entry: attribute names are lower-cased; values stay raw Buffers (many AD attributes are binary). */
class Entry {
  constructor(dn, attrs) { this.dn = dn; this.attrs = attrs; }
  has(name) { const v = this.attrs.get(name.toLowerCase()); return !!(v && v.length); }
  bufs(name) { return this.attrs.get(name.toLowerCase()) || []; }
  buf(name) { return this.bufs(name)[0]; }
  strs(name) { return this.bufs(name).map((b) => b.toString('utf8')); }
  str(name) { const b = this.buf(name); return b === undefined ? undefined : b.toString('utf8'); }
  int(name) { const s = this.str(name); if (s === undefined || s === '' || !/^-?\d+$/.test(s)) return undefined; const n = Number(s); return Number.isSafeInteger(n) ? n : undefined; }
}

function parseSearchEntry(value) {
  const parts = readAll(value);
  const dn = decodeString(parts[0].value);
  const attrs = new Map();
  for (const a of readAll(parts[1].value)) {
    const [type, vals] = readAll(a.value);
    const name = decodeString(type.value).toLowerCase();
    const list = readAll(vals.value).map((v) => Buffer.from(v.value));   // copy: do not pin the whole network buffer
    attrs.set(name, (attrs.get(name) || []).concat(list));
  }
  return new Entry(dn, attrs);
}

/** AD packs a Win32 error into the diagnostic message ("... data 52e, v4563"); translate the common ones. */
const AD_DATA = {
  '525': 'the user name does not exist', '52e': 'the user name or password is incorrect', '52f': 'the account has a logon restriction',
  '530': 'the account may not log on at this time', '531': 'the account may not log on from this workstation', '532': 'the password has expired',
  '533': 'the account is disabled', '701': 'the account has expired', '773': 'the user must change the password before the first logon', '775': 'the account is locked out',
};
function explainDiagnostic(diag) {
  const m = /data ([0-9a-f]{3,4})/i.exec(diag || '');
  return m && AD_DATA[m[1].toLowerCase()] ? AD_DATA[m[1].toLowerCase()] : '';
}

// ── the client ──────────────────────────────────────────────────────────────────────────────────────────────

/**
 * @typedef {object} ConnectOptions
 * @property {string} host
 * @property {number} port
 * @property {'ldaps'|'starttls'|'plain'} mode
 * @property {number} [timeoutMs]        idle time allowed per request (default 30000)
 * @property {Buffer[]|string[]} [ca]    extra trusted CA certificates (PEM), added to Node's built-in roots
 * @property {boolean} [rejectUnauthorized] verify the server certificate (default true)
 * @property {string} [servername]       TLS server name / name to verify the certificate against
 */
class LdapClient {
  /** @param {ConnectOptions} opts */
  constructor(opts) {
    this.opts = { timeoutMs: 30000, rejectUnauthorized: true, ...opts };
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.pending = new Map();
    this.nextId = 1;
    this.closed = false;
    this.queue = Promise.resolve();
    this.tls = null;                      // { protocol, cipher, authorized, authorizationError, certificate }
    this.requests = 0;
    this._onData = this._onData.bind(this);
  }

  get secure() { return this.opts.mode !== 'plain'; }

  _tlsOptions() {
    const o = this.opts;
    const ca = o.ca && o.ca.length ? [...tls.rootCertificates, ...o.ca] : undefined;
    return { rejectUnauthorized: o.rejectUnauthorized !== false, minVersion: 'TLSv1.2', ...(ca ? { ca } : {}), ...(o.servername ? { servername: o.servername } : (net.isIP(o.host) ? {} : { servername: o.host })) };
  }

  /** Opens the TCP (and, for ldaps, TLS) connection. StartTLS is a separate step: see startTls(). */
  connect() {
    const { host, port, mode, timeoutMs } = this.opts;
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (e) => { if (!settled) { settled = true; reject(e); } else this._teardown(e); };
      const sock = mode === 'ldaps'
        ? tls.connect({ host, port, ...this._tlsOptions() })
        : net.connect({ host, port });
      this.socket = sock;
      sock.setTimeout(timeoutMs, () => fail(new LdapError(`connection to ${host}:${port} timed out after ${timeoutMs} ms`)));
      sock.on('error', (e) => fail(new LdapError(`${host}:${port}: ${e.message}`)));
      sock.on('close', () => this._teardown(new LdapError('connection closed by the server')));
      sock.on('data', this._onData);
      sock.once(mode === 'ldaps' ? 'secureConnect' : 'connect', () => {
        sock.setTimeout(0);
        if (mode === 'ldaps') this._captureTls(sock);
        if (!settled) { settled = true; resolve(this); }
      });
    });
  }

  _captureTls(sock) {
    let certificate = null;
    try {
      const x = typeof sock.getPeerX509Certificate === 'function' ? sock.getPeerX509Certificate() : null;
      if (x) {
        const k = x.publicKey;
        const d = k && k.asymmetricKeyDetails ? k.asymmetricKeyDetails : {};
        certificate = {
          subject: x.subject.replace(/\n/g, ', '), issuer: x.issuer.replace(/\n/g, ', '), subject_alt_name: x.subjectAltName || null,
          valid_from: new Date(x.validFrom).toISOString(), valid_to: new Date(x.validTo).toISOString(),
          key_type: k ? k.asymmetricKeyType : null, key_bits: d.modulusLength || null, curve: d.namedCurve || null,
          self_signed: x.subject === x.issuer, fingerprint256: x.fingerprint256,
        };
      }
    } catch { /* certificate details are best effort */ }
    this.tls = { protocol: sock.getProtocol(), cipher: (sock.getCipher() || {}).name || null, authorized: !!sock.authorized, authorizationError: sock.authorizationError ? String(sock.authorizationError.message || sock.authorizationError) : null, certificate };
  }

  /** LDAP "Start TLS" extended operation, then upgrades the socket in place. */
  startTls() {
    return this._enqueue(async () => {
      const op = tlv(OP.EXT_REQ, octetString(OID.START_TLS, ctx(0)));
      const res = await this._request(op, [], null, OP.EXT_RES);
      if (res.code !== RESULT.SUCCESS) throw new LdapError(`StartTLS was refused by the server (result ${res.code}${res.diagnostic ? ': ' + res.diagnostic : ''})`, res.code, res.diagnostic);
      const raw = this.socket;
      raw.removeListener('data', this._onData);
      this.buffer = Buffer.alloc(0);
      await new Promise((resolve, reject) => {
        const secure = tls.connect({ socket: raw, ...this._tlsOptions() });
        this.socket = secure;
        secure.once('secureConnect', () => { this._captureTls(secure); resolve(); });
        secure.on('error', (e) => { reject(new LdapError(`TLS handshake after StartTLS failed: ${e.message}`)); this._teardown(e); });
        secure.on('close', () => this._teardown(new LdapError('connection closed by the server')));
        secure.on('data', this._onData);
      });
    });
  }

  _onData(chunk) {
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
    try {
      for (;;) {
        const msg = readTlv(this.buffer, 0);
        if (!msg) break;
        this.buffer = this.buffer.subarray(msg.end);
        this._dispatch(msg);
      }
    } catch (e) {
      this._teardown(new LdapError(`protocol error: ${e.message}`));
      if (this.socket) this.socket.destroy();
    }
  }

  _dispatch(msg) {
    if (msg.tag !== TAG.SEQUENCE) throw new BerError('LDAPMessage is not a SEQUENCE');
    const parts = readAll(msg.value);
    const id = decodeInteger(parts[0].value);
    const opTlv = parts[1];
    const controls = parseControls(parts[2] && parts[2].tag === ctx(0, true) ? parts[2] : null);
    if (id === 0) {
      // unsolicited notification: a Notice of Disconnection ends the session
      if (opTlv.tag === OP.EXT_RES) {
        const r = parseLdapResult(opTlv.value);
        this._teardown(new LdapError(`the server ended the session${r.diagnostic ? ': ' + r.diagnostic : ''}`, r.code, r.diagnostic));
        if (this.socket) this.socket.destroy();
      }
      return;
    }
    const p = this.pending.get(id);
    if (!p) return;                      // response to something we gave up on
    p.touch();
    try { p.onMessage({ tag: opTlv.tag, value: opTlv.value, controls }); } catch (e) { this._finish(id); p.reject(e); }
  }

  _finish(id) { const p = this.pending.get(id); if (p) { clearTimeout(p.timer); this.pending.delete(id); } }

  _teardown(err) {
    if (this.closed) return;
    this.closed = true;
    for (const [id, p] of this.pending) { clearTimeout(p.timer); p.reject(err); this.pending.delete(id); }
  }

  /** Serialises operations: one request in flight at a time keeps paged searches and StartTLS simple and safe. */
  _enqueue(fn) {
    const run = this.queue.then(() => { if (this.closed) throw new LdapError('the connection is closed'); return fn(); });
    this.queue = run.catch(() => {});
    return run;
  }

  /**
   * Sends one request and resolves with its terminal LDAPResult (decorated with `controls`).
   * `onIntermediate(msg)` sees every other message (search entries, references).
   */
  _request(op, controls, onIntermediate, doneTag) {
    return new Promise((resolve, reject) => {
      if (this.closed) return reject(new LdapError('the connection is closed'));
      const id = this.nextId++;
      const timeoutMs = this.opts.timeoutMs;
      const arm = () => setTimeout(() => { this._finish(id); reject(new LdapError(`LDAP request timed out after ${timeoutMs} ms`)); }, timeoutMs);
      const p = {
        timer: arm(), reject,
        touch() { clearTimeout(this.timer); this.timer = arm(); },
        onMessage: (m) => {
          if (m.tag === doneTag) { this._finish(id); const r = parseLdapResult(m.value); r.controls = m.controls; resolve(r); }
          else if (onIntermediate) onIntermediate(m);
          else throw new LdapError(`unexpected LDAP response (tag 0x${m.tag.toString(16)})`);
        },
      };
      this.pending.set(id, p);
      const body = [integer(id), op];
      if (controls && controls.length) body.push(tlv(ctx(0, true), Buffer.concat(controls)));
      this.requests++;
      this.socket.write(sequence(body));
    });
  }

  /** Simple bind. An empty name and password is an anonymous bind. Resolves with the LDAPResult; throws LdapError on failure. */
  bind(name = '', password = '') {
    return this._enqueue(async () => {
      const op = tlv(OP.BIND_REQ, Buffer.concat([integer(3), octetString(name), octetString(password, ctx(0))]));
      const res = await this._request(op, [], null, OP.BIND_RES);
      if (res.code !== RESULT.SUCCESS) {
        const why = explainDiagnostic(res.diagnostic);
        throw new LdapError(`bind failed (LDAP result ${res.code}${why ? `: ${why}` : ''})`, res.code, res.diagnostic);
      }
      return res;
    });
  }

  /**
   * Search. Subtree and one-level searches are paged transparently. Resolves with
   * { entries, references, complete, resultCode, diagnostic }; `complete` is false when the server cut the result short
   * (size / time limit) — callers decide whether that is acceptable.
   *
   * @param {object} q
   * @param {string} q.base
   * @param {'base'|'one'|'sub'} [q.scope]
   * @param {string} [q.filter]
   * @param {string[]} [q.attributes]
   * @param {number} [q.sizeLimit]   0 = no client limit
   * @param {number} [q.pageSize]
   * @param {number} [q.sdFlags]     send the SD-flags control (1 owner | 4 DACL) so nTSecurityDescriptor is returned
   */
  search(q) {
    return this._enqueue(async () => {
      const scope = { base: 0, one: 1, sub: 2 }[q.scope || 'sub'];
      const filter = compileFilter(q.filter || '(objectClass=*)');
      const attrs = sequence((q.attributes || []).map((a) => octetString(a)));
      const sizeLimit = q.sizeLimit || 0;
      const paged = (q.scope || 'sub') !== 'base' && q.paged !== false;
      const pageSize = q.pageSize || 1000;
      const entries = [];
      const references = [];
      let cookie = Buffer.alloc(0);
      let last = null;
      let usePaging = paged;

      for (let guard = 0; guard < 1_000_000; guard++) {
        const op = tlv(OP.SEARCH_REQ, Buffer.concat([
          octetString(q.base), enumerated(scope), enumerated(0), integer(sizeLimit && !usePaging ? sizeLimit : 0), integer(0), boolean(false), filter, attrs,
        ]));
        const controls = [];
        if (q.sdFlags) controls.push(sdFlagsControl(q.sdFlags));
        if (usePaging) controls.push(pagedResultsControl(pageSize, cookie));
        const res = await this._request(op, controls, (m) => {
          if (m.tag === OP.SEARCH_ENTRY) entries.push(parseSearchEntry(m.value));
          else if (m.tag === OP.SEARCH_REF) references.push(...readAll(m.value).map((r) => decodeString(r.value)));
          else throw new LdapError(`unexpected LDAP response during search (tag 0x${m.tag.toString(16)})`);
        }, OP.SEARCH_DONE);
        last = res;

        if (res.code === RESULT.UNAVAILABLE_CRITICAL_EXTENSION && usePaging) { usePaging = false; entries.length = 0; references.length = 0; continue; }
        if (res.code === RESULT.NO_SUCH_OBJECT) return { entries, references, complete: true, resultCode: res.code, diagnostic: res.diagnostic, noSuchObject: true };
        if (![RESULT.SUCCESS, RESULT.SIZE_LIMIT, RESULT.REFERRAL, RESULT.TIME_LIMIT, RESULT.ADMIN_LIMIT].includes(res.code)) {
          throw new LdapError(`search of "${q.base}" failed (LDAP result ${res.code}${res.diagnostic ? ': ' + res.diagnostic.split('\n')[0] : ''})`, res.code, res.diagnostic);
        }
        const pc = res.controls.find((c) => c.oid === OID.PAGED_RESULTS);
        cookie = Buffer.alloc(0);
        if (usePaging && pc && pc.value) {
          const [, ck] = readAll(readTlv(pc.value, 0).value);
          cookie = Buffer.from(ck.value);
        }
        if (sizeLimit && entries.length >= sizeLimit) { entries.length = sizeLimit; return { entries, references, complete: false, resultCode: RESULT.SIZE_LIMIT, diagnostic: '' }; }
        if (!usePaging || !cookie.length) break;
      }
      const complete = last.code === RESULT.SUCCESS || last.code === RESULT.REFERRAL;
      return { entries, references, complete, resultCode: last.code, diagnostic: last.diagnostic };
    });
  }

  /** The server's RootDSE (works on an anonymous connection). */
  async rootDse(attributes = ['*', '+']) {
    const r = await this.search({ base: '', scope: 'base', filter: '(objectClass=*)', attributes });
    return r.entries[0] || null;
  }

  async close() {
    if (this.closed || !this.socket) return;
    try { this.socket.write(sequence([integer(this.nextId++), tlv(OP.UNBIND_REQ)])); } catch { /* ignore */ }
    this._teardown(new LdapError('connection closed'));
    this.socket.destroy();
  }
}

export {
  LdapClient, LdapError, Entry, OID, RESULT, OP, compileFilter, escapeFilterValue, unescapeFilterValue,
  parseLdapResult, parseSearchEntry, pagedResultsControl, sdFlagsControl, explainDiagnostic, MAX_ELEMENT,
};
