'use strict';
// ber.js — the small subset of ASN.1 BER that LDAPv3 (RFC 4511) needs, on Buffers only.
//
// Encoding side: tlv(), integer(), enumerated(), boolean(), octetString(), sequence(), set(). Decoding side:
// readTlv() reads ONE element from a buffer and returns null while the buffer is still incomplete, so a stream
// reader can call it repeatedly as TCP chunks arrive. Only definite lengths and single-byte tags are supported,
// which is all LDAP uses; anything else throws BerError instead of being guessed at.

class BerError extends Error {}

// Universal tags and the LDAP-specific class bits (RFC 4511 §5.1 uses [APPLICATION n] and context tags).
const TAG = {
  BOOLEAN: 0x01, INTEGER: 0x02, OCTET_STRING: 0x04, NULL: 0x05, ENUMERATED: 0x0a, SEQUENCE: 0x30, SET: 0x31,
};
const app = (n, constructed = true) => 0x40 | (constructed ? 0x20 : 0) | n;
const ctx = (n, constructed = false) => 0x80 | (constructed ? 0x20 : 0) | n;

/** Messages larger than this are refused instead of buffered (a hostile or broken peer must not exhaust memory). */
const MAX_ELEMENT = 256 * 1024 * 1024;

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n % 256); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag, content = Buffer.alloc(0)) => Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);

/** Non-negative or negative integer, minimal two's-complement form. */
function encodeIntegerBody(n) {
  if (!Number.isSafeInteger(n)) throw new BerError(`integer out of range: ${n}`);
  if (n === 0) return Buffer.from([0]);
  const bytes = [];
  let v = n;
  if (n > 0) {
    while (v > 0) { bytes.unshift(v % 256); v = Math.floor(v / 256); }
    if (bytes[0] & 0x80) bytes.unshift(0);
  } else {
    // negative: add 2^(8k) for the smallest k that keeps the top bit set
    let k = 1;
    while (n < -Math.pow(2, 8 * k - 1)) k++;
    v = n + Math.pow(2, 8 * k);
    for (let i = 0; i < k; i++) { bytes.unshift(v % 256); v = Math.floor(v / 256); }
  }
  return Buffer.from(bytes);
}

const integer = (n, tag = TAG.INTEGER) => tlv(tag, encodeIntegerBody(n));
const enumerated = (n) => integer(n, TAG.ENUMERATED);
const boolean = (b, tag = TAG.BOOLEAN) => tlv(tag, Buffer.from([b ? 0xff : 0x00]));
const octetString = (v, tag = TAG.OCTET_STRING) => tlv(tag, Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8'));
const sequence = (items, tag = TAG.SEQUENCE) => tlv(tag, Buffer.concat(items));
const set = (items, tag = TAG.SET) => tlv(tag, Buffer.concat(items));

/**
 * Reads one TLV at `off`. Returns { tag, value, end } or null when the buffer does not yet hold the whole element.
 * `end` is the offset just after the element.
 */
function readTlv(buf, off = 0) {
  if (off + 2 > buf.length) return null;
  const tag = buf[off];
  if ((tag & 0x1f) === 0x1f) throw new BerError('multi-byte BER tags are not supported');
  let p = off + 1;
  let len = buf[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0) throw new BerError('indefinite BER lengths are not supported');
    if (n > 4) throw new BerError('BER length too large');
    if (p + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++];
  }
  if (len > MAX_ELEMENT) throw new BerError(`BER element of ${len} bytes exceeds the ${MAX_ELEMENT} byte limit`);
  if (p + len > buf.length) return null;
  return { tag, value: buf.subarray(p, p + len), end: p + len };
}

/** Every element of a buffer that holds a sequence of TLVs; throws if the buffer ends in a partial element. */
function readAll(buf) {
  const out = [];
  let off = 0;
  while (off < buf.length) {
    const e = readTlv(buf, off);
    if (!e) throw new BerError('truncated BER element');
    out.push(e);
    off = e.end;
  }
  return out;
}

function decodeInteger(value) {
  if (!value.length) throw new BerError('empty INTEGER');
  if (value.length > 6) throw new BerError('INTEGER too large for this decoder');
  let n = value[0] & 0x80 ? -1 : 0;
  for (const b of value) n = n * 256 + b;
  return n;
}

const decodeBoolean = (value) => value.length > 0 && value[0] !== 0;
const decodeString = (value) => value.toString('utf8');

export { BerError, TAG, app, ctx, tlv, integer, enumerated, boolean, octetString, sequence, set, readTlv, readAll, decodeInteger, decodeBoolean, decodeString, encodeLength, MAX_ELEMENT };
