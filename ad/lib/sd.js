'use strict';
// sd.js — Windows binary structures that Active Directory hands out over LDAP: SIDs, GUIDs and self-relative
// security descriptors (the nTSecurityDescriptor attribute), plus the AD constants the checks share.
// Layouts: [MS-DTYP] 2.4.2 (SID), 2.3.4 (GUID), 2.4.5 (ACL), 2.4.6 (ACE), 2.4.6 (SECURITY_DESCRIPTOR).

// ── SIDs ────────────────────────────────────────────────────────────────────────────────────────────────────

/** Binary SID → "S-1-5-21-…". Returns null for anything that is not a well-formed SID. */
function sidToString(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return null;
  const rev = buf[0], count = buf[1];
  if (rev !== 1 || buf.length < 8 + 4 * count) return null;
  const auth = buf.readUIntBE(2, 6);
  let s = `S-${rev}-${auth}`;
  for (let i = 0; i < count; i++) s += `-${buf.readUInt32LE(8 + 4 * i)}`;
  return s;
}

/** Length in bytes of the SID that starts at `off`, or 0 when it does not fit. */
function sidLengthAt(buf, off) {
  if (off + 8 > buf.length) return 0;
  const n = 8 + 4 * buf[off + 1];
  return off + n <= buf.length ? n : 0;
}

/** "S-1-5-21-…" → binary SID (used to look an account up by objectSid). */
function stringToSid(s) {
  const m = /^S-1-(\d+)((?:-\d+)*)$/.exec(String(s));
  if (!m) return null;
  const subs = m[2] ? m[2].slice(1).split('-').map(Number) : [];
  const b = Buffer.alloc(8 + 4 * subs.length);
  b[0] = 1; b[1] = subs.length;
  b.writeUIntBE(Number(m[1]), 2, 6);
  subs.forEach((v, i) => b.writeUInt32LE(v, 8 + 4 * i));
  return b;
}

const ridOf = (sid) => { const m = /-(\d+)$/.exec(sid || ''); return m ? Number(m[1]) : null; };
const domainOf = (sid) => (sid ? sid.replace(/-\d+$/, '') : null);

// ── GUIDs ───────────────────────────────────────────────────────────────────────────────────────────────────

/** 16-byte binary GUID (mixed endian, as AD stores it) → lower-case canonical text. */
function guidToString(b) {
  if (!Buffer.isBuffer(b) || b.length !== 16) return null;
  const h = (buf) => buf.toString('hex');
  return `${h(Buffer.from([b[3], b[2], b[1], b[0]]))}-${h(Buffer.from([b[5], b[4]]))}-${h(Buffer.from([b[7], b[6]]))}-${h(b.subarray(8, 10))}-${h(b.subarray(10, 16))}`;
}

// ── security descriptors ────────────────────────────────────────────────────────────────────────────────────

const ACE_TYPE = { ALLOWED: 0x00, DENIED: 0x01, ALLOWED_OBJECT: 0x05, DENIED_OBJECT: 0x06, ALLOWED_CALLBACK: 0x09, DENIED_CALLBACK: 0x0a, ALLOWED_CALLBACK_OBJECT: 0x0b, DENIED_CALLBACK_OBJECT: 0x0c };
const ACE_FLAG = { OBJECT_INHERIT: 0x01, CONTAINER_INHERIT: 0x02, NO_PROPAGATE_INHERIT: 0x04, INHERIT_ONLY: 0x08, INHERITED: 0x10 };

// Access mask bits that matter for directory objects.
const RIGHT = {
  CREATE_CHILD: 0x1, DELETE_CHILD: 0x2, LIST: 0x4, SELF: 0x8, READ_PROP: 0x10, WRITE_PROP: 0x20, DELETE_TREE: 0x40, LIST_OBJECT: 0x80,
  CONTROL_ACCESS: 0x100, DELETE: 0x10000, READ_CONTROL: 0x20000, WRITE_DAC: 0x40000, WRITE_OWNER: 0x80000,
  GENERIC_ALL: 0x10000000, GENERIC_WRITE: 0x40000000,
};
/** Every specific + standard right an owner of an AD object can hold ("Full control" = 0xF01FF). */
const FULL_CONTROL = 0xf01ff;

/**
 * Parses a self-relative security descriptor.
 * @returns {{ owner: string|null, control: number, daclProtected: boolean, aces: Array<{allow:boolean, sid:string, mask:number, flags:number, objectType:string|null, inheritedObjectType:string|null, inheritOnly:boolean}> }|null}
 */
function parseSecurityDescriptor(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 20 || buf[0] !== 1) return null;
  const control = buf.readUInt16LE(2);
  const ownerOff = buf.readUInt32LE(4), daclOff = buf.readUInt32LE(16);
  const owner = ownerOff && sidLengthAt(buf, ownerOff) ? sidToString(buf.subarray(ownerOff, ownerOff + sidLengthAt(buf, ownerOff))) : null;
  const aces = [];
  // SE_DACL_PRESENT (0x4): an absent DACL means "everyone has full access", which we report as an Everyone ACE.
  if (!(control & 0x4)) aces.push({ allow: true, sid: 'S-1-1-0', mask: FULL_CONTROL, flags: 0, objectType: null, inheritedObjectType: null, inheritOnly: false });
  else if (daclOff && daclOff + 8 <= buf.length) {
    const count = buf.readUInt16LE(daclOff + 4);
    let p = daclOff + 8;
    for (let i = 0; i < count; i++) {
      if (p + 8 > buf.length) break;
      const type = buf[p], flags = buf[p + 1], size = buf.readUInt16LE(p + 2);
      if (size < 8 || p + size > buf.length) break;
      const allow = [ACE_TYPE.ALLOWED, ACE_TYPE.ALLOWED_OBJECT, ACE_TYPE.ALLOWED_CALLBACK, ACE_TYPE.ALLOWED_CALLBACK_OBJECT].includes(type);
      const deny = [ACE_TYPE.DENIED, ACE_TYPE.DENIED_OBJECT, ACE_TYPE.DENIED_CALLBACK, ACE_TYPE.DENIED_CALLBACK_OBJECT].includes(type);
      if (allow || deny) {
        const mask = buf.readUInt32LE(p + 4);
        let q = p + 8, objectType = null, inheritedObjectType = null;
        if (type === ACE_TYPE.ALLOWED_OBJECT || type === ACE_TYPE.DENIED_OBJECT || type === ACE_TYPE.ALLOWED_CALLBACK_OBJECT || type === ACE_TYPE.DENIED_CALLBACK_OBJECT) {
          const of = buf.readUInt32LE(q); q += 4;
          if (of & 0x1) { objectType = guidToString(buf.subarray(q, q + 16)); q += 16; }
          if (of & 0x2) { inheritedObjectType = guidToString(buf.subarray(q, q + 16)); q += 16; }
        }
        const sl = sidLengthAt(buf, q);
        if (sl && q + sl <= p + size) aces.push({ allow, sid: sidToString(buf.subarray(q, q + sl)), mask, flags, objectType, inheritedObjectType, inheritOnly: !!(flags & ACE_FLAG.INHERIT_ONLY) });
      }
      p += size;
    }
  }
  return { owner, control, daclProtected: !!(control & 0x1000), aces };
}

// ── well-known SIDs and GUIDs ───────────────────────────────────────────────────────────────────────────────

const WELL_KNOWN_SIDS = {
  'S-1-1-0': 'Everyone', 'S-1-3-0': 'CREATOR OWNER', 'S-1-3-1': 'CREATOR GROUP', 'S-1-5-7': 'ANONYMOUS LOGON', 'S-1-5-9': 'ENTERPRISE DOMAIN CONTROLLERS',
  'S-1-5-10': 'SELF', 'S-1-5-11': 'Authenticated Users', 'S-1-5-18': 'SYSTEM', 'S-1-5-32-544': 'BUILTIN\\Administrators', 'S-1-5-32-545': 'BUILTIN\\Users',
  'S-1-5-32-546': 'BUILTIN\\Guests', 'S-1-5-32-548': 'BUILTIN\\Account Operators', 'S-1-5-32-549': 'BUILTIN\\Server Operators', 'S-1-5-32-550': 'BUILTIN\\Print Operators',
  'S-1-5-32-551': 'BUILTIN\\Backup Operators', 'S-1-5-32-552': 'BUILTIN\\Replicator', 'S-1-5-32-554': 'BUILTIN\\Pre-Windows 2000 Compatible Access', 'S-1-5-32-560': 'BUILTIN\\Windows Authorization Access Group',
};
/** Domain-relative RIDs (domain SID + RID). */
const WELL_KNOWN_RIDS = {
  500: 'Administrator', 501: 'Guest', 502: 'krbtgt', 512: 'Domain Admins', 513: 'Domain Users', 514: 'Domain Guests', 515: 'Domain Computers', 516: 'Domain Controllers',
  517: 'Cert Publishers', 518: 'Schema Admins', 519: 'Enterprise Admins', 520: 'Group Policy Creator Owners', 521: 'Read-only Domain Controllers', 525: 'Protected Users', 526: 'Key Admins',
  527: 'Enterprise Key Admins', 498: 'Enterprise Read-only Domain Controllers',
};

const RIGHTS_GUID = {
  GET_CHANGES: '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
  GET_CHANGES_ALL: '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
  GET_CHANGES_FILTERED: '89e95b76-444d-4c62-991a-0facbeda640c',
  USER_FORCE_CHANGE_PASSWORD: '00299570-246d-11d0-a768-00aa006e0529',
  ENROLL: '0e10c968-78fb-11d2-90d4-00c04f79dc55',
  AUTOENROLL: 'a05b8cc2-17bc-4802-a710-e7c15ab866a2',
};

// ── userAccountControl ──────────────────────────────────────────────────────────────────────────────────────

const UAC = {
  ACCOUNTDISABLE: 0x2, PASSWD_NOTREQD: 0x20, ENCRYPTED_TEXT_PWD_ALLOWED: 0x80, WORKSTATION_TRUST: 0x1000, SERVER_TRUST: 0x2000,
  DONT_EXPIRE_PASSWORD: 0x10000, SMARTCARD_REQUIRED: 0x40000, TRUSTED_FOR_DELEGATION: 0x80000, NOT_DELEGATED: 0x100000, USE_DES_KEY_ONLY: 0x200000,
  DONT_REQ_PREAUTH: 0x400000, TRUSTED_TO_AUTH_FOR_DELEGATION: 0x1000000, PARTIAL_SECRETS_ACCOUNT: 0x4000000,
};

// ── time ────────────────────────────────────────────────────────────────────────────────────────────────────────

/** AD FILETIME (100 ns ticks since 1601, as decimal text) → Date. "0" and "never" values → null. */
function fileTimeToDate(text) {
  if (text === undefined || text === null || text === '') return null;
  let n;
  try { n = BigInt(text); } catch { return null; }
  if (n <= 0n || n >= 9223372036854775807n) return null;
  const ms = Number(n / 10000n) - 11644473600000;
  return Number.isFinite(ms) ? new Date(ms) : null;
}

/** LDAP generalized time ("20240131120000.0Z") → Date. */
function generalizedToDate(text) {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/.exec(text || '');
  return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6])) : null;
}

/** AD "interval" values (maxPwdAge, lockoutDuration…) are negative 100 ns counts → days (null = never / not set). */
function intervalToDays(text) {
  if (text === undefined || text === '') return null;
  let n;
  try { n = BigInt(text); } catch { return null; }
  if (n === 0n || n === -9223372036854775808n) return null;
  if (n < 0n) n = -n;
  return Number(n / 10000000n) / 86400;
}

const daysBetween = (a, b) => (b.getTime() - a.getTime()) / 86400000;

export {
  sidToString, stringToSid, sidLengthAt, ridOf, domainOf, guidToString, parseSecurityDescriptor, ACE_TYPE, ACE_FLAG, RIGHT, FULL_CONTROL,
  WELL_KNOWN_SIDS, WELL_KNOWN_RIDS, RIGHTS_GUID, UAC, fileTimeToDate, generalizedToDate, intervalToDays, daysBetween,
};
