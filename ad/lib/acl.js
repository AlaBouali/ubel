'use strict';
// acl.js — interprets parsed security descriptors (see sd.js). Only ALLOW entries that apply to the object itself are
// considered (INHERIT_ONLY entries govern children). DENY entries are not evaluated: a principal that holds an allow
// entry is reported even if a deny entry narrows it, which errs towards reporting.

import { RIGHT, FULL_CONTROL, RIGHTS_GUID, ridOf } from './sd.js';

const GUID_MEMBER = 'bf9679c0-0de6-11d0-a285-00aa003049e2';

/**
 * Rights of one ACE that are dangerous on a directory object.
 * @param {{mask:number, objectType:string|null}} ace
 * @param {{membership?:boolean}} [opts]  membership: also treat writing / self-adding to `member` as dangerous (groups)
 * @returns {string[]} human-readable right names
 */
function dangerousRights(ace, opts = {}) {
  const m = ace.mask;
  const out = [];
  if ((m & RIGHT.GENERIC_ALL) || (m & FULL_CONTROL) === FULL_CONTROL) return ['GenericAll (full control)'];
  if (m & RIGHT.WRITE_DAC) out.push('WriteDacl');
  if (m & RIGHT.WRITE_OWNER) out.push('WriteOwner');
  if ((m & RIGHT.GENERIC_WRITE) || ((m & RIGHT.WRITE_PROP) && !ace.objectType)) out.push('GenericWrite (all properties)');
  if ((m & RIGHT.CONTROL_ACCESS) && !ace.objectType) out.push('AllExtendedRights');
  if ((m & RIGHT.CONTROL_ACCESS) && ace.objectType === RIGHTS_GUID.GET_CHANGES) out.push('DS-Replication-Get-Changes');
  if ((m & RIGHT.CONTROL_ACCESS) && ace.objectType === RIGHTS_GUID.GET_CHANGES_ALL) out.push('DS-Replication-Get-Changes-All');
  if (opts.membership && (m & RIGHT.WRITE_PROP) && ace.objectType === GUID_MEMBER) out.push('write the member attribute');
  if (opts.membership && (m & RIGHT.SELF) && ace.objectType === GUID_MEMBER) out.push('add itself to the group');
  return out;
}

/**
 * Principals (other than those `isAllowedSid` accepts) holding dangerous rights, plus a non-default owner.
 * @returns {Array<{sid:string, rights:string[]}>}
 */
function riskyPrincipals(sd, isAllowedSid, opts = {}) {
  if (!sd) return [];
  const by = new Map();
  for (const a of sd.aces) {
    if (!a.allow || a.inheritOnly || isAllowedSid(a.sid)) continue;
    const r = dangerousRights(a, opts);
    if (!r.length) continue;
    if (!by.has(a.sid)) by.set(a.sid, new Set());
    for (const x of r) by.get(a.sid).add(x);
  }
  if (sd.owner && !isAllowedSid(sd.owner)) {
    if (!by.has(sd.owner)) by.set(sd.owner, new Set());
    by.get(sd.owner).add('owner (implicit WriteDacl)');
  }
  return [...by].map(([sid, rights]) => ({ sid, rights: [...rights] }));
}

/** Principals that hold BOTH replication rights needed for DCSync, or only one of them. */
function replicationRights(sd, isAllowedSid) {
  const have = new Map();
  if (!sd) return { dcsync: [], partial: [] };
  for (const a of sd.aces) {
    if (!a.allow || a.inheritOnly || isAllowedSid(a.sid)) continue;
    const full = (a.mask & RIGHT.GENERIC_ALL) || (a.mask & FULL_CONTROL) === FULL_CONTROL || ((a.mask & RIGHT.CONTROL_ACCESS) && !a.objectType);
    if (!(a.mask & RIGHT.CONTROL_ACCESS) && !full) continue;
    const e = have.get(a.sid) || { changes: false, all: false };
    if (full || a.objectType === RIGHTS_GUID.GET_CHANGES) e.changes = true;
    if (full || a.objectType === RIGHTS_GUID.GET_CHANGES_ALL) e.all = true;
    have.set(a.sid, e);
  }
  const dcsync = [], partial = [];
  for (const [sid, e] of have) { if (e.changes && e.all) dcsync.push(sid); else if (e.changes || e.all) partial.push(sid); }
  return { dcsync, partial };
}

/** SIDs that every domain user (or machine) is a member of, so an entry for them is an entry for "everyone". */
function isBroadPrincipal(sid) {
  if (['S-1-1-0', 'S-1-5-11', 'S-1-5-32-545'].includes(sid)) return true;      // Everyone, Authenticated Users, BUILTIN\Users
  return /^S-1-5-21-/.test(sid || '') && [513, 515].includes(ridOf(sid));      // Domain Users, Domain Computers
}

/** Principals that may enroll (Enroll / all extended rights / full control) from a template's ACL. */
function enrollPrincipals(sd) {
  const out = new Set();
  if (!sd) return [];
  for (const a of sd.aces) {
    if (!a.allow || a.inheritOnly) continue;
    const all = (a.mask & RIGHT.GENERIC_ALL) || (a.mask & FULL_CONTROL) === FULL_CONTROL || ((a.mask & RIGHT.CONTROL_ACCESS) && !a.objectType);
    if (all || ((a.mask & RIGHT.CONTROL_ACCESS) && a.objectType === RIGHTS_GUID.ENROLL)) out.add(a.sid);
  }
  return [...out];
}

export { dangerousRights, riskyPrincipals, replicationRights, isBroadPrincipal, enrollPrincipals, GUID_MEMBER };
