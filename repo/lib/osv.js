'use strict';
// osv.js — known vulnerabilities of the GitHub Actions a repository uses, from OSV.dev (ecosystem "GitHub Actions").
//
// An action is identified to OSV exactly as OSV names it: { package: { name: "owner/repo", ecosystem: "GitHub Actions" } }.
// Three kinds of query, all through /v1/querybatch (UBEL_OSV_ENDPOINT moves the base for an internal mirror):
//   package   every advisory OSV holds for the action (what to look at when a ref cannot be tied to a release);
//   version   { package, version }  for a ref that is an exact release tag (v1.2.3), or a SHA pinned with a "# v1.2.3" comment —
//             OSV decides whether that release is in an affected range, in both the "v1.2.3" and "1.2.3" spellings;
//   commit    { commit: <sha> }     for a SHA pin: OSV matches it against the GIT ranges of its advisories.
// OSV does the version / commit matching, so ranges are never re-implemented here.
//
// Fail closed: a query that cannot be completed THROWS OsvError and the check that needed it is "not assessed" — never clean.
// An advisory whose record cannot be fetched is kept (severity unknown) rather than dropped.

import https from 'node:https';
import http from 'node:http';
import { processVulnerability } from '../../sca/cvss_parser.js';

export class OsvError extends Error {}

const ECOSYSTEM = 'GitHub Actions';
const BATCH = 200;
const MAX_PAGES = 20;
const MAX_DETAILS = 300;

const osvBase = () => (process.env.UBEL_OSV_ENDPOINT || 'https://api.osv.dev').replace(/\/+$/, '');

function request(method, url, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(url); } catch { return reject(new OsvError(`invalid OSV endpoint: ${url}`)); }
    const lib = u.protocol === 'http:' ? http : https;
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const req = lib.request(u, {
      method, timeout: timeoutMs, family: 4,   // IPv4 only, see sca/osv_net.js
      headers: { accept: 'application/json', 'user-agent': 'ubel-repo', ...(payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {}) },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
        resolve({ status: res.statusCode, body: json, text });
      });
    });
    req.on('timeout', () => req.destroy(new Error(`timed out after ${timeoutMs} ms`)));
    req.on('error', (e) => reject(new OsvError(`${e.message}`)));
    if (payload) req.write(payload);
    req.end();
  });
}

/**
 * Runs one chunk of queries. HTTP 400 means OSV refused a query it could not parse (for example a version string): the chunk is
 * split to find it, and that single query is answered with null ("OSV could not evaluate this") instead of failing the whole lookup.
 * Any other failure throws.
 */
async function runChunk(chunk, timeoutMs) {
  const res = await request('POST', `${osvBase()}/v1/querybatch`, { queries: chunk.map((c) => c.q) }, timeoutMs);
  if (res.status === 400) {
    if (chunk.length === 1) return [null];
    const mid = chunk.length >> 1;
    return [...await runChunk(chunk.slice(0, mid), timeoutMs), ...await runChunk(chunk.slice(mid), timeoutMs)];
  }
  if (res.status !== 200) throw new OsvError(`OSV batch query failed: HTTP ${res.status}${res.text ? ` (${res.text.slice(0, 160).replace(/\s+/g, ' ')})` : ''}`);
  const r = res.body && res.body.results;
  if (!Array.isArray(r) || r.length !== chunk.length) throw new OsvError(`OSV returned ${Array.isArray(r) ? r.length : 'no'} result(s) for ${chunk.length} quer${chunk.length === 1 ? 'y' : 'ies'}`);
  return r.map((x) => x || {});
}

/** One logical query list → one id list per query (null: OSV could not evaluate that query). Follows next_page_token. Throws OsvError on any other failure. */
async function queryAll(queries, timeoutMs) {
  const results = queries.map(() => new Set());
  const refused = new Set();
  let pending = queries.map((q, i) => ({ i, q }));
  for (let round = 0; pending.length; round++) {
    if (round > MAX_PAGES) throw new OsvError('OSV paging did not finish');
    const next = [];
    for (let s = 0; s < pending.length; s += BATCH) {
      const chunk = pending.slice(s, s + BATCH);
      const r = await runChunk(chunk, timeoutMs);
      chunk.forEach((c, k) => {
        if (r[k] === null) { refused.add(c.i); return; }
        for (const v of r[k].vulns || []) if (v && v.id) results[c.i].add(v.id);
        if (r[k].next_page_token) next.push({ i: c.i, q: { ...queries[c.i], page_token: r[k].next_page_token } });
      });
    }
    pending = next;
  }
  return results.map((set, i) => (refused.has(i) ? null : [...set]));
}

const firstLine = (s) => String(s ?? '').split(/\r?\n/).find((l) => l.trim())?.trim() ?? '';

function summarize(v) {
  processVulnerability(v);   // severity / severity_score from the CVSS vectors or the GHSA label
  const sev = ['critical', 'high', 'medium', 'low'].includes(v.severity) ? v.severity : null;
  const fixed = [];
  for (const a of Array.isArray(v.affected) ? v.affected : []) {
    for (const r of Array.isArray(a.ranges) ? a.ranges : []) {
      for (const e of Array.isArray(r.events) ? r.events : []) {
        if (e.fixed) fixed.push(r.type === 'GIT' ? `commit ${String(e.fixed).slice(0, 7)}` : String(e.fixed));
      }
    }
  }
  const cwes = (v.database_specific && v.database_specific.cwe_ids) || [];
  const malicious = /^MAL-/.test(v.id) || (Array.isArray(cwes) && cwes.includes('CWE-506')) || /\b(?:malicious|compromised|backdoor)/i.test(`${v.summary ?? ''}`);
  return {
    id: v.id, aliases: Array.isArray(v.aliases) ? v.aliases : [], summary: v.summary ? String(v.summary) : firstLine(v.details),
    severity: malicious ? 'critical' : (sev || null), score: v.severity_score ?? null, malicious,
    published: v.published || null, modified: v.modified || null, fixed: [...new Set(fixed)],
    url: `https://osv.dev/vulnerability/${v.id}`, withdrawn: !!v.withdrawn,
  };
}

async function fetchDetails(ids, timeoutMs) {
  const out = new Map();
  const list = ids.slice(0, MAX_DETAILS);
  let next = 0;
  const worker = async () => {
    while (next < list.length) {
      const id = list[next++];
      try {
        const res = await request('GET', `${osvBase()}/v1/vulns/${encodeURIComponent(id)}`, undefined, timeoutMs);
        if (res.status === 200 && res.body && res.body.id) out.set(id, summarize(res.body));
        else out.set(id, { id, aliases: [], summary: '', severity: null, score: null, malicious: false, fixed: [], url: `https://osv.dev/vulnerability/${id}`, withdrawn: false, unavailable: `HTTP ${res.status}` });
      } catch (e) {
        out.set(id, { id, aliases: [], summary: '', severity: null, score: null, malicious: false, fixed: [], url: `https://osv.dev/vulnerability/${id}`, withdrawn: false, unavailable: e.message });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(6, list.length) }, worker));
  for (const id of ids.slice(MAX_DETAILS)) out.set(id, { id, aliases: [], summary: '', severity: null, score: null, malicious: false, fixed: [], url: `https://osv.dev/vulnerability/${id}`, withdrawn: false, unavailable: 'detail lookup limit reached' });
  return out;
}

const spellings = (v) => { const bare = String(v).replace(/^v/i, ''); return [...new Set([String(v), bare, `v${bare}`])]; };

/**
 * @param {{name:string, ref:string|null, refKind:string, versionHint:string|null}[]} uses  third-party action references
 * @returns {Promise<{packages:Map<string,string[]>, affecting:Map<string,Set<string>>, evaluated:Set<string>, details:Map<string,object>, queries:number}>}
 */
export async function lookupActionAdvisories(uses, { timeoutMs = 30000, log = () => {} } = {}) {
  const names = [...new Set(uses.map((u) => u.name))].sort();
  const refs = new Map();   // key → { name, ref, kind, version }
  for (const u of uses) {
    const key = `${u.name}@${u.ref ?? ''}`;
    if (refs.has(key)) continue;
    refs.set(key, { name: u.name, ref: u.ref, refKind: u.refKind, version: u.refKind === 'semver' ? u.ref : (u.refKind === 'sha' && u.versionHint ? u.versionHint : null) });
  }

  const queries = [], meta = [];
  for (const n of names) { queries.push({ package: { name: n, ecosystem: ECOSYSTEM } }); meta.push({ type: 'package', name: n }); }
  for (const [key, r] of refs) {
    if (r.version) for (const v of spellings(r.version)) { queries.push({ package: { name: r.name, ecosystem: ECOSYSTEM }, version: v }); meta.push({ type: 'version', key }); }
    if (r.refKind === 'sha') { queries.push({ commit: r.ref.toLowerCase() }); meta.push({ type: 'commit', key }); }
  }
  log(`  OSV: ${queries.length} quer${queries.length === 1 ? 'y' : 'ies'} for ${names.length} action(s)`);
  const answers = await queryAll(queries, timeoutMs);

  const packages = new Map(), affecting = new Map(), evaluated = new Set();
  meta.forEach((m, i) => {
    if (m.type === 'package') {
      if (answers[i] === null) throw new OsvError(`OSV could not evaluate the package query for ${m.name}`);
      packages.set(m.name, answers[i]);
    } else if (answers[i] !== null) {
      evaluated.add(m.key);
      if (!affecting.has(m.key)) affecting.set(m.key, new Set());
      for (const id of answers[i]) affecting.get(m.key).add(id);
    }
  });
  const ids = new Set();
  for (const l of packages.values()) for (const id of l) ids.add(id);
  for (const s of affecting.values()) for (const id of s) ids.add(id);
  const details = ids.size ? await fetchDetails([...ids].sort(), timeoutMs) : new Map();
  return { packages, affecting, evaluated, details, queries: queries.length };
}
