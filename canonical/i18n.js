'use strict';
// canonical/i18n.js — the text UBEL generates, in more than one language (server side).
//
// One rule for the whole report: a string is English; a language object, { "en": "…", "fr": "…" }, is the same text in more languages.
// A reader (client/i18n.js) resolves a language object wherever it finds one, so a translation can be added to any text UBEL writes
// (a finding, the executive summary, an inventory or scope `details`) without touching the code that reads it.
//
// A language is one catalog: `{ "<English text>": "<translation>" }`, registered here with registerLanguage('fr', {...}). The English text is
// the key, and the same catalog serves the two kinds of text UBEL generates:
//   - report text (the JSON): localize() swaps a fixed English string for a language object when a catalog has it. Nothing to change in the
//     code that wrote the string, and a string with no translation stays as it is (English).
//   - page text (the HTML's own labels): the client gets the same catalogs (html.js) and shows a label in the chosen language.
// A sentence that is built from numbers and names ("3 issues were found on this server") cannot be matched by its English text; the code that
// builds it calls T("{n, plural, one {# issue was} other {# issues were}} found on this {noun}", { n, noun }) instead, which renders the
// template in every registered language (ICU subset: {name} and {n, plural, =0 {…} one {…} other {…}} with # for the number).
// With no language registered nothing here changes anything: every function returns its input.
import { isObj, isLangMap, DEFAULT_LANG, TEXT_KEYS } from './common.js';

const CATALOGS = new Map();   // BCP 47 tag → { "<English text>": "<translation>" }

/** Adds (or replaces) a language. `dict` maps an English text to its translation; an entry that is not a string is ignored. */
export function registerLanguage(tag, dict) {
  if (typeof tag !== 'string' || !/^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(tag) || tag.toLowerCase() === DEFAULT_LANG) throw new Error(`i18n: "${tag}" is not a language that can be registered (a BCP 47 tag other than "${DEFAULT_LANG}")`);
  if (!isObj(dict)) throw new Error('i18n: a language is an object of English text → translation');
  const clean = {};
  for (const [k, v] of Object.entries(dict)) if (typeof v === 'string' && v !== '') clean[k] = v;
  CATALOGS.set(tag, clean);
}
export function unregisterLanguage(tag) { return CATALOGS.delete(tag); }
/** The registered languages, `en` first. */
export function languages() { return [DEFAULT_LANG, ...CATALOGS.keys()]; }
/** The registered catalogs as `{ tag: dict }` (what the HTML hands to the browser). */
export function catalogs() { return Object.fromEntries(CATALOGS); }

// ── templates ──────────────────────────────────────────────────────────────
function branches(src) {   // "=0 {none} one {# issue} other {# issues}"
  const out = {};
  let i = 0;
  while (i < src.length) {
    while (i < src.length && /\s/.test(src[i])) i++;
    let key = '';
    while (i < src.length && src[i] !== '{' && !/\s/.test(src[i])) key += src[i++];
    while (i < src.length && /\s/.test(src[i])) i++;
    if (!key || src[i] !== '{') break;
    let depth = 1, j = i + 1;
    while (j < src.length && depth) { if (src[j] === '{') depth++; else if (src[j] === '}') depth--; j++; }
    out[key] = src.slice(i + 1, j - 1);
    i = j;
  }
  return out;
}
function expression(body, params, lang) {
  const m = /^\s*([A-Za-z_]\w*)\s*(?:,\s*plural\s*,([\s\S]*))?$/.exec(body);
  if (!m) return `{${body}}`;
  const v = params[m[1]];
  if (m[2] === undefined) return v == null ? '' : String(v);
  const n = Number(v);
  const br = branches(m[2]);
  let chosen = br[`=${n}`];
  if (chosen === undefined) {
    let cat = 'other';
    try { cat = new Intl.PluralRules(lang).select(n); } catch { /* unknown tag: `other` */ }
    chosen = br[cat] ?? br.other ?? '';
  }
  return format(chosen.replace(/#/g, String(n)), params, lang);
}
/** A template with its parameters filled in, plural forms chosen by the rules of `lang`. */
export function format(template, params = {}, lang = DEFAULT_LANG) {
  const s = String(template ?? '');
  let out = '', i = 0;
  while (i < s.length) {
    if (s[i] !== '{') { out += s[i++]; continue; }
    let depth = 1, j = i + 1;
    while (j < s.length && depth) { if (s[j] === '{') depth++; else if (s[j] === '}') depth--; j++; }
    if (depth) { out += s.slice(i); break; }   // an unclosed brace is text
    out += expression(s.slice(i + 1, j - 1), params, lang);
    i = j;
  }
  return out;
}

/**
 * A sentence UBEL builds from values, as a language object: the English template filled in (always `en`), plus one key per registered
 * language whose catalog has a translation of that template.
 */
export function T(template, params = {}) {
  const o = { [DEFAULT_LANG]: format(template, params, DEFAULT_LANG) };
  for (const [tag, dict] of CATALOGS) if (Object.hasOwn(dict, template)) o[tag] = format(dict[template], params, tag);
  return o;
}

// ── localize: fixed English text → language objects ───────────────────────────
function fill(en) {   // a string, or a language object that may lack some registered languages
  const base = typeof en === 'string' ? en : en.en;
  let o = typeof en === 'string' ? null : en;
  for (const [tag, dict] of CATALOGS) {
    if (o && typeof o[tag] === 'string') continue;
    if (Object.hasOwn(dict, base)) { o = o || { [DEFAULT_LANG]: base }; o = { ...o, [tag]: dict[base] }; }
  }
  return o || en;
}
function deep(v) {
  if (typeof v === 'string') return v === '' ? v : fill(v);
  if (isLangMap(v)) return fill(v);
  if (Array.isArray(v)) return v.map(deep);
  if (isObj(v)) { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = deep(x); return o; }
  return v;
}
const text = (v) => (typeof v === 'string' || isLangMap(v) ? fill(v) : v);

/**
 * The canonical report with every fixed English text that a registered catalog translates turned into a language object: the text of the
 * findings (title, description, remediation and the same keys of their `details`), the executive summary, and the `details` of the inventory
 * and of the scopes. Everything else (ids, severities, names, versions, counts) is data and is never touched. The report is changed in place
 * and returned; with no language registered it is returned as it is.
 */
export function localize(canon) {
  if (!CATALOGS.size || !isObj(canon)) return canon;
  for (const f of canon.findings || []) {
    for (const k of ['title', 'description', 'remediation']) if (f[k] != null) f[k] = text(f[k]);
    if (isObj(f.details)) { f.details = { ...f.details }; for (const k of TEXT_KEYS) if (f.details[k] != null) f.details[k] = text(f.details[k]); }
  }
  if (canon.executive_summary != null) canon.executive_summary = deep(canon.executive_summary);
  for (const c of canon.inventory || []) if (c.details != null) c.details = deep(c.details);
  for (const s of canon.scopes || []) if (s.details != null) s.details = deep(s.details);
  return canon;
}
