'use strict';
// frontmatter.js — the YAML header of a SKILL.md (or of an agent / command definition) and the Markdown body under it.
//
// Reading is lenient and never throws: a header that does not parse is reported by the manifest check, and the text below it is still scanned, because
// a client that reads the file differently would still hand that text to the model.

import { parseYaml } from '../../package/lib/yaml.js';

const isObj = v => v && typeof v === 'object' && !Array.isArray(v);

/**
 * @returns {{present:boolean, closed:boolean, data:object|null, error:string|null, raw:string, body:string, bodyLine:number}}
 *   bodyLine = the 1-based line of the file on which `body` starts, to turn a position in the body into a line of the file.
 */
export function splitFrontmatter(text) {
  const src = String(text ?? '').replace(/^﻿/, '');
  const m = /^---[ \t]*\r?\n/.exec(src);
  if (!m) return { present: false, closed: false, data: null, error: null, raw: '', body: src, bodyLine: 1 };
  const rest = src.slice(m[0].length);
  const end = /^(?:---|\.\.\.)[ \t]*\r?$/m.exec(rest);
  if (!end) return { present: true, closed: false, data: null, error: 'the frontmatter is not closed with a line of ---', raw: rest, body: '', bodyLine: 1 };
  const raw = rest.slice(0, end.index);
  const body = rest.slice(end.index + end[0].length).replace(/^\r?\n/, '');
  const bodyLine = 1 + (src.slice(0, m[0].length + end.index + end[0].length).match(/\n/g) || []).length + 1;
  let data = null, error = null;
  try { data = parseYaml(raw); } catch (e) { error = String(e.message || e); }
  if (data === null && !error && raw.trim()) error = 'the frontmatter is not a YAML mapping';
  if (data !== null && !isObj(data)) { error = 'the frontmatter is not a YAML mapping'; data = null; }
  if (data === null && error) data = looseKeys(raw);            // what a lenient reader would still see: top-level `key: value` lines
  return { present: true, closed: true, data: data ?? {}, error, raw, body, bodyLine };
}

function looseKeys(raw) {
  const out = {};
  for (const line of raw.split(/\r?\n/)) {
    const m = /^([A-Za-z][\w-]*)\s*:\s*(.*)$/.exec(line);
    if (m && !(m[1] in out)) out[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
  return out;
}

/** A tool list as a header writes it: a YAML list, or one string separated by commas or spaces (commas inside parentheses stay). */
export function toolList(v) {
  if (v == null) return [];
  if (Array.isArray(v)) return v.flatMap(x => toolList(x));
  if (typeof v !== 'string') return [];
  const out = [];
  let depth = 0, cur = '';
  for (const ch of v) {
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (depth === 0 && (ch === ',' || /\s/.test(ch))) { if (cur.trim()) out.push(cur.trim()); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** A header key under any of its spellings (allowed-tools / allowed_tools / allowedTools). */
export function field(data, ...names) {
  if (!isObj(data)) return undefined;
  const norm = s => String(s).toLowerCase().replace(/[-_]/g, '');
  const want = new Set(names.map(norm));
  for (const k of Object.keys(data)) if (want.has(norm(k))) return data[k];
  return undefined;
}
