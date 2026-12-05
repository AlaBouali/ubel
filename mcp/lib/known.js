'use strict';
// known.js — look-alike detection for the packages a launcher fetches (npx / uvx / pipx run …).
//
// A launcher runs whatever the registry serves under the name it was given, with the client's privileges, so a name that is one keystroke away from a
// popular MCP server is a classic way to get code onto a developer's machine. This is a SMALL, CURATED list of widely used server packages, not a
// registry: a name that equals one of them is never reported (it is the real one, or at least it is not a look-alike of it), and a name that is not
// near any of them is not vouched for either. The check is offline.

const NPM = [
  '@modelcontextprotocol/server-filesystem', '@modelcontextprotocol/server-github', '@modelcontextprotocol/server-memory', '@modelcontextprotocol/server-everything',
  '@modelcontextprotocol/server-sequential-thinking', '@modelcontextprotocol/server-puppeteer', '@modelcontextprotocol/server-brave-search', '@modelcontextprotocol/server-postgres',
  '@modelcontextprotocol/server-slack', '@modelcontextprotocol/server-gdrive', '@modelcontextprotocol/server-google-maps', '@modelcontextprotocol/server-redis',
  '@modelcontextprotocol/inspector', '@playwright/mcp', '@upstash/context7-mcp', 'mcp-remote', 'firecrawl-mcp', '@notionhq/notion-mcp-server', 'figma-developer-mcp',
  'chrome-devtools-mcp', '@sentry/mcp-server', 'tavily-mcp', 'exa-mcp-server', '@supabase/mcp-server-supabase',
];
const PYPI = ['mcp', 'fastmcp', 'mcp-proxy', 'mcp-server-git', 'mcp-server-fetch', 'mcp-server-time', 'mcp-server-sqlite', 'markitdown-mcp'];

export const KNOWN_PACKAGES = { npm: new Set(NPM), pypi: new Set(PYPI) };

const norm = (eco, n) => { const s = String(n || '').toLowerCase(); return eco === 'pypi' ? s.replace(/[-_.]+/g, '-') : s; };

/** Damerau–Levenshtein (optimal string alignment) distance, bounded: returns max + 1 as soon as the distance is certainly larger. */
export function editDistance(a, b, max = 2) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const prev2 = new Array(b.length + 1).fill(0);
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur[j] = v; if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    for (let j = 0; j <= b.length; j++) { prev2[j] = prev[j]; prev[j] = cur[j]; }
  }
  return prev[b.length];
}

/**
 * Is `name` a look-alike of a well-known server package?
 * @returns {{of:string, how:'typo'|'scope', distance:number}|null}
 */
export function lookalikeOf(ecosystem, name) {
  const eco = ecosystem === 'pypi' ? 'pypi' : 'npm';
  const known = KNOWN_PACKAGES[eco];
  const n = norm(eco, name);
  if (!n || known.has(n)) return null;
  const tail = x => x.replace(/^@[^/]+\//, '');
  let best = null;
  for (const k of known) {
    const kk = norm(eco, k);
    if (kk === n) return null;
    // names this short are one letter from many unrelated packages: only longer ones are compared
    if (kk.length >= 8 && n.length >= 8) {
      const d = editDistance(n, kk, 2);
      if (d >= 1 && d <= 2 && (!best || d < best.distance)) best = { of: k, how: 'typo', distance: d };
    }
    // the same package name under another scope ("@modelcontext/server-filesystem" next to "@modelcontextprotocol/server-filesystem")
    if (eco === 'npm' && !best && tail(n) === tail(kk) && tail(kk).length >= 8 && (k.startsWith('@') ? !n.startsWith(`${k.split('/')[0]}/`) : n.startsWith('@'))) best = { of: k, how: 'scope', distance: 0 };
  }
  return best;
}
