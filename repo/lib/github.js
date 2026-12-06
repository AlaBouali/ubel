'use strict';
// github.js — a read-only GitHub REST client (GET only) on node:https. Used only when --github-token is given.
//
//   * the token is sent only to the API host it was given for, never on a redirect to another origin, and is never logged;
//   * every call is a GET: nothing in the repository, its settings or the account is changed;
//   * an HTTP error is returned as a result ({ status, message }), a network failure throws GitHubError — the caller turns
//     either into "not assessed", never into a pass.

import https from 'node:https';
import http from 'node:http';

export class GitHubError extends Error {}

const API_VERSION = '2022-11-28';

/** "https://github.com" → the REST base; a GitHub Enterprise Server host needs /api/v3. */
export function apiBaseFor(host, explicit) {
  if (explicit) return String(explicit).replace(/\/+$/, '');
  if (!host || host === 'github.com' || host === 'www.github.com') return 'https://api.github.com';
  return null;   // GHES / GHE.com: the caller must pass --api-url
}

/** A base URL the token may be sent to: https, or http only for a loopback host (tests, local mirrors). */
export function checkApiBase(base) {
  let u; try { u = new URL(base); } catch { return `not a URL: ${base}`; }
  if (u.protocol === 'https:') return null;
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]', '::1'].includes(u.hostname)) return null;
  return 'the GitHub API URL must be https:// (http:// is only accepted for localhost)';
}

export class GitHubClient {
  constructor({ token, apiBase, timeoutMs = 30000, userAgent = 'ubel-repo' }) {
    this.token = token; this.base = apiBase.replace(/\/+$/, ''); this.timeoutMs = timeoutMs; this.userAgent = userAgent;
    this.origin = new URL(this.base).origin;
    const lib = this.base.startsWith('http:') ? http : https;
    this.lib = lib;
    this.agent = new lib.Agent({ keepAlive: true, maxSockets: 4 });
    this.calls = 0;
    this.rate = null;
  }

  close() { try { this.agent.destroy(); } catch { /* best effort */ } }

  /** GET `pathname` (starting with "/") with optional query. Resolves { status, body, headers, message }; throws GitHubError on a network failure. */
  get(pathname, query, redirects = 0) {
    return this._get(pathname.startsWith('http') ? pathname : `${this.base}${pathname}`, query, redirects);
  }

  _get(urlStr, query, redirects) {
    return new Promise((resolve, reject) => {
      const u = new URL(urlStr);
      if (query) for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v));
      if (u.origin !== this.origin) return reject(new GitHubError(`refusing to send the token to ${u.origin}`));
      this.calls++;
      const req = this.lib.request(u, {
        method: 'GET', agent: this.agent, timeout: this.timeoutMs,
        headers: { accept: 'application/vnd.github+json', authorization: `Bearer ${this.token}`, 'x-github-api-version': API_VERSION, 'user-agent': this.userAgent },
      }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const h = res.headers;
          if (h['x-ratelimit-remaining'] !== undefined) this.rate = { remaining: Number(h['x-ratelimit-remaining']), reset: Number(h['x-ratelimit-reset']) || null };
          if ([301, 302, 307, 308].includes(res.statusCode) && h.location && redirects < 3) {
            return resolve(this._get(new URL(h.location, u).toString(), undefined, redirects + 1).then((r) => r, reject));
          }
          const text = Buffer.concat(chunks).toString('utf8');
          let body = null; try { body = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
          const rateLimited = (res.statusCode === 429 || res.statusCode === 403) && (h['x-ratelimit-remaining'] === '0' || h['retry-after']);
          const message = res.statusCode >= 400
            ? (rateLimited ? 'GitHub API rate limit reached' : (body && body.message) || `HTTP ${res.statusCode}`)
            : null;
          resolve({ status: res.statusCode, body, headers: h, message, rateLimited: !!rateLimited });
        });
      });
      req.on('timeout', () => req.destroy(new Error(`timed out after ${this.timeoutMs} ms`)));
      req.on('error', (e) => reject(new GitHubError(e.message)));
      req.end();
    });
  }

  /** Follows Link: rel="next" (same origin only) up to `maxPages` pages; resolves the concatenated array, or the failing result. */
  async getAll(pathname, query = {}, maxPages = 5) {
    const items = [];
    let res = await this.get(pathname, { per_page: 100, ...query });
    for (let page = 1; ; page++) {
      if (res.status !== 200) return { status: res.status, message: res.message, body: null, items: null };
      const arrOrWrapped = Array.isArray(res.body) ? res.body : null;
      if (!arrOrWrapped) return { status: 200, body: res.body, items: null };
      items.push(...arrOrWrapped);
      const next = /<([^>]+)>;\s*rel="next"/.exec(String(res.headers.link || ''));
      if (!next || page >= maxPages) return { status: 200, items, truncated: !!next, body: null };
      res = await this.get(next[1]);
    }
  }
}

/**
 * True when GitHub refused the call because the repository's PLAN does not offer the feature ("Upgrade to GitHub Pro or make this
 * repository public to enable this feature", "... GitHub Team ...", "Advanced Security must be enabled ..."), as opposed to a token that
 * lacks a permission or a rate limit. Nothing is wrong with the token then and nothing can be assessed: the feature does not exist here.
 */
export function planLimited(res) {
  if (!res || (res.status !== 403 && res.status !== 404 && res.status !== 422)) return false;
  if (res.rateLimited) return false;
  return /upgrade to github|make this repository public|available (?:for|on|to|with) [^.]*(?:plan|public repositor|github (?:team|pro|enterprise))|requires? (?:github )?(?:advanced security|code security|secret protection)|(?:advanced|code) security (?:must be|is not) enabled|not available for (?:private|user-owned)/i.test(String(res.message || ''));
}

/** One readable reason for a failed call, for a "not assessed" line. */
export function describe(res, what) {
  if (!res) return `${what}: no answer`;
  if (res.status === 401) return `${what}: the token was rejected (HTTP 401)`;
  if (res.status === 403) return `${what}: ${res.message || 'forbidden'} (HTTP 403 — the token lacks the permission, or the API rate limit was reached)`;
  if (res.status === 404) return `${what}: not found or not visible to this token (HTTP 404)`;
  return `${what}: ${res.message || 'HTTP ' + res.status}`;
}
