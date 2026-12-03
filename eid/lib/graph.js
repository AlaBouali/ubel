'use strict';
// graph.js — a minimal, read-only Microsoft Graph client (GET only; there is no method that can write).
//
// * follows @odata.nextLink, but only while it stays on the Graph host, so the bearer token can never be sent elsewhere
// * retries throttling (429) and transient 5xx responses, honouring Retry-After
// * turns HTTP failures into GraphError with the Graph error code, so a refused read becomes "not assessed" with a reason

class GraphError extends Error {
  constructor(message, { status = 0, code = '', path = '' } = {}) { super(message); this.status = status; this.code = code; this.path = path; }
}

class GraphClient {
  /**
   * @param {object} o
   * @param {string} o.baseUrl  e.g. https://graph.microsoft.com
   * @param {string} o.token
   * @param {number} [o.timeoutMs]
   * @param {number} [o.maxRetries]
   * @param {Function} [o.fetchImpl] @param {Function} [o.sleep]
   */
  constructor(o) {
    this.base = new URL(o.baseUrl);
    this.token = o.token;
    this.timeoutMs = o.timeoutMs || 60000;
    this.maxRetries = o.maxRetries ?? 5;
    this.fetch = o.fetchImpl || fetch;
    this.sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.requests = 0;
    this.throttled = 0;
  }

  _url(pathOrUrl, query) {
    const u = new URL(pathOrUrl, this.base);
    if (u.origin !== this.base.origin) throw new GraphError(`refusing to send the access token to ${u.origin}`, { path: pathOrUrl });
    for (const [k, v] of Object.entries(query || {})) if (v !== undefined && v !== null && v !== '') u.searchParams.set(k, v);
    return u;
  }

  /** GET one resource or one page. */
  async get(pathOrUrl, { query, headers } = {}) {
    const url = this._url(pathOrUrl, query);
    for (let attempt = 0; ; attempt++) {
      this.requests++;
      let res;
      try {
        res = await this.fetch(url, { method: 'GET', headers: { Authorization: `Bearer ${this.token}`, Accept: 'application/json', ...(headers || {}) }, signal: AbortSignal.timeout(this.timeoutMs) });
      } catch (e) {
        if (attempt < this.maxRetries) { await this.sleep(Math.min(1000 * 2 ** attempt, 15000)); continue; }
        throw new GraphError(`${url.pathname}: ${e.cause && e.cause.code ? e.cause.code : e.message}`, { path: url.pathname });
      }
      if ((res.status === 429 || res.status === 503 || res.status === 504 || res.status === 502) && attempt < this.maxRetries) {
        if (res.status === 429) this.throttled++;
        const ra = Number(res.headers.get('retry-after'));
        await this.sleep(Math.min(Number.isFinite(ra) && ra > 0 ? ra * 1000 : 1000 * 2 ** attempt, 60000));
        continue;
      }
      if (!res.ok) {
        let code = '', msg = '';
        try { const j = await res.json(); code = (j.error && j.error.code) || ''; msg = (j.error && j.error.message) || ''; } catch { /* not JSON */ }
        throw new GraphError(`GET ${url.pathname} → HTTP ${res.status}${code ? ` ${code}` : ''}${msg ? `: ${msg.split('\n')[0].slice(0, 200)}` : ''}`, { status: res.status, code, path: url.pathname });
      }
      return res.json();
    }
  }

  /** All pages of a collection. Returns { items, truncated }. */
  async list(path, { query, headers, maxItems = 200000 } = {}) {
    const items = [];
    let next = this._url(path, query).toString();
    let truncated = false;
    while (next) {
      const page = await this.get(next, { headers });
      if (Array.isArray(page.value)) items.push(...page.value); else if (page && !('value' in page)) items.push(page);
      if (items.length >= maxItems) { truncated = !!page['@odata.nextLink']; items.length = Math.min(items.length, maxItems); break; }
      next = page['@odata.nextLink'] || null;
    }
    return { items, truncated };
  }
}

export { GraphClient, GraphError };
