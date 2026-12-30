// osv_net.js — requests to OSV go over IPv4 only.
//
// Google, which hosts api.osv.dev, answers 403 over IPv6 to some hosts while the same request over IPv4 succeeds.
// family: 4 makes Node resolve and connect to IPv4 addresses only, with no IPv6 fallback.

function osvHostname() {
  try { return new URL(process.env.UBEL_OSV_ENDPOINT || 'https://api.osv.dev').hostname; } catch { return ''; }
}

/** http(s).request options → the same options, pinned to IPv4 when they are for the OSV host. */
export function forceIpv4ForOsv(options) {
  const host = String(options.hostname ?? options.host ?? '').replace(/^([^:]+):\d+$/, '$1').toLowerCase();
  return host && host === osvHostname() ? { ...options, family: 4 } : options;
}
