'use strict';
// easm/easm.js — ubel-easm
//
// One flow, in order:
//   1. Take one or more root domain names (as arguments and/or from
//      --domains-file, alias --targets-file) and discover every subdomain
//      of each via Certificate Transparency logs (crt.sh) — exactly
//      ./domain.js's own step 1-2, see ./lib/crtsh.js — merged into one
//      hostname list.
//   2. Resolve every discovered (+ --include) hostname to its IP address
//      and collapse the result onto the set of DISTINCT IPs behind the
//      domain. Several subdomains commonly share one origin IP (or one
//      shared/CDN edge IP — see the warning in HELP below), and there is
//      no reason to port-scan the same IP twice just because two
//      hostnames happen to point at it.
//   3. Connect-scan every port in range on EACH of those distinct IPs and,
//      of the ports that accept a connection, keep only the ones that
//      answer HTTP(S) — ./lib/portscan.js's scanPorts() / probeHttpPorts(),
//      via ./lib/ip_scan.js, the same code ./host.js uses, run once
//      per discovered IP (ubel-host now does the same for the hosts it is given —
//      both call ./lib/ip_scan.js).
//   4. Fingerprint every "ip:port" target discovered across every scanned
//      IP AND the discovered subdomains themselves (see "Subdomain
//      targets" below) in ONE combined pass, look up its technologies against
//      OSV/NVD/wpvulnerability.net, and run the same secrets crawl +
//      misconfiguration checks ubel-url, ubel-domain and ubel-host all
//      already share.
//   5. Generate the report.
//
// Subdomain targets: an "ip:port" request can never see a name-based
// virtual host — the web server picks the site from the Host header (and,
// over TLS, from SNI), and a bare IP supplies neither, so it lands on
// whatever the server's default site is. The sites people actually visit
// live at https://app.example.com, not https://203.0.113.7. So, on top of
// the IP targets, every subdomain that resolved to a scanned IP is also
// handed to scanTargets() BY NAME — exactly what ./domain.js does — but only
// for ports this module's own port scan already found speaking HTTP(S) on
// that hostname's IP (see buildTargets()), never blind. Controlled by
// --subdomain-ports (none | default | all).
//
// Steps 4-5 are not reimplemented here, same as ./domain.js and ./host.js:
// they delegate to the exact same scanTargets() pipeline (./lib/scan.js),
// which is what makes step 4 "collective" — every IP's HTTP(S)-speaking
// ports are merged into ONE target list before a single scanTargets() call,
// so a component seen on five different IPs behind this domain is still
// one inventory item and one set of OSV/NVD/wpvulnerability.net lookups,
// not five — same dedup-by-name+version guarantee ubel-domain gets across
// subdomains, just extended across this module's own discovered IPs.
//
// What this module adds ahead of that shared pipeline is genuinely new,
// not a recombination of ./domain.js's or ./host.js's own steps: neither
// of them resolves a discovered hostname to an IP and port-scans it.
// ubel-domain only ever sends default-port HTTP(S) fingerprint requests to
// the hostnames it discovers; ubel-host only ever port-scans the single
// host it's given directly, never something it resolved itself from a
// wider discovery step. This is the first EASM entry point to do both:
// discover *and* port-scan, across potentially many IPs in one run.

import fs from 'fs';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';
import { scanTargets } from './lib/scan.js';
import { buildReportPayload, USAGE_NOTICE } from './lib/html_report.js';
import { loadTargetsFileOrExit } from './lib/targets_file.js';
import { splitDomains, firstInvalidDomain, describeDomains, discoverFromCrtSh } from './lib/domain_input.js';
import {
  IPV4_RE,
  SUBDOMAIN_PORT_MODES,
  resolveHostsToIps,
  scanIps,
  buildTargets,
  printIpGrouping,
  buildHostsMeta,
} from './lib/ip_scan.js';
import {
  VALID_SEVERITIES,
  parseFailOn,
  filterByMinSeverity,
  failOnExitCode,
  parseEpssThresholdArg,
  DEFAULT_EPSS_THRESHOLD,
  writeEasmReports,
  printScanSummary,
  collectScanMetadata,
} from './lib/report_output.js';
import { targetsSubject } from '../sca/report_naming.js';
import { startScan } from '../integrations/minerva/session.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TOOL_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8')).version;

const BANNER = `╔══════════════════════════════════════════════════════════════════════════╗
║  AUTHORIZED USE ONLY.                                                    ║
║  This discovers subdomains of the domain you give it, resolves EVERY     ║
║  one of them to an IP address, then connects to every port in range on   ║
║  EVERY distinct IP found and sends a live HTTP(S) request to each one    ║
║  that accepts a connection — the combined risk of ubel-domain's          ║
║  unbounded discovery AND ubel-host's full port sweep, run automatically  ║
║  across as many IPs as the domain's subdomains happen to resolve to.     ║
║  It then ALSO sends live requests to each discovered subdomain BY NAME,  ║
║  on every web port found on the IP that subdomain resolves to (see       ║
║  --subdomain-ports).                                                     ║
║  A domain's DNS records can point at infrastructure you do not           ║
║  exclusively control (shared hosting, a CDN/edge IP) — see the "Shared   ║
║  IPs" note in --help before running this unattended. Only run it         ║
║  against a domain you own or have explicit, documented authorization to  ║
║  test. See ./README.md.                                                  ║
╚══════════════════════════════════════════════════════════════════════════╝`;

const HELP = `
ubel-easm — EASM: crt.sh discovery + per-IP port scan + fingerprinting + vuln lookup

${BANNER}

Usage:
  ubel-easm <domain> [<domain2> ...] [options]
  ubel-easm --domains-file <path> [options]

  <domain> is a bare registrable domain ("example.com"). Subdomains of it
  are discovered from Certificate Transparency logs via crt.sh (same
  discovery ubel-domain uses), each discovered hostname is resolved to its
  IP address, and every DISTINCT IP found is then port-scanned the way
  ubel-host port-scans a host — one connect-scan across the whole
  range, then an HTTP(S) liveness probe of whatever accepted a connection.
  Every IP's HTTP(S)-speaking ports are merged into one target list and
  fingerprinted, looked up, and reported together in a single run — not one
  report per IP.

  The subdomains are scanned too, by NAME, not just the IPs behind them: a
  request to a bare IP carries no Host header or TLS SNI, so it only ever
  reaches the server's default site and misses every name-based virtual
  host. Each subdomain that resolved to a scanned IP is fingerprinted at
  its own URL (https://sub.example.com, falling back to http://) whenever
  that IP answered HTTP(S) on port 443 or 80 — the same per-host scan
  ubel-domain does, but only where the port scan found something listening.
  See --subdomain-ports.

  Several domains (as arguments, in --domains-file, or both) are each
  discovered on crt.sh in turn; every subdomain found is resolved, and the
  distinct IPs across ALL of them are port-scanned once and reported
  together in one run — not one report per domain.

  This is the most invasive EASM entry point UBEL ships: think of it as
  "run ubel-domain's discovery, then run ubel-host's full port sweep against
  every IP that discovery turns up, and report on all of it together."
  Discovery is passive (CT logs only) — no DNS brute-forcing, no wordlists —
  but the port scan that follows it is not: it is a live 1-30000 connect
  scan against every IP found, same as ubel-host.

Shared IPs — read before running unattended:
  Several subdomains of a domain frequently resolve to the SAME IP —
  sometimes because they're genuinely served by the domain owner's own
  single origin server, and sometimes because they sit behind a CDN, a
  load balancer, or shared hosting whose IP is NOT exclusively the domain
  owner's infrastructure. This module only de-duplicates identical IPs so
  it doesn't port-scan the same address twice; it has no way to tell "my
  dedicated server" apart from "a shared edge IP thousands of other sites
  also resolve to." Owning a domain does not by itself authorize a full
  port sweep of every IP that domain's DNS happens to point at. Review the
  IP list with --list-only first, and use --exclude / --exclude-ip to drop
  any host or IP you don't have standalone authorization to port-scan.

Options:
  --domains-file <path>     Read domains from a file: one per line (several
                             per line may be space- or comma-separated);
                             blank lines and lines starting with "#" are
                             ignored. Combines with any domains given as
                             arguments. Alias: --targets-file.
  --include <host>          Additionally resolve+scan this hostname, even
                             if crt.sh didn't return it. Repeatable.
  --exclude <host>          Never resolve this hostname, even if
                             discovered. Repeatable. Matches the exact
                             hostname, applied before resolution.
  --exclude-ip <ip>         Never port-scan this IP, even if a resolved
                             hostname points at it. Repeatable. Use this for
                             a shared/CDN IP you've identified via
                             --list-only that you don't want swept — see
                             "Shared IPs" above.
  --list-only                Discover subdomains, resolve them, group them
                              by distinct IP, and print that grouping, then
                              exit — before a single port is probed and
                              before any report is written. No requests are
                              sent to any of the discovered IPs. Review this
                              output (and re-run with --exclude/--exclude-ip
                              as needed) before ever dropping this flag.
  --allow-private            Disable the private/self-IP safety guard.
                              Only ever use this for lab/localhost IPs you
                              own.
  --ports <from-to>          Port range to scan on each IP, inclusive
                              (default: 1-30000) — same meaning as
                              ubel-host's own --ports, applied once per IP.
  --port-concurrency <n>     TCP connect attempts in parallel, per IP
                              (default: 500).
  --port-timeout <ms>        Per-port connect timeout in milliseconds
                              (default: 1500).
  --http-concurrency <n>     Open ports probed for HTTP(S) in parallel, per
                              IP (default: 20).
  --http-timeout <ms>        Per-port HTTP(S) liveness-probe timeout in
                              milliseconds (default: 5000).
  --subdomain-ports <mode>   Which URLs to fingerprint for each discovered
                              subdomain, in addition to the IP:port targets:
                                none     - IP:port targets only (the old
                                           behavior; subdomains are used to
                                           find IPs and then not scanned).
                                default  - the subdomain's own URL on the
                                           default web port (443, else 80),
                                           if its IP answered there.
                                           (default)
                                all      - as "default", plus
                                           subdomain:port for EVERY other
                                           HTTP(S) port found on its IP.
                                           Multiplies the target count by
                                           (subdomains per IP) x (web ports
                                           per IP) — on a shared IP with
                                           many subdomains and several web
                                           ports that gets large fast.
                              Each subdomain scan resolves DNS itself, so on a
                              name with several A records it may reach a
                              different IP than the one that was port-scanned.
  --ip-concurrency <n>       Distinct IPs port-scanned in parallel (default:
                              2). Kept low by default: each IP's own port
                              scan already opens up to --port-concurrency
                              TCP connections at once, so scanning several
                              IPs at the same time multiplies that load —
                              raise this only if you know the network (and
                              every target IP) can take it.
  --concurrency <n>          HTTP(S)-speaking targets fingerprinted in
                              parallel, across ALL IPs combined (default:
                              4) — same meaning as ubel-url/ubel-domain/
                              ubel-host's own --concurrency; the CVE-lookup
                              stage, unlike --ip-concurrency/--port-
                              concurrency/--http-concurrency above which are
                              all discovery-stage knobs.
  --working-dir <path>       Directory reports are written under (default: cwd).
  --min-severity <sev>       Only report vulnerabilities at or above this
                              severity in the Vulnerabilities tab (default:
                              unknown, i.e. everything). Component inventory
                              and per-component vulnerability counts always
                              reflect the full, unfiltered scan regardless
                              of this flag. One of: critical|high|medium|low|unknown
  --fail-on <sev|none|N:sev>
                              Non-zero exit if a vulnerability or web
                              misconfiguration at or above <sev> exists
                              (default: critical). Infections
                              always count regardless of threshold. "none"
                              always exits 0. "N:sev" fails only once MORE
                              than N matches exist, e.g. "5:high".
  --block-kev [true|false]
                              Exit 2 if any vulnerability is in the CISA Known
                              Exploited Vulnerabilities catalog, whatever its
                              severity (default: true; a bare flag means true).
  --epss-threshold <value>
                              Exit 2 if any vulnerability's FIRST EPSS score is at
                              or above <value>: a fraction (0.1), a percentage
                              (10%) or "none" (default: 0.1). KEV/EPSS data is
                              best-effort: if either feed is unreachable the scan
                              still completes, the report says so, and that rule
                              is not enforced. "--fail-on none" disables both.
  --no-secrets                Skip the client-side JavaScript secrets crawl
                              (see ubel-url --help for what this covers).
  --cookie <value>           Send this Cookie header on every
                              fingerprinting request, e.g. --cookie
                              "session=abc123". Useful for fingerprinting
                              behind a login. Sent only on the
                              fingerprinting requests (initial probe +
                              directory-list checks) for each IP:port and
                              subdomain target - the port scan, the secrets
                              crawl and the misconfiguration probes stay
                              unauthenticated, since some of those checks
                              (CORS, TRACE) rely on a credential-free
                              baseline response.
  --header <"Name: Value">   Send an additional custom header on every
                              fingerprinting request. Repeatable, e.g.
                              --header "X-Api-Key: xyz" --header
                              "Accept-Language: en". Same scope as --cookie
                              above; a header here can override the default
                              User-Agent or a Cookie set via --cookie.
  --verbose                   Print per-hostname/per-IP/per-port progress.
  --quiet                     Suppress the console summary (reports still write).
  --help, -h                  Show this help.

Asset commands (run instead of a scan):
  ubel-easm asset-id [folder] [--json]    Print this folder's asset id
  ubel-easm set-asset-id <id> [folder]    Link this folder to an existing asset id
  ubel-easm version [--json]              Print the UBEL version

Asset option (any command; the id is 32 hex characters):
  --asset-id <id>                         Use this asset id for this run: it is written into the
                                          reports and the history zip; nothing is saved to disk

Every run writes a timestamped <ts>.easm.zip bundle (report.easm.json +
report.easm.html inside) under $HOME/.ubel/history/<asset_id>/, plus
fixed, unzipped "latest" copies at .ubel/reports/latest.easm.json and
latest.easm.html — kept separate from ubel-url's, ubel-domain's, and ubel-host's own
reports so none of the four ever overwrites another's latest pointer. Both
include a plain-language Executive Summary for non-technical readers (the
tab after Dashboard in the HTML).

Discovered hosts are DNS-resolved before any port is touched. Certificate
Transparency is append-only history, so a crt.sh result routinely includes
hostnames that were decommissioned years ago; those simply never resolve to
an IP and are listed as "dead" — same handling ubel-domain gives them —
and contribute no IP to port-scan.

Safety guard: by default, a resolved IP that is private/RFC1918 or is this
scanning host's own public IP is refused outright, before a single port is
probed on it — same guard ubel-host applies to every IP its own hosts resolve to,
applied here to every IP this module resolves for itself.
--allow-private disables it — only for an IP you actually own, e.g. a local
dev/staging box. This guard does NOT and cannot detect the separate "shared/
CDN IP" risk described above — that one has no automatic detection and is
on you to review via --list-only.

Data sources (overridable for self-hosted/air-gapped mirrors):
  UBEL_CRTSH_ENDPOINT           default https://crt.sh
  UBEL_OSV_ENDPOINT             default https://api.osv.dev
  UBEL_NVD_ENDPOINT             default https://services.nvd.nist.gov/rest/json/cves/2.0
  UBEL_WPVULNERABILITY_ENDPOINT default https://www.wpvulnerability.net
NVD's unauthenticated rate limit (~5 req/30s) is respected internally. A
domain with many subdomains resolving to many distinct IPs, each with a wide
port range, can take a long while — narrow --ports or raise --ip-concurrency
only once you've reviewed the --list-only output and know what you're
authorizing.
`;

// IPV4_RE (from ./lib/ip_scan.js) validates --exclude-ip values up front
// rather than letting a typo silently never match anything.

function parseArgs(argv) {
  const args = {
    domains: [],
    include: [],
    exclude: [],
    excludeIp: [],
    listOnly: false,
    allowPrivate: false,
    portFrom: 1,
    portTo: 30000,
    portConcurrency: 500,
    portTimeout: 1500,
    httpConcurrency: 20,
    httpTimeout: 5000,
    ipConcurrency: 2,
    subdomainPorts: 'default',
    concurrency: 4,
    minSeverity: 'unknown',
    failOn: 'critical',
    blockKev: true,
    epssThreshold: DEFAULT_EPSS_THRESHOLD,
    scanSecrets: true,
    cookie: null,
    headers: {},
    verbose: false,
    quiet: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') {
      console.log(HELP);
      process.exit(0);
    } else if (a === '--domains-file' || a === '--targets-file') {
      const file = argv[++i];
      if (!file) { console.error(`${a} requires a path\n`); console.log(HELP); process.exit(2); }
      for (const line of loadTargetsFileOrExit(file, a)) args.domains.push(...splitDomains(line));
    } else if (a === '--include') {
      const host = argv[++i];
      if (!host) { console.error('--include requires a hostname\n'); process.exit(2); }
      args.include.push(host.trim().toLowerCase());
    } else if (a === '--exclude') {
      const host = argv[++i];
      if (!host) { console.error('--exclude requires a hostname\n'); process.exit(2); }
      args.exclude.push(host.trim().toLowerCase());
    } else if (a === '--exclude-ip') {
      const ip = argv[++i];
      if (!ip) { console.error('--exclude-ip requires an IPv4 address\n'); process.exit(2); }
      args.excludeIp.push(ip.trim());
    } else if (a === '--list-only') args.listOnly = true;
    else if (a === '--allow-private') args.allowPrivate = true;
    else if (a === '--ports') {
      const raw = argv[++i];
      const m = raw && raw.match(/^(\d+)-(\d+)$/);
      if (!m) { console.error(`--ports requires "<from>-<to>", got ${JSON.stringify(raw)}\n`); process.exit(2); }
      args.portFrom = parseInt(m[1], 10);
      args.portTo = parseInt(m[2], 10);
    } else if (a === '--port-concurrency') args.portConcurrency = parseInt(argv[++i], 10);
    else if (a === '--port-timeout') args.portTimeout = parseInt(argv[++i], 10);
    else if (a === '--http-concurrency') args.httpConcurrency = parseInt(argv[++i], 10);
    else if (a === '--http-timeout') args.httpTimeout = parseInt(argv[++i], 10);
    else if (a === '--ip-concurrency') args.ipConcurrency = parseInt(argv[++i], 10);
    else if (a === '--subdomain-ports') args.subdomainPorts = argv[++i];
    else if (a === '--concurrency') args.concurrency = parseInt(argv[++i], 10);
    else if (a === '--working-dir') args.workingDir = argv[++i];
    else if (a === '--min-severity') args.minSeverity = argv[++i];
    else if (a === '--fail-on') args.failOn = argv[++i];
    else if (a === '--block-kev') {
      const next = argv[i + 1];
      if (next !== undefined && /^(true|false)$/i.test(next)) { args.blockKev = next.toLowerCase() === 'true'; i++; }
      else args.blockKev = true;
    } else if (a === '--epss-threshold') {
      const v = parseEpssThresholdArg(String(argv[++i] ?? '').toLowerCase());
      if (v === undefined) {
        console.error('--epss-threshold must be a fraction in (0, 1] (e.g. 0.1), a percentage (e.g. 10%), or "none"');
        process.exit(2);
      }
      args.epssThreshold = v;
    }
    else if (a === '--no-secrets') args.scanSecrets = false;
    else if (a === '--cookie') {
      const val = argv[++i];
      if (!val) { console.error('--cookie requires a value\n'); console.log(HELP); process.exit(2); }
      args.cookie = val;
    } else if (a === '--header') {
      const val = argv[++i];
      if (!val) { console.error('--header requires "Name: Value"\n'); console.log(HELP); process.exit(2); }
      const idx = val.indexOf(':');
      if (idx === -1) {
        console.error(`--header must be "Name: Value" (got ${JSON.stringify(val)})\n`);
        process.exit(2);
      }
      const name = val.slice(0, idx).trim();
      const value = val.slice(idx + 1).trim();
      if (!name) { console.error(`--header must be "Name: Value" (got ${JSON.stringify(val)})\n`); process.exit(2); }
      args.headers[name] = value;
    }
    else if (a === '--verbose') args.verbose = true;
    else if (a === '--quiet') args.quiet = true;
    else if (a.startsWith('--')) {
      console.error(`Unknown argument: ${a}\n`);
      console.log(HELP);
      process.exit(2);
    } else {
      // Any number of domains, space- and/or comma-separated.
      args.domains.push(...splitDomains(a));
    }
  }

  if (!args.domains.length) {
    console.error('No domain given — pass at least one domain (or --domains-file), e.g. "ubel-easm example.com".\n');
    console.log(HELP);
    process.exit(2);
  }

  // Same domain given twice (or via both argv and --domains-file) is one domain.
  args.domains = [...new Set(args.domains)];

  const bad = firstInvalidDomain(args.domains);
  if (bad) {
    console.error(
      `"${bad}" doesn't look like a bare domain name.\n` +
      `Pass just the registrable domain — "example.com", not a URL, a "host:port"\n` +
      `pair, or a wildcard.\n`
    );
    process.exit(2);
  }

  for (const ip of args.excludeIp) {
    if (!IPV4_RE.test(ip)) {
      console.error(`--exclude-ip expects an IPv4 address, got "${ip}"`);
      process.exit(2);
    }
  }

  if (
    !Number.isInteger(args.portFrom) || !Number.isInteger(args.portTo) ||
    args.portFrom < 1 || args.portTo > 65535 || args.portFrom > args.portTo
  ) {
    console.error(`--ports must be "<from>-<to>" with 1 <= from <= to <= 65535 (got ${args.portFrom}-${args.portTo})`);
    process.exit(2);
  }

  for (const [flag, value] of [
    ['--port-concurrency', args.portConcurrency],
    ['--port-timeout', args.portTimeout],
    ['--http-concurrency', args.httpConcurrency],
    ['--http-timeout', args.httpTimeout],
    ['--ip-concurrency', args.ipConcurrency],
  ]) {
    if (!Number.isInteger(value) || value < 1) {
      console.error(`${flag} must be a positive integer`);
      process.exit(2);
    }
  }

  if (!SUBDOMAIN_PORT_MODES.has(args.subdomainPorts)) {
    console.error(`--subdomain-ports must be one of: ${[...SUBDOMAIN_PORT_MODES].join(', ')} (got "${args.subdomainPorts}")`);
    process.exit(2);
  }

  if (!VALID_SEVERITIES.has(args.minSeverity)) {
    console.error(`--min-severity must be one of: ${[...VALID_SEVERITIES].join(', ')} (got "${args.minSeverity}")`);
    process.exit(2);
  }

  if (!Number.isInteger(args.concurrency) || args.concurrency < 1) {
    console.error('--concurrency must be a positive integer');
    process.exit(2);
  }

  args.failOn = parseFailOn(args.failOn);
  if (!args.failOn) {
    console.error(
      `--fail-on must be "none", one of: ${[...VALID_SEVERITIES].join(', ')}, or "<count>:<severity>" e.g. "5:high"`
    );
    process.exit(2);
  }

  return args;
}

/**
 * Step 1-2 of the flow: domain(s) in, { ip -> hostnames } grouping out.
 * --include hosts are merged in (and resolved) alongside crt.sh's own
 * discoveries; --exclude drops a hostname before it's ever resolved;
 * --exclude-ip drops an already-resolved IP before it's added to the
 * scan group (a hostname excluded this way still shows up in
 * `deadHostnames`-adjacent bookkeeping as "resolved but excluded", not as
 * "dead" — it did resolve, it just isn't being scanned). The crt.sh lookup
 * loop itself lives in ./lib/domain_input.js, shared with ubel-domain.
 */
async function discoverIps(args, log) {
  const { discovered, hostnames, discovery: crtsh } = await discoverFromCrtSh(args, { log, cliLabel: '[ubel-easm]' });

  log(`[*] Resolving ${hostnames.length} hostname(s) to IP addresses...`);
  const { ips, deadHostnames, excludedResolutions } = await resolveHostsToIps(hostnames, { excludeIp: args.excludeIp });

  if (deadHostnames.length) {
    log(`[*] ${deadHostnames.length} hostname(s) did not resolve and contribute no IP.`);
  }

  return { discovered, hostnames, deadHostnames, excludedResolutions, ips, crtsh };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  await startScan('easm', args.workingDir, { subject: targetsSubject(args.domains) });
  const label = describeDomains(args.domains);

  if (!args.quiet) {
    console.log('\n' + BANNER + '\n');
  }

  const log = args.verbose ? (msg) => console.log(msg) : () => {};

  const discovery = await discoverIps(args, log);

  if (!discovery.ips.length) {
    console.error(
      `\nNo scannable IP found for "${label}".\n` +
      `Every discovered/included hostname either failed to resolve or landed on an\n` +
      `excluded IP. Pass --verbose to see the raw counts, or --include <host> to add\n` +
      `specific hostnames by hand.\n`
    );
    process.exitCode = 1;
    return;
  }

  // Stops here, before a single port is probed on any IP — the discovery
  // above (crt.sh + DNS resolution) is passive; everything after this
  // checkpoint is a live, invasive port sweep. Same checkpoint philosophy
  // as ./domain.js's own --list-only, placed one stage earlier here since
  // the "actual scan" this module gates is a full port sweep, not just a
  // single fingerprint request.
  if (args.listOnly) {
    printIpGrouping(label, discovery);
    process.exitCode = 0;
    return;
  }

  if (!args.quiet) {
    console.log(
      `[ubel-easm] ${label}: ${discovery.hostnames.length} hostname(s) resolved to ` +
      `${discovery.ips.length} distinct IP(s) to port-scan` +
      `${discovery.deadHostnames.length ? `, ${discovery.deadHostnames.length} did not resolve` : ''}` +
      `${discovery.excludedResolutions.length ? `, ${discovery.excludedResolutions.length} dropped via --exclude-ip` : ''}.\n`
    );
  }

  const hostScans = await scanIps(discovery.ips, args, log);

  // The collective merge: every IP's HTTP(S)-speaking ports become one
  // flat target list, deduplicated, so the fingerprinting/OSV/NVD/
  // wpvulnerability.net stage below runs exactly once across the whole
  // domain's discovered attack surface — not once per IP.
  const { ipTargets, hostnameTargets } = buildTargets(hostScans, args.subdomainPorts);
  // Subdomain (name-based) targets first: they're the sites people actually
  // reach, so they lead the report's target list.
  const targets = [...hostnameTargets, ...ipTargets];

  if (!args.quiet) {
    const scannedCount = hostScans.filter((h) => h.status === 'scanned').length;
    const skippedCount = hostScans.filter((h) => h.status === 'skipped').length;
    console.log(
      `[ubel-easm] ${scannedCount} IP(s) port-scanned, ${skippedCount} skipped by the private/self-IP guard ` +
      `→ ${targets.length} HTTP(S) target(s) to fingerprint ` +
      `(${ipTargets.length} by IP:port, ${hostnameTargets.length} by subdomain name).\n`
    );
  }

  if (!targets.length && !args.quiet) {
    console.log(
      `[ubel-easm] No HTTP(S)-speaking port was found on any of the ${discovery.ips.length} scanned IP(s) — ` +
      `nothing to fingerprint or look up, but the report will still record the full port-scan results.\n`
    );
  }

  const scanResult = await scanTargets(targets, {
    allowPrivate: args.allowPrivate,
    concurrency: args.concurrency,
    scanSecrets: args.scanSecrets,
    cookie: args.cookie,
    headers: args.headers,
    log,
  });

  scanResult.vulnerabilities = filterByMinSeverity(scanResult.vulnerabilities, args.minSeverity);

  const meta = {
    tool: 'ubel-easm',
    generated_at: new Date().toISOString(),
    tool_version: TOOL_VERSION,
    ...(await collectScanMetadata(args)),
    // The merged HTTP(S) target list actually fingerprinted, same meaning
    // as ubel-domain's/ubel-host's own `targets` — the discovered-and-
    // scanned set, not the raw input.
    targets,
    domain: label,
    domains: args.domains,
    subdomainEndpoint: process.env.UBEL_CRTSH_ENDPOINT || null,
    // Per-IP port-scan detail — the plural counterpart to ubel-host's own
    // singular host/portRange/openPorts meta fields, one entry per distinct
    // IP this run resolved and (attempted to) port-scan.
    ...buildHostsMeta(hostScans, discovery.deadHostnames, args),
    allowPrivate: args.allowPrivate,
    // Deliberately not the cookie value or header values themselves - those can be
    // session tokens/API keys and have no business landing in a written report.
    usedCookie: Boolean(args.cookie),
    customHeaderNames: Object.keys(args.headers),
    scanSecrets: args.scanSecrets,
    minSeverity: args.minSeverity,
    blockKev: args.blockKev,
    epssThreshold: args.epssThreshold,
    // How the crt.sh lookup went — see discoverIps(). Lets the report say so
    // when it FAILED rather than read as a complete, merely small, footprint.
    discovery: discovery.crtsh,
    osvEndpoint: process.env.UBEL_OSV_ENDPOINT || null,
    nvdEndpoint: process.env.UBEL_NVD_ENDPOINT || null,
    wpvulnerabilityEndpoint: process.env.UBEL_WPVULNERABILITY_ENDPOINT || null,
  };

  const reportPayload = buildReportPayload(scanResult, meta);

  // reportType is "easm-full" rather than "easm-easm": every sibling entry
  // point names its report type "easm-<word>" (easm-domain, easm-host,
  // easm-url) using a word that isn't the module's own name; this keeps
  // that same convention instead of doubling "easm" here, while still
  // starting with "easm-" so all four report families sort and namespace
  // together (history folder easm, latest copies .ubel/reports/latest.easm.*).
  // printed after the reports: the ignore list is known only once the canonical report is built (printed even when writing fails)
  try {
    await writeEasmReports(reportPayload, args, { reportType: 'easm-full', cliLabel: '[ubel-easm]' });
  } finally {
    if (!args.quiet) printScanSummary(reportPayload, `ubel-easm External Attack Surface Scan Summary — ${label}`);
  }

  process.exitCode = failOnExitCode(scanResult.vulnerabilities, args.failOn, { blockKev: args.blockKev, epssThreshold: args.epssThreshold, misconfigurations: scanResult.misconfigurations?.findings });
}

export { main, parseArgs, discoverIps, buildTargets, USAGE_NOTICE };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error('Fatal error:', err.stack || err.message);
    process.exitCode = 1;
  });
}