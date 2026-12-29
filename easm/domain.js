'use strict';
// easm/domain.js — ubel-domain
//
// One flow, in order:
//   1. Take one or more root domain names — as arguments and/or from
//      --domains-file (alias --targets-file).
//   2. Look up every subdomain of each via Certificate Transparency logs
//      (crt.sh) — see ./lib/crtsh.js — and merge them into one host list.
//   3. Fingerprint all of them and group the detected technologies by
//      name+version with the list of hosts each was seen on.
//   4. Look up vulnerabilities for those technologies.
//   5. Generate the report.
//
// Steps 3-5 are not reimplemented here: they are exactly what ubel-url
// already does, so this delegates to the same scanTargets() pipeline
// (./lib/scan.js), which already keys its inventory by name+version and
// accumulates an `assets` host list per item — i.e. the grouping step is a
// property of that shared engine, not something this entry point layers on
// top. The only thing ubel-domain adds ahead of it is step 2, and the only
// thing it adds after is naming itself in the report metadata.

import fs from 'fs';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';
import { scanTargets } from './lib/scan.js';
import { buildReportPayload, USAGE_NOTICE } from './lib/html_report.js';
import { loadTargetsFileOrExit } from './lib/targets_file.js';
import { splitDomains, firstInvalidDomain, describeDomains, discoverFromCrtSh } from './lib/domain_input.js';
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
║  This discovers subdomains of the domain you give it, then sends live,   ║
║  unauthenticated requests to EVERY ONE of them and discloses what it     ║
║  fingerprints to OSV.dev/NVD. A domain's subdomain list can include      ║
║  hosts you did not expect — only run this against a domain you own or    ║
║  have explicit, documented authorization to test. See ./README.md.       ║
╚══════════════════════════════════════════════════════════════════════════╝`;

const HELP = `
ubel-domain — EASM: crt.sh subdomain discovery + fingerprinting + vuln lookup

${BANNER}

Usage:
  ubel-domain <domain> [<domain2> ...] [options]
  ubel-domain --domains-file <path> [options]

  <domain> is a bare registrable domain ("example.com"). Subdomains of it
  are discovered from Certificate Transparency logs via crt.sh, then each
  discovered host is fingerprinted and its detected technologies looked up
  for known vulnerabilities — the same engine ubel-url uses, just with the
  target list discovered for you instead of supplied by you.

  Discovery is passive (CT logs only) — no DNS brute-forcing, no wordlists.
  A subdomain that has never had a logged certificate issued for it won't
  be found; use --include to add such hosts by hand.

  Several domains (as arguments, in --domains-file, or both) are each
  looked up on crt.sh in turn, and every host found is fingerprinted in ONE
  combined run and reported together — not one report per domain. To scan
  an already-known list of hosts directly, use ubel-url --targets-file.

Options:
  --domains-file <path>    Read domains from a file: one per line (several
                            per line may be space- or comma-separated);
                            blank lines and lines starting with "#" are
                            ignored. Combines with any domains given as
                            arguments. Alias: --targets-file.
  --include <host>         Additionally scan this host, even if crt.sh
                            didn't return it. Repeatable. Useful for
                            internal/HTTP-only hosts with no CT record.
  --exclude <host>         Never scan this host, even if discovered.
                            Repeatable. Matches the exact hostname.
  --list-only              Discover and print the subdomain list, then exit
                            without fingerprinting anything or writing a
                            report. No requests are sent to the targets.
  --allow-private          Disable the private/self-IP safety guard. Only
                            ever use this for lab/localhost targets you own.
  --concurrency <n>        Hosts fingerprinted in parallel (default: 4).
  --working-dir <path>     Directory reports are written under (default: cwd).
  --min-severity <sev>     Only report vulnerabilities at or above this
                            severity in the Vulnerabilities tab (default:
                            unknown, i.e. everything). Component inventory
                            and per-component vulnerability counts always
                            reflect the full, unfiltered scan regardless of
                            this flag. One of: critical|high|medium|low|unknown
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
  --no-secrets             Skip the client-side JavaScript secrets crawl (see
                            below). Cuts one page fetch plus its script
                            fetches per live host.
  --cookie <value>          Send this Cookie header on every fingerprinting
                            request, e.g. --cookie "session=abc123". Useful
                            for fingerprinting behind a login. Sent only on
                            the fingerprinting requests (initial probe +
                            directory-list checks) - the secrets crawl and
                            misconfiguration probes stay unauthenticated,
                            since some of those checks (CORS, TRACE) rely on
                            a credential-free baseline response.
  --header <"Name: Value">  Send an additional custom header on every
                            fingerprinting request. Repeatable, e.g.
                            --header "X-Api-Key: xyz" --header "Accept-Language: en".
                            Same scope as --cookie above; a header here can
                            override the default User-Agent or a Cookie set
                            via --cookie.
  --verbose                Print per-host discovery/fingerprinting progress.
  --quiet                  Suppress the console summary (reports still write).
  --help, -h               Show this help.

Asset commands (run instead of a scan):
  ubel-domain asset-id [folder] [--json]    Print this folder's asset id
  ubel-domain set-asset-id <id> [folder]    Link this folder to an existing asset id
  ubel-domain version [--json]              Print the UBEL version

Asset option (any command; the id is 32 hex characters):
  --asset-id <id>                           Use this asset id for this run: it is written into the
                                            reports and the history zip; nothing is saved to disk

Every run writes a timestamped <ts>.domain.zip bundle (report.domain.json +
report.domain.html inside) under $HOME/.ubel/history/<asset_id>/,
plus fixed, unzipped "latest" copies at .ubel/reports/latest.domain.json and
latest.domain.html — same bundling flow the SAST/malware scanners use. These are kept
separate from ubel-url's own easm_url reports so a domain-wide sweep never
overwrites a targeted scan's latest pointer, or vice versa. Both include a
plain-language Executive Summary for non-technical readers (the tab after
Dashboard in the HTML).

Discovered hosts are DNS-resolved before probing. Certificate Transparency
is append-only history, so a crt.sh result routinely includes hosts that
were decommissioned years ago; those resolve to nothing, are marked "dead"
in the report (Scan Info + Detailed Stats tabs), and are never probed.

Client-side secrets: after fingerprinting, each live host's page is fetched
once more and every piece of JavaScript it serves — inline <script> blocks
and the .js files they reference — is scanned for hardcoded credentials
using the same rule set as ubel-secrets. Findings report the exact URL plus
line:column, with the value redacted. Disable with --no-secrets. This is one
level deep: it does not follow links, enumerate routes, or execute JS.

Safety guard: by default, a discovered host that resolves to a private
/RFC1918 IP or to this host's own public IP is skipped, not scanned
(reported as "skipped" in the report, never silently dropped). This matters
more here than for ubel-url: CT logs routinely expose internal-only names
("jenkins.", "grafana.", "vpn.") that resolve to private space, and those
are exactly the ones you don't want an "external" scan touching by
accident.

Data sources (overridable for self-hosted/air-gapped mirrors):
  UBEL_CRTSH_ENDPOINT           default https://crt.sh
  UBEL_OSV_ENDPOINT             default https://api.osv.dev
  UBEL_NVD_ENDPOINT             default https://services.nvd.nist.gov/rest/json/cves/2.0
  UBEL_WPVULNERABILITY_ENDPOINT default https://www.wpvulnerability.net
NVD's unauthenticated rate limit (~5 req/30s) is respected internally. A
domain with many subdomains running many distinct technologies can take a
while; point UBEL_NVD_ENDPOINT at an authenticated proxy/mirror to speed
this up.
`;

function parseArgs(argv) {
  const args = {
    domains: [],
    include: [],
    exclude: [],
    listOnly: false,
    allowPrivate: false,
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
    } else if (a === '--list-only') args.listOnly = true;
    else if (a === '--allow-private') args.allowPrivate = true;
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
    console.error('No domain given — pass at least one domain (or --domains-file), e.g. "ubel-domain example.com".\n');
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
 * Step 1-2 of the flow: domain(s) in, deduplicated host list out.
 * --include hosts are merged in (and deduplicated against) the discovered
 * set; --exclude is applied last so it overrides both discovery and
 * --include. The lookup loop itself lives in ./lib/domain_input.js, shared
 * with ubel-easm.
 */
async function discoverTargets(args, log) {
  const { discovered, hostnames, discovery } = await discoverFromCrtSh(args, { log, cliLabel: '[ubel-domain]' });
  return { discovered, targets: hostnames, discovery };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  await startScan('domain', args.workingDir, { subject: targetsSubject(args.domains) });
  const label = describeDomains(args.domains);

  if (!args.quiet) {
    console.log('\n' + BANNER + '\n');
  }

  const log = args.verbose ? (msg) => console.log(msg) : () => {};

  const { discovered, targets, discovery } = await discoverTargets(args, log);

  if (!targets.length) {
    console.error(
      `\nNo scannable hosts found for "${label}".\n` +
      (discovery.ok
        ? `crt.sh returned no usable certificate records for it. That can mean the\n` +
          `domain(s) genuinely have no logged certificates, or that everything found was\n` +
          `excluded. Pass --verbose to see the raw counts, or --include <host> to scan\n` +
          `specific hosts anyway.\n`
        : `The crt.sh lookup itself failed (unreachable or rate-limiting, ${discovery.attempts} attempts),\n` +
          `so this is NOT evidence that the domain has no certificates. Try again later,\n` +
          `or pass --include <host> to scan specific hosts anyway.\n`)
    );
    process.exitCode = 1;
    return;
  }

  // --list-only stops here, before a single request is sent to any
  // discovered host — the point is to let someone review (and trim, via
  // --exclude) the target list before authorizing an actual scan of it.
  if (args.listOnly) {
    console.log(`\n${targets.length} host(s) for ${label}:\n`);
    for (const t of targets) console.log(`  ${t}`);
    console.log('');
    process.exitCode = 0;
    return;
  }

  if (!args.quiet) {
    console.log(
      `[ubel-domain] ${label}: ${discovered.length} host(s) discovered via crt.sh` +
      `${args.include.length ? `, +${args.include.length} via --include` : ''}` +
      `${args.exclude.length ? `, -${args.exclude.length} excluded` : ''}` +
      ` → ${targets.length} to scan.\n`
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
    tool: 'ubel-domain',
    generated_at: new Date().toISOString(),
    tool_version: TOOL_VERSION,
    ...(await collectScanMetadata(args)),
    // The discovered host list, not the single input domain — `targets` is
    // what was actually fingerprinted, and the report's Targets panel
    // reports per-host scanned/skipped/error status against it. The root
    // domain travels separately as meta.domain.
    targets,
    domain: label,
    domains: args.domains,
    subdomainEndpoint: process.env.UBEL_CRTSH_ENDPOINT || null,
    allowPrivate: args.allowPrivate,
    // Deliberately not the cookie value or header values themselves - those can be
    // session tokens/API keys and have no business landing in a written report.
    usedCookie: Boolean(args.cookie),
    customHeaderNames: Object.keys(args.headers),
    scanSecrets: args.scanSecrets,
    minSeverity: args.minSeverity,
    blockKev: args.blockKev,
    epssThreshold: args.epssThreshold,
    discovery,
    osvEndpoint: process.env.UBEL_OSV_ENDPOINT || null,
    nvdEndpoint: process.env.UBEL_NVD_ENDPOINT || null,
    wpvulnerabilityEndpoint: process.env.UBEL_WPVULNERABILITY_ENDPOINT || null,
  };

  const reportPayload = buildReportPayload(scanResult, meta);

  // printed after the reports: the ignore list is known only once the canonical report is built (printed even when writing fails)
  try {
    await writeEasmReports(reportPayload, args, { reportType: 'easm-domain', cliLabel: '[ubel-domain]' });
  } finally {
    if (!args.quiet) printScanSummary(reportPayload, `ubel-domain External Attack Surface Scan Summary — ${label}`);
  }

  process.exitCode = failOnExitCode(scanResult.vulnerabilities, args.failOn, { blockKev: args.blockKev, epssThreshold: args.epssThreshold, misconfigurations: scanResult.misconfigurations?.findings });
}

export { main, parseArgs, discoverTargets, USAGE_NOTICE };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error('Fatal error:', err.stack || err.message);
    process.exitCode = 1;
  });
}