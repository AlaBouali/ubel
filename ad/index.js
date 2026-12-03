'use strict';
// ubel-ad — Active Directory security audit over LDAP, with Node.js built-ins only.
//
// Connects to a domain controller (LDAPS, or LDAP + StartTLS) with a simple bind and runs read-only searches; every check
// reports passed / failed / not applicable / not assessed. No third-party package and no external program is used, and
// nothing in this module can write to the directory (the LDAP client implements no write operation).

import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { runCli, UsageError } from '../vm/lib/runner.js';
import { rules } from './checks/index.js';
import { AD_PROFILE } from './profile.js';
import { Inventory, collect } from './lib/inventory.js';
import { ConnectError, resolveCandidates, readCaFiles, openSession, probeAnonymous, probeUnsignedBind, probeAdcsWeb } from './lib/connect.js';
import { LdapError, RESULT } from './lib/ldap.js';
import { getComplianceForAdCheck, getFrameworkIdsForAdCheck } from '../sca/compliance_mappings.js';

const HELP = `
ad-scanner — Active Directory security audit over LDAP (Node.js built-ins only)

Usage:
  ubel-ad --server <dc.example.com[:port]> --user <upn|DOMAIN\\user|DN> [--password-file <file> | --password-stdin]
          [--ca-file <ca.pem>] [--starttls] [--stale-days <n>] [--probe-adcs-web] [--no-probes]
          [--working-dir <path>] [--min-severity <sev>] [--fail-on <sev|none|N:sev>] [--only …] [--skip …]
          [--allow-partial] [--verbose] [--quiet]
  ubel-ad --domain example.com --user … (finds a domain controller through DNS SRV records)

The scan is read-only and needs no special rights: a normal domain user can read almost everything the checks use
(checks whose data the account cannot read are reported as "not assessed"; the run then exits 3 unless --allow-partial).
Use a dedicated account with a strong password. The password is read from --password-file, from standard input
(--password-stdin) or from $UBEL_AD_PASSWORD — never from the command line, where other users could see it.

Options:
  --server <host[:port]>       Domain controller to query (default: found through DNS SRV records for --domain / $USERDNSDOMAIN)
  --domain <dns name>          Domain DNS name, used to find a domain controller
  --port <n>                   Port (default 636 for LDAPS, 389 for --starttls / --plain)
  --starttls                   Use LDAP on port 389 and upgrade it with StartTLS instead of LDAPS
  --plain                      Cleartext LDAP. Refused when a password would be sent unless --allow-cleartext is also given
  --allow-cleartext            Permit sending the bind password over cleartext LDAP (trusted networks only)
  --user <name>                Bind identity: user@example.com, EXAMPLE\\user or a distinguished name ($UBEL_AD_USER also works)
  --password-file <file>       File holding the password (first line)
  --password-stdin             Read the password from standard input
  --anonymous                  Bind anonymously (almost every check will be "not assessed"; useful to test anonymous exposure)
  --ca-file <pem>[,<pem>]      Trust these CA certificates in addition to Node's built-in ones (your enterprise root CA)
  --tls-server-name <name>     Name to verify the server certificate against (default: the host you connect to)
  --insecure-skip-tls-verify   Do not verify the domain controller's certificate (reported as a coverage note)
  --base-dn <dn>               Naming context to scan (default: the domain controller's defaultNamingContext)
  --stale-days <n>             Inactivity threshold for stale-account checks (default 90)
  --password-age-days <n>      Age threshold for old-password checks (default 365)
  --probe-adcs-web             Also test the CA hosts' /certsrv/ web enrollment endpoints over HTTP(S) (ESC8). Off by default
  --no-probes                  Skip the anonymous-access and LDAP-signing probes (see the documentation)
  --plain-port <n>             Cleartext LDAP port the LDAP-signing probe connects to (default 389)
  --timeout <seconds>          Per-request timeout (default 60)
`;

function readPassword(args) {
  if (args.passwordFile) {
    let t;
    try { t = fs.readFileSync(args.passwordFile, 'utf8'); } catch (e) { throw new UsageError(`--password-file ${args.passwordFile} cannot be read: ${e.message}`); }
    return t.split(/\r?\n/)[0];
  }
  if (args.passwordStdin) {
    try { return fs.readFileSync(0, 'utf8').split(/\r?\n/)[0]; } catch (e) { throw new UsageError(`cannot read the password from standard input: ${e.message}`); }
  }
  return process.env.UBEL_AD_PASSWORD || '';
}

const spec = {
  cli: 'ubel-ad',
  tag: 'ad',
  profile: AD_PROFILE,
  heading: 'Active Directory Security Scan Summary',
  help: HELP,
  flags: {
    '--server': { key: 'server', value: true },
    '--domain': { key: 'domain', value: true },
    '--port': { key: 'port', value: true, number: true },
    '--starttls': { key: 'starttls', value: false },
    '--plain': { key: 'plain', value: false },
    '--allow-cleartext': { key: 'allowCleartext', value: false },
    '--user': { key: 'user', value: true },
    '--password-file': { key: 'passwordFile', value: true },
    '--password-stdin': { key: 'passwordStdin', value: false },
    '--anonymous': { key: 'anonymous', value: false },
    '--ca-file': { key: 'caFile', value: true, list: true },
    '--tls-server-name': { key: 'tlsServerName', value: true },
    '--insecure-skip-tls-verify': { key: 'insecure', value: false },
    '--base-dn': { key: 'baseDn', value: true },
    '--stale-days': { key: 'staleDays', value: true, number: true },
    '--password-age-days': { key: 'passwordAgeDays', value: true, number: true },
    '--probe-adcs-web': { key: 'probeAdcsWeb', value: false },
    '--no-probes': { key: 'noProbes', value: false },
    '--plain-port': { key: 'plainPort', value: true, number: true },
    '--timeout': { key: 'timeout', value: true, number: true },
  },
  async catalogue() { return { rules }; },

  async prepare(args, log) {
    if (args.plain && args.starttls) throw new UsageError('--plain and --starttls cannot be combined');
    const mode = args.plain ? 'plain' : (args.starttls ? 'starttls' : 'ldaps');
    const user = args.user || process.env.UBEL_AD_USER || '';
    const password = args.anonymous ? '' : readPassword(args);
    if (!args.anonymous && !user) throw new UsageError('no bind identity: pass --user <upn|DOMAIN\\user|DN> with a password source, or --anonymous');
    if (!args.anonymous && !password) throw new UsageError('no password: use --password-file <file>, --password-stdin or $UBEL_AD_PASSWORD (a password is never accepted on the command line)');
    for (const [k, n] of [['--stale-days', args.staleDays], ['--password-age-days', args.passwordAgeDays], ['--timeout', args.timeout]]) if (n !== undefined && !(n > 0)) throw new UsageError(`${k} must be a positive number`);

    let ca;
    try { ca = readCaFiles(args.caFile); } catch (e) { throw new UsageError(e.message); }
    let candidates;
    try { candidates = await resolveCandidates({ server: args.server, domain: args.domain, port: args.port, mode }); } catch (e) { if (e instanceof ConnectError) throw new UsageError(e.message); throw e; }

    // Try the candidates in order, but only fall through on connection-level failures: a rejected credential must stop the run at once
    // (trying the same wrong password on every DC would lock the account out).
    let client = null, chosen = null;
    const errors = [];
    for (const c of candidates.slice(0, 4)) {
      log(`Connecting to ${c.host}:${c.port} (${mode}, ${c.via})`);
      try {
        client = await openSession({ host: c.host, port: c.port, mode, ca, insecure: !!args.insecure, servername: args.tlsServerName, timeoutMs: (args.timeout || 60) * 1000, user, password, anonymous: !!args.anonymous, allowCleartext: !!args.allowCleartext });
        chosen = c;
        break;
      } catch (e) {
        if (e instanceof ConnectError) throw new UsageError(e.message);
        if (e instanceof LdapError && e.code > 0 && e.code !== RESULT.UNAVAILABLE_CRITICAL_EXTENSION) throw new UsageError(`${c.host}:${c.port}: ${e.message}`);
        errors.push(`${c.host}:${c.port}: ${e.message}`);
      }
    }
    if (!client) throw new Error(`cannot connect to a domain controller:\n  ${errors.join('\n  ')}`);

    const inv = new Inventory({ staleDays: args.staleDays || 90, passwordAgeDays: args.passwordAgeDays || 365, probeAdcsWeb: !!args.probeAdcsWeb });
    try { await collect(client, inv, { baseDn: args.baseDn, log }); } catch (e) { await client.close(); throw e; }

    const cfgBase = { host: chosen.host, port: chosen.port, mode, ca, insecure: !!args.insecure, servername: args.tlsServerName, timeoutMs: (args.timeout || 60) * 1000 };
    if (client.tls) inv.probes.tls = { ...client.tls, host: chosen.host };
    if (!args.noProbes) {
      log('Running probes');
      try { inv.probes.anonymous = await probeAnonymous(cfgBase, inv.d.baseDn); } catch (e) { inv.probes.anonymous = { status: 'unknown', detail: e.message }; }
      if (mode !== 'plain') { try { inv.probes.unsigned = { ...(await probeUnsignedBind({ host: chosen.host, plainPort: args.plainPort, timeoutMs: cfgBase.timeoutMs })), host: chosen.host }; } catch (e) { inv.probes.unsigned = { status: 'unknown', detail: e.message, host: chosen.host }; } }
    }
    if (args.probeAdcsWeb) {
      let cas = [];
      try { cas = inv.get('adcsCas'); } catch { /* the rule reports it */ }
      inv.probes.adcsWeb = [];
      for (const h of [...new Set(cas.map((c) => c.host).filter(Boolean))]) inv.probes.adcsWeb.push(await probeAdcsWeb(h));
    }

    const dse = inv.d.rootDse;
    const dcs = inv.status.get('computers') && inv.status.get('computers').ok ? inv.d.domainControllers.length : null;
    const target = {
      subject: inv.d.domainDns, source: 'ldap', domain: inv.d.domainDns, forest: inv.d.forestDns, naming_context: inv.d.baseDn, server: `${chosen.host}:${chosen.port}`, transport: mode === 'ldaps' ? 'LDAPS' : (mode === 'starttls' ? 'LDAP + StartTLS' : 'LDAP (cleartext)'),
      bind: args.anonymous ? 'anonymous' : 'simple', ...(args.anonymous ? {} : { bound_as: user }), tls_protocol: client.tls ? client.tls.protocol : null,
      domain_functional_level: dse.domainFunctionality ?? null, forest_functional_level: dse.forestFunctionality ?? null,
      domain_controllers: dcs, users: inv.status.get('users').ok ? inv.d.users.length : null, computers: inv.status.get('computers').ok ? inv.d.computers.length : null,
      scopes_scanned: [inv.d.domainDns],
    };
    return {
      ctx: inv, rules, target, deps: { complianceFor: getComplianceForAdCheck, frameworksFor: getFrameworkIdsForAdCheck },
      options: { transport: mode, stale_days: inv.options.staleDays, password_age_days: inv.options.passwordAgeDays, probes: !args.noProbes, adcs_web_probe: !!args.probeAdcsWeb, ...(args.insecure ? { tls_verification: 'disabled' } : {}) },
      close: () => client.close(),
      notes: () => {
        const n = [...inv.notes];
        if (args.insecure) n.push('TLS verification of the domain controller certificate was disabled (--insecure-skip-tls-verify).');
        if (mode === 'plain') n.push('The scan used cleartext LDAP: directory data (and the bind password) crossed the network unprotected.');
        if (args.anonymous) n.push('The scan ran with an anonymous bind; most checks cannot be evaluated.');
        for (const [, st] of inv.status) if (!st.ok) n.push(`${st.label}: ${st.reason}`);
        return n;
      },
      sameTarget: (prev) => !prev.target || !prev.target.domain || prev.target.domain === target.domain,
    };
  },
};

async function main(argv) { return runCli(spec, argv); }

export { main, spec };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error('Fatal error:', err.stack || err.message); process.exitCode = 1; });
}
