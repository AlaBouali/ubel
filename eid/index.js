'use strict';
// ubel-eid — Microsoft Entra ID (Azure AD) security audit over Microsoft Graph, with Node.js built-ins only.
//
// Gets a Graph token (client secret, client certificate, device code, managed identity, or one you supply) and runs read-only
// GET requests against the v1.0 API; every check reports passed / failed / not applicable / not assessed. No third-party
// package and no external program is used, and the Graph client has no method that can send anything but GET.

import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { runCli, UsageError } from '../vm/lib/runner.js';
import { rules } from './checks/index.js';
import { EID_PROFILE } from './profile.js';
import { Inventory, collect } from './lib/inventory.js';
import { GraphClient } from './lib/graph.js';
import { AuthError, endpoints, acquireToken, describeToken } from './lib/auth.js';
import { getComplianceForEidCheck, getFrameworkIdsForEidCheck } from '../sca/compliance_mappings.js';

const HELP = `
eid-scanner — Microsoft Entra ID security audit over Microsoft Graph (Node.js built-ins only)

Usage:
  ubel-eid --tenant <tenant-id|domain> --client-id <app-id> [--client-secret-file <file> | --client-cert <pem> [--client-key <pem>]]
  ubel-eid --tenant <id> --client-id <app-id> --device-code            (interactive, delegated)
  ubel-eid --managed-identity                                           (on an Azure resource with a managed identity)
  ubel-eid --access-token-file <file>                                   (a Graph token you obtained yourself)
           [--cloud global|usgov|usgovdod|china] [--stale-days <n>] [--guest-stale-days <n>]
           [--working-dir <path>] [--min-severity <sev>] [--fail-on <sev|none|N:sev>] [--only …] [--skip …]
           [--allow-partial] [--verbose] [--quiet]

The scan is read-only. Register an application in Entra (or use a managed identity) and grant it these Microsoft Graph
application permissions with admin consent — or sign in as an administrator who holds the Global Reader role:
  Policy.Read.All, Directory.Read.All, User.Read.All, Application.Read.All, RoleManagement.Read.Directory,
  AuditLog.Read.All (sign-in activity and MFA registration), IdentityRiskyUser.Read.All (optional, Entra ID P2)
Checks whose data cannot be read are reported as "not assessed" with the permission to add; the run then exits 3 unless --allow-partial.

Secrets are read from a file or the environment, never from the command line:
  $AZURE_CLIENT_SECRET / $EID_CLIENT_SECRET, --client-secret-file, $EID_ACCESS_TOKEN, --access-token-file.

Options:
  --tenant <id|domain>            Directory (tenant) id or a verified domain ($AZURE_TENANT_ID)
  --client-id <id>                Application (client) id ($AZURE_CLIENT_ID)
  --client-secret-file <file>     File holding the client secret (first line)
  --client-cert <pem>             Client certificate (PEM; may also contain the private key) for a certificate sign-in
  --client-key <pem>              Private key (unencrypted RSA PEM) if it is not in the certificate file
  --device-code                   Sign in as a user with the device-code flow (the tool prints a URL and a code; no browser is started)
  --managed-identity              Use the managed identity of the Azure resource this runs on
  --managed-identity-client-id    Client id of a user-assigned managed identity
  --access-token-file <file>      Use a Graph access token from this file (e.g. az account get-access-token --resource-type ms-graph --query accessToken -o tsv)
  --cloud <name>                  global (default), usgov, usgovdod or china
  --stale-days <n>                Inactivity threshold for stale-account checks (default 90)
  --guest-stale-days <n>          Inactivity threshold for guest accounts (default 180)
  --timeout <seconds>             Per-request timeout (default 60)
`;

const firstLine = (file, what) => {
  try { return fs.readFileSync(file, 'utf8').split(/\r?\n/)[0].trim(); } catch (e) { throw new UsageError(`${what} ${file} cannot be read: ${e.message}`); }
};

/** Chooses the sign-in method from what was supplied (token → certificate → secret → device code → managed identity). */
function chooseAuth(args, env) {
  const tenant = args.tenant || env.AZURE_TENANT_ID || '';
  const clientId = args.clientId || env.AZURE_CLIENT_ID || '';
  const token = args.accessTokenFile ? firstLine(args.accessTokenFile, '--access-token-file') : (env.EID_ACCESS_TOKEN || '');
  const secret = args.clientSecretFile ? firstLine(args.clientSecretFile, '--client-secret-file') : (env.AZURE_CLIENT_SECRET || env.EID_CLIENT_SECRET || '');
  if (token) return { method: 'token', token };
  if (args.clientCert) return { method: 'certificate', tenant, clientId, certFile: args.clientCert, keyFile: args.clientKey };
  if (secret && tenant && clientId) return { method: 'secret', tenant, clientId, clientSecret: secret };
  if (args.deviceCode) return { method: 'device', tenant, clientId };
  if (args.managedIdentity) return { method: 'managed', managedClientId: args.managedIdentityClientId };
  throw new UsageError('no sign-in method: pass --tenant and --client-id with a client secret ($AZURE_CLIENT_SECRET or --client-secret-file), --client-cert, --device-code, --managed-identity, or a token (--access-token-file / $EID_ACCESS_TOKEN)');
}

const spec = {
  cli: 'ubel-eid',
  tag: 'eid',
  profile: EID_PROFILE,
  heading: 'Microsoft Entra ID Security Scan Summary',
  help: HELP,
  flags: {
    '--tenant': { key: 'tenant', value: true },
    '--client-id': { key: 'clientId', value: true },
    '--client-secret-file': { key: 'clientSecretFile', value: true },
    '--client-cert': { key: 'clientCert', value: true },
    '--client-key': { key: 'clientKey', value: true },
    '--device-code': { key: 'deviceCode', value: false },
    '--managed-identity': { key: 'managedIdentity', value: false },
    '--managed-identity-client-id': { key: 'managedIdentityClientId', value: true },
    '--access-token-file': { key: 'accessTokenFile', value: true },
    '--cloud': { key: 'cloud', value: true },
    '--stale-days': { key: 'staleDays', value: true, number: true },
    '--guest-stale-days': { key: 'guestStaleDays', value: true, number: true },
    '--timeout': { key: 'timeout', value: true, number: true },
  },
  async catalogue() { return { rules }; },

  async prepare(args, log) {
    for (const [k, n] of [['--stale-days', args.staleDays], ['--guest-stale-days', args.guestStaleDays], ['--timeout', args.timeout]]) if (n !== undefined && !(n > 0)) throw new UsageError(`${k} must be a positive number`);
    const cloud = args.cloud || 'global';
    let auth, ep;
    try { ep = endpoints(cloud); auth = chooseAuth(args, process.env); } catch (e) { if (e instanceof AuthError) throw new UsageError(e.message); throw e; }

    log(`Signing in (${auth.method})`);
    let tok;
    try {
      tok = await acquireToken({ ...auth, cloud, timeoutMs: (args.timeout || 60) * 1000, prompt: (m) => console.error(`\n${m}\n`) });
    } catch (e) { if (e instanceof AuthError) throw new UsageError(e.message); throw e; }
    const info = describeToken(tok.accessToken);
    log(`Signed in with ${tok.method}${info.identity ? ` as ${info.identity}` : ''}${info.tenantId ? `, tenant ${info.tenantId}` : ''}`);

    const graph = new GraphClient({ baseUrl: ep.graph, token: tok.accessToken, timeoutMs: (args.timeout || 60) * 1000 });
    const inv = new Inventory({ staleDays: args.staleDays || 90, guestStaleDays: args.guestStaleDays || 180 });
    inv.d.tenantId = info.tenantId || auth.tenant || null;
    await collect(graph, inv, { log });

    const org = inv.status.get('organization') && inv.status.get('organization').ok ? inv.d.organization : null;
    const ok = (k) => inv.status.get(k) && inv.status.get(k).ok;
    const tenantId = (org && org.id) || inv.d.tenantId || 'unknown';
    const target = {
      subject: org ? org.name : tenantId, source: 'microsoft-graph', tenant_id: tenantId, tenant_name: org ? org.name : null, cloud, auth_method: tok.method,
      identity: info.identity || null, token_kind: info.appOnly === null ? null : (info.appOnly ? 'application' : 'delegated'), graph_permissions: info.permissions,
      verified_domains: org ? org.verifiedDomains : null, directory_sync: org ? org.syncEnabled : null,
      users: ok('users') ? inv.d.users.filter((u) => !u.guest).length : null, guests: ok('users') ? inv.d.users.filter((u) => u.guest).length : null,
      applications: ok('applications') ? inv.d.applications.length : null, conditional_access_policies: ok('caPolicies') ? inv.d.caPolicies.length : null,
      privileged_identities: ok('privilegedHolders') ? inv.d.privilegedHolders.length : null, scopes_scanned: [tenantId], graph_requests: graph.requests,
    };
    return {
      ctx: inv, rules, target, deps: { complianceFor: getComplianceForEidCheck, frameworksFor: getFrameworkIdsForEidCheck },
      options: { cloud, stale_days: inv.options.staleDays, guest_stale_days: inv.options.guestStaleDays },
      notes: () => {
        const n = [...inv.notes];
        if (graph.throttled) n.push(`Microsoft Graph throttled the scan ${graph.throttled} time(s); requests were retried.`);
        for (const [, st] of inv.status) if (!st.ok) n.push(`${st.label}: ${st.reason}`);
        return n;
      },
      sameTarget: (prev) => !prev.target || !prev.target.tenant_id || prev.target.tenant_id === target.tenant_id,
    };
  },
};

async function main(argv) { return runCli(spec, argv); }

export { main, spec, chooseAuth };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error('Fatal error:', err.stack || err.message); process.exitCode = 1; });
}
