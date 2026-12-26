'use strict';
// integrations/minerva/cli.js — `ubel-console`, the command line of the console integration.
//
//   ubel-console join <url>        use the invitation link of Minerva's *Machines* page: sends this machine's id and the name of the user who
//                                  joins, receives the machine's API key and the organization (id, name, slug), and saves them in
//                                  $HOME/.ubel/console/<org_id>/credentials.json. That organization becomes the current one: from then on
//                                  every report any ubel-* scanner writes is also sent to its console.
//   ubel-console list              the organizations this machine joined; the current one is marked "(current)"
//   ubel-console switch <org_id>   make another joined organization the current one
//   ubel-console leave <org_id>    leave an organization: its credentials are deleted from this machine (the key is not revoked in the console)
//   ubel-console sync asset        repositories only: collect this folder's dependencies (as `ubel-npm health` does) and send them to its watchlist
//   ubel-console sync machine      collect this machine's OS packages and send them to its watchlist (its asset id is the machine id)
//
// Exit codes: 0 done · 1 the console refused or could not be reached, or the organization is not joined · 2 usage.
import os from 'node:os';
import path from 'node:path';
import { joinMachine, MinervaClient, MinervaError, parseJoinUrl } from './client.js';
import { credentialsPath, credentialsDir, saveCredentials, loadCredentials, listOrgs, setCurrentOrg, leaveOrg, currentOrgId, isValidOrgId, legacyCredentialsPath } from './credentials.js';
import { machineFor, readAsset, ensureAsset, isValidAssetId } from '../../sca/report_naming.js';
import { syncRepoWatchlist, syncMachineWatchlist } from './watchlist.js';
import { getOSMetadata } from '../../sca/os_metadata.js';
import { readPkg } from '../../canonical/common.js';

const HELP = `ubel-console ${readPkg().version ?? ''}

Usage:
  ubel-console join <url>        Join the console (organization) that issued this invitation link
  ubel-console list              List the organizations this machine joined; the current one is marked
  ubel-console switch <org_id>   Make another joined organization the current one
  ubel-console leave <org_id>    Leave an organization: delete its credentials from this machine
  ubel-console sync asset [--asset-id <id>]
                                 Send the dependencies of this repository to its watchlist
  ubel-console sync machine      Send the OS packages of this machine to its watchlist
  ubel-console --help            This text

join:   <url> is the single-use invitation link shown by the console (Machines > Add a machine),
        https://<host>/api/v1/machines/join/<secret>. The machine's id and the name of the user who joins are sent to the
        console; the API key and the organization (id, name, slug) it returns are saved, with the console's domain, in
        ${credentialsDir()}/<org_id>/credentials.json, and that organization becomes the current one.
list:   one line per joined organization (id, name, slug, console); "(current)" marks the one the reports go to.
switch: <org_id> is an id shown by "list". While an organization is current, every report a ubel-* scanner writes is also
        uploaded to its console.
leave:  deletes the credentials of <org_id> from this machine; reports stop going to that console. If it was the current
        organization, none is current afterwards: use "switch" or "join". The machine's API key is NOT revoked by this: revoke it
        in the console (Settings > Access Tokens) to cut the machine off for good.
sync:   makes a report id, gets a watchlist key for it from the current organization's console and sends packages to the watchlist
        domain in the key.
        asset:   for repositories / code bases only. Run it in the repository: its dependencies are collected as "ubel-npm health" does
                 (every ecosystem, no OS packages; no vulnerability lookup, no report) and fill the asset's "sca" list. The asset is
                 the folder's (.ubel/ubel_asset.json), or --asset-id.
        machine: collects this machine's OS packages (Windows, Linux; no vulnerability lookup, no report) and sends them. No earlier
                 scan is needed. On macOS it sends the packages of the latest saved scan.
`;

const isLoopback = (host) => /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$/i.test(host);

function osUser() {
  try { return os.userInfo().username || ''; } catch { return process.env.USER || process.env.USERNAME || ''; }
}

async function join(args, { out, err, fetchImpl }) {
  const link = args.find((a) => !a.startsWith('-'));
  const flags = args.filter((a) => a.startsWith('-'));
  if (flags.length) { err(`ubel-console join: unknown option ${flags[0]}`); return 2; }
  if (!link || args.filter((a) => !a.startsWith('-')).length > 1) { err('Usage: ubel-console join <url>'); return 2; }

  let target;
  try { target = parseJoinUrl(link); } catch (e) { err(`ubel-console join: ${e.message}`); return 2; }
  if (target.scheme === 'http' && !isLoopback(target.domain)) err(`warning: ${target.domain} is reached over plain http: the API key will cross the network unencrypted`);

  let os_name, os_version;
  try { const m = getOSMetadata(); os_name = m.os_name || os.type(); os_version = m.os_version || os.release(); } catch { os_name = os.type(); os_version = os.release(); }
  const { machine_id } = machineFor();   // $HOME/.ubel/ubel_machine.json: the id every report of this machine carries
  const username = osUser();             // the user who joins this machine

  let joined;
  try {
    joined = await joinMachine(link, { machine_id, name: os.hostname(), username, os_name, os_version }, { fetch: fetchImpl });
  } catch (e) {
    if (e instanceof MinervaError && e.status === 404) err('ubel-console join: the link is unknown, already used, expired, or its member left the team or became read-only. Ask for a new one.');
    else err(`ubel-console join: ${e.message}`);
    return 1;
  }
  // the credentials live in a folder named after the organization: without a usable id there is nowhere to keep them
  if (!isValidOrgId(joined.org_id)) {
    err(`ubel-console join: the console did not return a usable organization id (${joined.org_id ? `"${joined.org_id}"` : 'none'}), so the key could not be saved.`);
    err('The link is now used up: ask for a new one.');
    return 1;
  }

  const previous = currentOrgId();
  const orgLabel = `${joined.org_name || joined.org_id}${joined.org_slug ? ` (${joined.org_slug})` : ''}`;
  let file;
  try {
    file = saveCredentials({
      domain: joined.domain, scheme: joined.scheme, token: joined.api_key, machine_id: joined.machine_id || machine_id, username: username || null,
      org_id: joined.org_id, org_name: joined.org_name || null, org_slug: joined.org_slug || null,
    });
    setCurrentOrg(joined.org_id);
  } catch (e) {
    err(`ubel-console join: joined, but the key could not be saved to ${credentialsPath(joined.org_id)}: ${e.message}`);
    err('The link is now used up: ask for a new one once the folder is writable.');
    return 1;
  }
  out(`Joined ${orgLabel} [${joined.org_id}] at ${joined.domain} as machine ${joined.machine_id || machine_id}${username ? `, user ${username}` : ''}.`);
  out(`Credentials saved to ${file}`);
  out(`${joined.org_name || joined.org_id} is now the current organization${previous && previous !== joined.org_id ? ` (instead of ${previous})` : ''}.`);
  out('Every report the ubel-* scanners write will now also be sent to this console. See "ubel-console list" and "ubel-console switch <org_id>".');
  return 0;
}

function list(args, { out, err }) {
  if (args.length) { err('Usage: ubel-console list'); return 2; }
  const orgs = listOrgs();
  if (!orgs.length) {
    if (!currentOrgId() && loadCredentials()) {
      out(`No organization joined with this version. The credentials in ${legacyCredentialsPath()} (written by an earlier version) are still used: run "ubel-console join <url>" to move to the per-organization layout.`);
    } else out('No organization joined. Use "ubel-console join <url>" with the invitation link of the console.');
    return 0;
  }
  const w = (k) => Math.max(...orgs.map((o) => String(o[k] ?? '-').length));
  const wi = Math.max(w('org_id'), 'ORG ID'.length), wn = Math.max(w('org_name'), 'NAME'.length), ws = Math.max(w('org_slug'), 'SLUG'.length);
  out(`  ${'ORG ID'.padEnd(wi)}  ${'NAME'.padEnd(wn)}  ${'SLUG'.padEnd(ws)}  CONSOLE`);
  for (const o of orgs) out(`  ${o.org_id.padEnd(wi)}  ${(o.org_name ?? '-').padEnd(wn)}  ${(o.org_slug ?? '-').padEnd(ws)}  ${o.domain}${o.current ? ' (current)' : ''}`);
  if (!orgs.some((o) => o.current)) out('None of them is current: use "ubel-console switch <org_id>".');
  return 0;
}

function switchOrg(args, { out, err }) {
  const ids = args.filter((a) => !a.startsWith('-'));
  if (args.length !== 1 || ids.length !== 1) { err('Usage: ubel-console switch <org_id>'); return 2; }
  const id = ids[0];
  if (!isValidOrgId(id)) { err(`ubel-console switch: "${id}" is not an organization id`); return 2; }
  let c;
  try { c = setCurrentOrg(id); } catch (e) {
    err(`ubel-console switch: ${e.message}. Joined organizations: run "ubel-console list".`);
    return 1;
  }
  out(`Current organization: ${c.org_name || id}${c.org_slug ? ` (${c.org_slug})` : ''} [${id}] at ${c.domain}.`);
  out('Every report the ubel-* scanners write will now be sent to this console.');
  return 0;
}

function leave(args, { out, err }) {
  const ids = args.filter((a) => !a.startsWith('-'));
  if (args.length !== 1 || ids.length !== 1) { err('Usage: ubel-console leave <org_id>'); return 2; }
  const id = ids[0];
  if (!isValidOrgId(id)) { err(`ubel-console leave: "${id}" is not an organization id`); return 2; }
  let r;
  try { r = leaveOrg(id); } catch (e) {
    err(`ubel-console leave: ${e.message}. Joined organizations: run "ubel-console list".`);
    return 1;
  }
  const c = r.creds;
  out(`Left ${c.org_name || id}${c.org_slug ? ` (${c.org_slug})` : ''} [${id}] at ${c.domain}: its credentials were deleted from this machine.`);
  if (r.wasCurrent) {
    const rest = listOrgs();
    out(rest.length ? 'It was the current organization: reports are no longer sent anywhere. Use "ubel-console switch <org_id>" to pick another one.' : 'It was the current organization and the last one joined: reports are no longer sent to any console.');
  }
  out('The machine\'s API key is still valid in the console: revoke it there (Settings > Access Tokens) to cut the machine off.');
  return 0;
}

const SYNC_USAGE = 'Usage: ubel-console sync asset [--asset-id <id>] | ubel-console sync machine';

async function sync(args, { out, err, fetchImpl, cwd }) {
  const [what, ...rest] = args;
  const withId = what === 'asset' && rest.length === 2 && rest[0] === '--asset-id';
  if (!['asset', 'machine'].includes(what) || (rest.length && !withId)) { err(SYNC_USAGE); return 2; }
  if (withId && !isValidAssetId(rest[1])) { err(`ubel-console sync: "${rest[1]}" is not an asset id`); return 2; }

  const creds = loadCredentials();
  if (!creds) { err('ubel-console sync: this machine has not joined a console, or no organization is current. See "ubel-console list".'); return 1; }
  const { machine_id } = machineFor();
  if (!machine_id) { err('ubel-console sync: this machine has no id ($HOME/.ubel/ubel_machine.json cannot be written)'); return 1; }

  let asset_id = machine_id, asset_name;
  if (what === 'asset') {
    const ubelDir = path.join(cwd, '.ubel');
    // an existing asset follows its folder as a scan would (another branch is another asset); none is created here
    // --asset-id names an asset the console already has; the folder's own one is sent with its name, so a new one gets registered
    const own = withId ? null : readAsset(ubelDir) && ensureAsset(ubelDir);
    asset_id = withId ? rest[1].trim().toLowerCase() : own?.asset_id;
    asset_name = own?.asset_name;
    if (!asset_id) { err(`ubel-console sync: ${cwd} has no asset (.ubel/ubel_asset.json). Run it in a scanned repository, or give --asset-id <id>.`); return 1; }
    if (asset_id === machine_id) { err('ubel-console sync: that asset is this machine: use "ubel-console sync machine".'); return 1; }
  }

  let r;
  try {
    const client = new MinervaClient(creds, { fetch: fetchImpl });
    r = what === 'asset' ? await syncRepoWatchlist(client, { asset_id, asset_name, machine_id }, cwd) : await syncMachineWatchlist(client, machine_id);
  } catch (e) {
    err(`ubel-console sync: ${e.message}`);
    return 1;
  }
  if (!r.domain) out(`Nothing sent: the console's key names no watchlist domain for asset ${asset_id}.`);
  else if (r.already) out(`${r.domain} already has this report of asset ${asset_id} (${r.scan_type}).`);
  else out(`Watchlist synced: ${r.packages} package${r.packages === 1 ? '' : 's'} of asset ${asset_id} (${r.scan_type}) sent to ${r.domain}.`);
  return 0;
}

/** @returns {Promise<number>} the exit code */
export async function main(argv = process.argv.slice(2), { out = console.log, err = console.error, fetchImpl = globalThis.fetch, cwd = process.cwd() } = {}) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') { out(HELP); return cmd ? 0 : 2; }
  if (cmd === 'join') return join(rest, { out, err, fetchImpl });
  if (cmd === 'list') return list(rest, { out, err });
  if (cmd === 'switch') return switchOrg(rest, { out, err });
  if (cmd === 'leave') return leave(rest, { out, err });
  if (cmd === 'sync') return sync(rest, { out, err, fetchImpl, cwd });
  err(`ubel-console: unknown command "${cmd}"\n`);
  err(HELP);
  return 2;
}
