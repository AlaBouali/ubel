'use strict';
// integrations/minerva/cli.js — `ubel-console`, the command line of the console integration.
//
//   ubel-console join <url>     use the invitation link of Minerva's *Machines* page: sends this machine's id, receives the machine's API
//                               key, and saves the console's domain and that key in $HOME/.ubel/console/credentials.json.
//                               From then on every report any ubel-* scanner writes is also sent to that console.
//
// Exit codes: 0 done · 1 the console refused or could not be reached · 2 usage.
import os from 'node:os';
import { joinMachine, MinervaError, parseJoinUrl } from './client.js';
import { credentialsPath, saveCredentials, loadCredentials } from './credentials.js';
import { machineFor } from '../../sca/report_naming.js';
import { getOSMetadata } from '../../sca/os_metadata.js';
import { readPkg } from '../../canonical/common.js';

const HELP = `ubel-console ${readPkg().version ?? ''}

Usage:
  ubel-console join <url>    Join the console that issued this invitation link
  ubel-console --help        This text

join: <url> is the single-use invitation link shown by the console (Machines > Add a machine),
      https://<host>/api/v1/machines/join/<secret>. The machine's id is sent to the console; the API key it
      returns is saved, with the console's domain, in ${credentialsPath()}.
      While that file exists, every report a ubel-* scanner writes is also uploaded to the console.
`;

const isLoopback = (host) => /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$/i.test(host);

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

  const before = loadCredentials();
  let joined;
  try {
    joined = await joinMachine(link, { machine_id, name: os.hostname(), os_name, os_version }, { fetch: fetchImpl });
  } catch (e) {
    if (e instanceof MinervaError && e.status === 404) err('ubel-console join: the link is unknown, already used, expired, or its member left the team or became read-only. Ask for a new one.');
    else err(`ubel-console join: ${e.message}`);
    return 1;
  }

  let file;
  try {
    file = saveCredentials({ domain: joined.domain, scheme: joined.scheme, token: joined.api_key, machine_id: joined.machine_id || machine_id, org_id: joined.org_id });
  } catch (e) {
    err(`ubel-console join: joined, but the key could not be saved to ${credentialsPath()}: ${e.message}`);
    err('The link is now used up: ask for a new one once the folder is writable.');
    return 1;
  }
  out(`Joined ${joined.domain} as machine ${joined.machine_id || machine_id}${joined.org_id ? ` (organization ${joined.org_id})` : ''}.`);
  out(`Credentials saved to ${file}`);
  if (before && before.domain !== joined.domain) out(`(they replace the ones for ${before.domain})`);
  out('Every report the ubel-* scanners write will now also be sent to this console.');
  return 0;
}

/** @returns {Promise<number>} the exit code */
export async function main(argv = process.argv.slice(2), { out = console.log, err = console.error, fetchImpl = globalThis.fetch } = {}) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') { out(HELP); return cmd ? 0 : 2; }
  if (cmd === 'join') return join(rest, { out, err, fetchImpl });
  err(`ubel-console: unknown command "${cmd}"\n`);
  err(HELP);
  return 2;
}
