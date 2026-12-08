'use strict';
// integrations/minerva — Minerva (the UBEL Console): its HTTP API, the saved credentials, and the push of a finished report.
//   client.js        the API (scans, upload-url, PUT to the bucket, complete, report status, join)
//   credentials.js   $HOME/.ubel/console/credentials.json
//   report.js        canonical report → the `complete` body, and the whole push (then the machine's latest zip is replaced)
//   baseline.js      the machine's latest zip from the console, in memory, as the baseline of the diffs
//   cli.js           `ubel-console join <url>`
export { MinervaClient, MinervaError, joinMachine, parseJoinUrl, sha256Hex, MAX_ZIP_BYTES } from './client.js';
export { loadCredentials, saveCredentials, credentialsPath, isValidDomain } from './credentials.js';
export { reportToConsole, pushReport, buildCompletePayload, canonicalFromEntries, latestZipFromEntries } from './report.js';
export { remoteBaseline, forgetLatest } from './baseline.js';
