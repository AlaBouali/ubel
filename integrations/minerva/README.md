# integrations/minerva

Minerva is the console for UBEL. It is optional: every UBEL scanner works the same without it, and nothing is sent anywhere unless you join a console.

To connect a machine, use the invitation link the console gives you:

```
ubel-console join <url>
```

The machine's id and the name of the user who joins are sent to the console, which answers with the organization (id, name, slug). The credentials are saved in `$HOME/.ubel/console/<org_id>/credentials.json` (with the organization's id, name and slug), and that organization becomes the current one: the reports are sent to its console.

```
ubel-console list              # the joined organizations; the current one is marked "(current)"
ubel-console switch <org_id>   # make another joined organization the current one
ubel-console leave <org_id>    # leave an organization: its credentials are deleted from this machine
```

`leave` only forgets the credentials on this machine; the machine's API key is not revoked, so revoke it in the console (Settings > Access Tokens) to cut the machine off for good. If the organization was the current one, none is current afterwards and no report is sent until you `switch` or `join`.

The console runs one scan at a time per organization, machine, asset and scan type, and refuses another. `--force-console` (any UBEL scanner CLI, any position) cancels the one that holds that lock and starts this scan:

```bash
ubel-sast --force-console
```

The cancelled scan keeps its local report, but the console refuses its upload. With a plain access token (not a machine's key), all such tokens of the organization share the lock.

To update a watchlist without a full scan:

```
ubel-console sync asset                    # in a repository: its dependencies, to the asset of the folder
ubel-console sync asset --asset-id <id>    # the same dependencies, to another repository asset
ubel-console sync machine                  # this machine as an asset (its asset id is the machine id)
```

UBEL makes a report id and the console issues a key for it (`POST /api/v1/refresh_watchlist`, with the machine's API key, the asset id, the machine id, the report id and the scan type). The key carries the organization's watchlist domain, and the packages go there. Nothing is sent when it names none.

- `sync asset` is for repositories / code bases only, not mobile, binary, MCP or other scans. It collects the dependencies of the current folder as `ubel-npm health` does (every ecosystem, no OS packages, so they must be installed), with no vulnerability lookup and no report, and fills the asset's `sca` list.
- `sync machine` collects the OS packages of this machine (Windows, Linux), with no vulnerability lookup and no report, so no earlier scan is needed. It replaces the list the machine's scans already fill: `os_sca`, or `sca` when the only saved report is `sca` (as `ubel-apt` / `-dnf` / `-yum` write). On macOS it sends the packages of the latest saved scan.

### What is sent to the watchlist

A JSONL file (`Content-Type: application/x-ndjson`): one JSON object per line, one line per package. It is sent with a pushed report and by both `sync` commands.

```json
{"id":"pkg:npm/%40babel/core@7.24.0","name":"@babel/core","version":"7.24.0","ecosystem":"npm","license":"MIT"}
{"id":"cpe:2.3:a:python:python:3.12.4:*:*:*:*:*:*:*","name":"python","version":"3.12.4","ecosystem":"windows","license":"PSF-2.0"}
```

| Field | Value |
|---|---|
| `id` | The purl or CPE the package is looked up by. Never repeated. |
| `name` | The package's name. For an OS package, the source package's name; for a WordPress plugin or theme, its slug; for a package EASM recognized on a web page, the purl's name. |
| `version` | The version in `id`, percent-decoded. |
| `ecosystem` | `npm`, `python`, `java`, `ubuntu`, `windows`, `wordpress_plugin`, … (can be empty). |
| `license` | An SPDX expression, normalized by `sca/license_checker.js` (`Apache 2.0` → `Apache-2.0`, `GPLv2+` → `GPL-2.0-or-later`). Empty when unknown or unreadable. npm's `UNLICENSED` is `Proprietary`. An identifier the normalizer does not know is kept as written. When binary packages share a source package, their licenses are joined with `AND`. |

### What is sent to the findings service

The findings of an SCA report (`sca`, `os_sca`, `docker_sca`, `agent_sca`, `<editor>_sca`), after it is pushed, to the domain the scan's `UBEL-KEY` names in `assigned_findings_domain` (`POST /v1/findings`, header `UBEL-KEY`). Nothing is sent when it names none, for firewall, secrets-only or license-only reports, or for a scan that did not look for vulnerabilities. A report with no findings is sent too, as an empty file.

The key says which finding types may go:

| Claim | Default (claim absent) | Sent |
|---|---|---|
| `sending_licences_findings` | `false` | `license` findings only when `true`, whatever the lists say |
| `allowed_findings_types` | `["all"]` | every type with `all`, else only those listed |
| `excluded_findings_types` | `[]` | never those listed, even when allowed |

A finding that is not sent has no state line either, and its advisory is left out of the recommended upgrades; no upgrade is sent when neither `sc_vuln` nor `sc_infection` may go. The filter is about the findings service only: the saved report and its zip hold every finding.

One JSON object per line. One line per finding:

```json
{"finding_id":"…","rule_id":"…","affected_component_id":"pkg:npm/lodash@4.17.20","affected_component_name":"lodash (npm) : 4.17.20","affected_component_type":"dependency","severity":"high","confidence":"high","violate_policy":true,"status":"reachable","type":"sc_vuln","observation":false,"is_ignored":false,"ignoring_reason":null,"fixes":[{"version":"4.17.21","recommended":true,"compatibility_level":"high"}]}
```

Then one line per package or dependency with recommended versions (the engine's `suggested_fixes`):

```json
{"component_id":"pkg:npm/lodash@4.17.20","component_name":"lodash (npm) : 4.17.20","component_type":"dependency","recommendations":[{"version":"4.17.21","range":"4.17.x","scope":"minor","count":2,"vulnerabilities":["GHSA-…"]}]}
```

The engine plans upgrades for policy-violating findings only, so `count` and `vulnerabilities` are about those.

The fields are those of the canonical report (`canonical/SCHEMA.md`). `fixes` is the advisory's ranked fix versions (`fix_versions_ranked`), for `sc_vuln` and `sc_infection` findings; it is empty for the others (secrets, licenses). `is_ignored` is `true` for a finding on the ignore list: it is still sent, with its `fixes` and `violate_policy: false`. `ignoring_reason` is the reason given on the ignore list, `null` for a finding that is not ignored. No prose is sent apart from `ignoring_reason`: the console words the advice in the reader's language. The report, organization, asset and machine ids come from the key.

After the findings, a second JSONL file goes to the same service (`POST /v1/finding-states`): one line per finding, saying how it compares with the previous report.

```json
{"report_id":"…","asset_id":"…","org_id":"…","machine_id":"…","finding_id":"…","rule_id":"GHSA-…-npm-lodash@4.17.20","affected_component_id":"pkg:npm/lodash@4.17.20","affected_component_name":"lodash (npm) : 4.17.20","affected_component_type":"dependency","severity":"high","type":"sc_vuln","finding_state":"new"}
```

`finding_state` is read from the canonical report's `diffs.canonical`: `new`, `unchanged` (its `existing`) or `fixed`. A first scan marks every finding `new`. A partial scan sends no `fixed` line. The four ids are the ones of the `UBEL-KEY`.

If the console is unreachable or refuses a report, the scanner prints a warning and carries on: reports are always saved locally and the exit code does not change.
