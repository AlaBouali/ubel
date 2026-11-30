# Canonical report — the contract (schema 0.1.0)

Every UBEL scanner (SCA, SAST / malware, cloud, vm, k8s, runtime, EASM, mobile / binary / package / MCP) writes the same canonical
JSON. `canonical/index.js toCanonical()` runs each family's adapter and then `common.js normalizeReport()`, so everything below holds for
**every** report, whatever the family. The machine-readable form is `../schemas/0.1.0.json` (JSON Schema 2020-12). A consumer (an API, the dashboard) can ingest, link and triage a report without reading any
`details` object; `details` is the module's own record, kept for the module's own views and for humans.

## Root

| Key | Type | Notes |
|---|---|---|
| `schema` | string | `"0.1.0"` |
| `metadata` | object | `scan_info`, `tool_info`, `environment`, `git_metadata` (same keys for every family) |
| `policy` | object | see **Policy** |
| `findings` | array | see **Finding** |
| `inventory` | array | see **Inventory entry** |
| `scopes` | array | see **Scope** |
| `stats` | object | `findings` / `inventory` counts (`counts.js`), `source` (the module's own stats), family blocks |
| `diffs` | object \| null | the module's own comparison with its previous run (format differs per family: treat it as details), plus `diffs.canonical` (below) whenever a previous report exists |
| `threat_intel` | object \| null | KEV / EPSS feed status; null for scanners without advisories |
| `compliance_summary`, `executive_summary` | object \| null | family-specific |

`metadata.scan_info.is_blocked` is `!policy.decision.allowed`. `metadata.scan_info.scan_family` says which translator produced the report:
`sca` · `sast` (SAST and malware) · `cloud` · `posture` (vm, k8s) · `runtime` · `easm` · `appscan` (mobile, binary, package) · `mcp` (ubel-mcp-client, ubel-mcp-server); `scan_type`
next to it is the tool (`npm`, `analyze`, `url`, `mobile` …). Route on `scan_family`.

## Finding

| Key | Type | Guarantee |
|---|---|---|
| `finding_id` | 32-hex string | **Unique in the report and stable across scans**: derived from what the finding is and what it is about, never from a line number, a pid, a count or a position. The same issue on the same thing has the same id in the next scan, so triage state (assignee, status, comments) can be keyed on it. Two findings that would share an id (the same rule firing twice at the same place) are numbered in report order; the first keeps the plain id. |
| `rule_id` | string | the check / rule / advisory rule (`<advisory>-<ecosystem>-<name>@<version>` for a dependency advisory, in every family) |
| `title` | string | |
| `affected_component_id` | string | **never null**; with `affected_component_type` it is always an inventory entry of the same report |
| `affected_component_type` | string | the type of that inventory entry |
| `affected_component_name` | string | display name (can be more specific than the inventory name, e.g. `file:line`) |
| `severity` | string | `critical` · `high` · `medium` · `low` · `info` · `unknown` |
| `confidence` | string \| null | `high` · `medium` · `low`; null when the scanner gives none |
| `violate_policy` | bool \| null | true / false against the run's gate; null when no gate applies; always false for an observation |
| `status` | string | `reachable` · `non reachable` · `false positive` |
| `type` | string | `vuln` · `mal` · `secret` · `misconfig` · `hardening` · `integrity` · `sc_vuln` · `sc_infection` · `behavior` · `exposure` · `license` · `coverage` (`types.js`) |
| `observation` | bool | true for something normal or informative (passed check, capability, open port, coverage gap): never an alarm, never a policy violation |
| `details` | object | the module's own record |

How each family derives `finding_id` is written at the top of its adapter (`adapters/*.js`). Across families: the same advisory on the
same package (`sha256("<advisory>-<ecosystem>-<name>@<version>")`) has the same id in the SCA, EASM and app-scan reports.

## Inventory entry

| Key | Type | Guarantee |
|---|---|---|
| `component_id` | string | **unique in the report** (an id two types would share becomes `<type>:<id>` for the second) and stable across scans |
| `component_name` | string | |
| `type` | string | `dependency`, `application`, `code`, `file`, `url`, `domain`, `ip`, `network_service`, `host`, `container`, `cloud_resource`, `cloud_region`, `cloud_account`, `cloud_provider`, `kubernetes_resource`, `kubernetes_cluster`, `api`, `process`, `artifact`, `scan_target` … An MCP report (`scan_family` `mcp`) has exactly three: `remote_mpc_server` (id = the server's URL), `remote_mpc_tool` (id = `<server url>:<tool>` or `<server url>:<tool>/<parameter>`) and `code_mcp_component` (id = the chunk id, as in SAST / malware) |
| `status` | string | the module's own word, unchanged (`vulnerable`, `misconfigured`, `non_compliant`, `running`, `open` …) |
| `state` | string | the same words for every family: `affected` · `infected` · `clean` · `partial` · `not_assessed` · `filtered` · `present` (meanings: `counts.js INVENTORY_NORMAL_STATES`) |
| `violate_policy` | bool \| null | true when a finding about it violates the gate (or the engine says so); false when assessed and nothing violates; null when not evaluated |
| `finding_count` | number | findings about it, observations and false positives aside |
| `parent_component_id` | string \| null | the inventory entry it belongs to (API → app, socket → process / host, chunk → file, resource → region / account / provider, URL → host …); always an id of the same report |
| `details` | object | the module's own record |

Filter on `state`; show `status` when the module's own word helps.

## Scope

`{ scope_id, type, name, status, details }`: what was scanned. `scope_id` is `sha256("scope", type, name)` (numbered if repeated), `status`
is a string or null (`scanned`, `partial`, `skipped`, `error`, the module's own word), everything else is in `details`.

## Policy

`{ gate, decision, flags, … }`

* `gate`: null when no gate was set, otherwise `{ fail_on, severity_threshold, … }`:
  * `fail_on` is always text: `"high"`, `"3:high"` (more than 3 at high or above), `"none"`, or a SAST / malware mode (`"any"`,
    `"valid"`, `"exploitable"`, `"confirmed"`), whether the run recorded a string or a parsed `--fail-on`.
  * `severity_threshold` is the severity it blocks at, or null when the gate is not a severity.
  * Further keys: `mode` / `count` of a parsed `--fail-on`; SCA's full policy (`block_kev`, `epss_threshold` …).
* `decision`: `{ allowed, reason, source }`; `source` is `engine` when the scanner decided (SCA), `findings` when it is derived from
  `violate_policy`.
* `flags`: the run's options (`{}` when none). Further keys are family-specific (`profile`, `checks`, `engine`, `limits`, `analysis` …).

## Family-specific blocks (treat like `details`)

These are kept as each module writes them, and their shape differs per family. Show them; don't build cross-family logic on them:

* `diffs`: the module's own comparison with its previous run, plus `diffs.canonical`: the uniform one (below).
* `compliance_summary`, `executive_summary`.
* `stats.source`, and the optional `stats` blocks: `coverage`, `compliance_posture` (vm / k8s / runtime), `runtime_summary`,
  `findings_summary` (SCA), `notes` (app scans). `stats.findings` and `stats.inventory` are uniform.
* `policy` keys after `gate` / `decision` / `flags`: `profile` and `checks` (vm / k8s / runtime), `engine` (SAST), `targets` and
  `allow_private` (EASM), `limits` and `analysis` (app scans). `flags` is always an object, but its keys are the run's own options.
* The values of `scan_info.scan_type` / `scan_scope`, inventory `status`, and finding `rule_id`: they are the module's own words.
  Use `scan_family`, inventory `state`, and finding `type` instead.

## Following a finding across scans

Key triage state on `finding_id`. Between two reports of the same asset (`metadata.scan_info.asset_id`): ids in both = still open, only
in the newer = new, only in the older = fixed. The same works for `component_id` and `scope_id`.

`diffs.canonical` is that comparison, written by the scanner for every scan type, over **every** finding of the report (observations and false
positives included, whatever the severity): `{ basis: "finding_id", previous: { report_id, generated_at, bundle }, counts, new: [], existing: [], fixed: [] }`.
`new` + `existing` is always exactly `findings.length` (the Findings tab's count), and `counts.by_severity[<level>]` holds `{ new, existing, fixed }`
for each level (`infection` for `sc_infection` findings), so a dashboard can read the numbers without walking the lists. Each entry is
`{ finding_id, rule_id, title, severity, type, status, observation, affected_component_name }`; `fixed` entries come from the previous report.
It is absent when there is no previous report of the same asset. The Diffs tab draws its severity cards from it.
