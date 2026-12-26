# UBEL — Unified Bill / Enforced Law
### Node.js-Packaged Supply-Chain Security CLI

Ubel resolves dependencies, generates PURLs, scans them through [OSV.dev](https://osv.dev) and [NVD](https://nvd.nist.gov/), and enforces configurable security policies at install-time to block supply-chain attacks before they reach production.

This document's core is the `<engine> <mode>` firewall/SCA surface across every ecosystem shipped in the `@arcane-spark/ubel-node` package: **Node.js** (npm, pnpm, bun, yarn), **PHP** (Composer), **Rust** (Cargo), **Python** (pip, uv, pipx, conda, poetry), and the **Linux host** (apt, dnf, yum). They share one engine, one policy format, and one report format — the differences are called out inline wherever a given mode, flag, or guarantee doesn't carry over identically across ecosystems. `health` scans additionally read **Go, Java (Maven), Ruby (Bundler), C# / .NET (NuGet), Swift (SwiftPM / Carthage) and Flutter / Dart (pub)** projects when run full-stack (the default for `health` on npm/pnpm/bun/yarn/composer, and always for `ubel-docker`, `ubel-agent`, `ubel-cicd` and `ubel-license`) — see [Full-stack monorepo scanning](#full-stack-monorepo-scanning); those ecosystems have no firewall (`check` / `install`). The fixed-configuration and standalone binaries (`ubel-docker`, `ubel-agent`, `ubel-cicd`, `ubel-platform`, `ubel-secrets`, `ubel-license`) are also documented below, each in their own section — and so is `ubel-resbom`, which re-scans an SBOM UBEL wrote earlier instead of scanning a project (see [Re-scanning an SBOM](#re-scanning-an-sbom-ubel-resbom)).

---

## Features

- Full dependency resolution with PURL generation via lockfile dry-run (npm/pnpm/bun/composer) or native dry-run (pip/pipx via `pip install --dry-run --report`; uv via `uv pip install --dry-run`; conda via `conda create --dry-run --json` against a scratch prefix; poetry via `poetry add --lock` in a scratch copy of the project, reading the resulting `poetry.lock`; cargo via `cargo add` + `cargo update --workspace` in a scratch copy of the project; apt/dnf/yum via each manager's own simulate/assume-no flag)
- Querying authoritative vulnerability sources in real time, allowing newly published advisories to be detected immediately without waiting for scheduled database refreshes unlike the competitors.
- OSV.dev vulnerability scanning via batched API queries and NVD's APIs
- Concurrent vulnerability enrichment (CVSS, fix recommendations, references)
- **Exploit intelligence** — every vulnerability is checked against the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog and scored with [FIRST EPSS](https://www.first.org/epss/); policy blocks KEV entries and anything at or above an EPSS threshold, and a feed outage never aborts the scan (see [Exploit Intelligence](#exploit-intelligence-kev--epss))
- Policy engine — block/allow by severity threshold, unknown-severity packages, CISA KEV membership, EPSS score, and (on `health` scans) license risk
- Malicious package (infection) detection — always blocked regardless of policy
- `check` mode — dry-run resolution and scan with no side effects
- `install` mode — scan-gate before installation; blocks if policy violated
- `health` mode — scan the current project's installed dependencies
- **Pre-commit hook** — `install-hook` / `uninstall-hook` modes wire up the single ubel git pre-commit hook: a secrets scan of the staged changes on every commit, plus a dependency scan (`<engine> health`, no OS scan) on every commit, so a bad change is blocked at `git commit` time rather than after it lands (see [Pre-commit Hook](#pre-commit-hook))
- Atomic lockfile revert — originals are always restored on violation or error (npm/pnpm/bun/composer only — pip/uv/pipx/conda/apt/dnf/yum have no lockfile to revert, and cargo and poetry resolve in a scratch copy so the project is never modified before the scan passes — poetry's `install` also restores the original `pyproject.toml`/`poetry.lock` if the real install fails; see [Firewall Mechanics](#firewall-mechanics))
- Disk-based lockfile backup under `.ubel/lockfiles/<timestamp>/` with manual recovery on failure (npm/pnpm/bun/composer only)
- Dependency graph with introduced-by and parent tracking (all ecosystems except `uv`- and `conda`-sourced firewall scans, which report a flat package list — see [Firewall Mechanics § uv](#uv) and [§ conda](#conda); Swift and Flutter/Dart lockfiles don't record a dependency graph either, so those packages have no edges)
- Automatic report generation: **JSON** + **HTML** + **SBOM** (CycloneDX) + **SARIF** per scan, named `<file_name>.<tag>.<ext>` (e.g. `latest.sca.json`, `latest.sca.cdx.json`; tags: `sca` and `docker_sca` for `health` scans, `os_sca` for host-OS health scans, `agent_sca` for `ubel-agent`, `vscode_sca` / `cursor_sca` / `vscodium_sca` for editor-extension scans, `<engine>_firewall` for `check`/`install` runs, `licenses`, `secrets`), plus `latest.<tag>.*` convenience links. Not every tag gets every format — SARIF is written only for `sca` / `docker_sca` / `agent_sca` / `<editor>_sca`, and `licenses` / `secrets` get JSON + HTML only; see [File naming](#file-naming-the-tag). The JSON and HTML are the **canonical report** — one format for every UBEL scanner, see [The report: canonical JSON](#the-report-canonical-json); the engine's own report object is an in-memory intermediate and is never saved. For historic tracking, a zipped snapshot of these reports is generated and saved, too.
- **Diffs between scans** — `health` reports compare dependencies, vulnerabilities, secrets and per-compliance-framework findings with the asset's previous report of the same type (new / unchanged / removed), in the report's `diffs` block and its Diffs tab, for PURL and Windows (CPE) components alike; see [Diffs against the previous report](#diffs-against-the-previous-report)
- Zero external runtime dependencies (Node.js stdlib only)
- Complete compliant, and enriched SBOM Cyclonedx v1.6 files with full dependencies and vulnerabilities data in VEX
- Complete compliant, and enriched SARIF v2.1.0 files
- **Reachability analysis** — each vulnerability is annotated with a heuristic reachability assessment derived from package type, scope, dependency depth, attack vector, and import-scan confirmation for the ecosystems listed under [Import scan coverage](#import-scan-coverage) (see [Reachability Analysis](#reachability-analysis))
- **Secrets detection** — Trivy's ported ruleset plus UBEL's own rules for vendors Trivy's current upstream doesn't cover (see [Secrets Detection](#secrets-detection)), included in every `health`-mode scan by default (never in `check`/`install`) and runnable standalone via `ubel-secrets`
- **License compliance** — every package's declared license is normalized (SPDX expressions, free text, npm's `UNLICENSED` proprietary marker vs. the SPDX `Unlicense` public-domain license, missing/`unknown` values) and checked against the OSI-approved license list, with a derived risk rating; included by default on every `health`-mode scan (see [License Compliance](#license-compliance))
- **Executive summary** — every JSON and HTML report opens with a plain-language overview for non-technical readers: overall risk rating, policy verdict, key numbers, key findings (including weaknesses already exploited in real attacks), the components to fix first, and prioritized recommended actions (see [Executive Summary](#executive-summary))
- **Recommended package-level fixes** — for every package, UBEL works out which versions to upgrade to, grouped per version range (stay on your current minor line, or move to a newer minor/major), picking the fewest and highest versions that clear the most vulnerabilities that violate your policy, and lists whichever of those have no fix at all (see [Recommended Package Fixes](#recommended-package-fixes))
- **OS package release matching** — advisories for OS packages (`deb` / `rpm` / `apk`) are verified against the distro release the package is installed on, so an AlmaLinux 8 package is not flagged for AlmaLinux 9 or 10 errata; every OS-package vulnerability and suggested fix carries a `high` / `medium` / `low` release-confidence level (see [OS Package Release Matching](#os-package-release-matching))
- **Compliance framework mapping** — every vulnerability and secrets finding is mapped onto OWASP Top 10, PCI DSS, HIPAA, SOC 2, ISO/IEC 27001, NIST SP 800-53, GDPR, and CIS Controls v8, with a report-level per-framework/per-control finding-count summary; included by default in every scan, across JSON, HTML, and SARIF (see [Compliance Framework Mapping](#compliance-framework-mapping))
- **Re-scan a saved SBOM** — `ubel-resbom <sbom.cdx.json>` reads the components and dependency graph out of an SBOM UBEL generated earlier and runs the whole pipeline again (OSV/NVD, KEV/EPSS, policy, suggested fixes, executive summary, JSON / HTML / SBOM / SARIF) against today's advisories — no project, lockfile or package manager needed, nothing installed. Use it to find out whether a release you already shipped has become vulnerable since it was scanned (see [Re-scanning an SBOM](#re-scanning-an-sbom-ubel-resbom))
- **Fill an SBOM with vulnerabilities** — `ubel-sbom <sbom.cdx.json>` writes the known vulnerabilities of an SBOM's components (any CycloneDX JSON, not only UBEL's) into the SBOM's own `vulnerabilities` array, each with CISA KEV and FIRST EPSS data — looked up by purl (OSV), by CPE (NVD) only when a component has no usable purl — and writes nothing else: no reachability, policy or report files (see [Filling an SBOM with vulnerabilities](#filling-an-sbom-with-vulnerabilities-ubel-sbom))

---

## Installation

```bash
npm install -g @arcane-spark/ubel-node
```

After installation, the following entry-point binaries are available:

| Binary | Package Manager |
|---|---|
| `ubel-npm` | npm |
| `ubel-pnpm` | pnpm |
| `ubel-bun` | bun |
| `ubel-composer` | Composer (PHP) |
| `ubel-yarn` | yarn — `health`, plus a `check`-only firewall that **requires `yarn.lock`** (no `install` mode); see [Firewall Mechanics § Lockfile-required engines](#lockfile-required-engines) |
| `ubel-pip` | pip — `health`/`check`/`install`, plus CLI-tool isolation via `ubel-pipx` below |
| `ubel-uv` | uv — same `health`/`check`/`install` shape as `ubel-pip`, driven by `uv` instead; see note below |
| `ubel-conda` | conda — same eight modes as `ubel-pip`; `check`/`install` driven by `conda create --dry-run`; see note below and [Firewall Mechanics § conda](#conda) |
| `ubel-poetry` | Poetry — same eight modes as `ubel-pip`; `check`/`install` driven by `poetry add --lock` in a scratch copy of the project; see note below and [Firewall Mechanics § poetry](#poetry) |
| `ubel-cargo` | Cargo (Rust) — `health`/`check`/`install` plus `threshold`/`block-unknown` (`init` only creates the [asset id](#asset-id-ubel_assetjson)); `check`/`install` resolve in a scratch copy of the project; see note below and [Firewall Mechanics § cargo](#cargo) |
| `ubel-bundle` | Bundler (Ruby) — `check` requires `Gemfile.lock` (no `install` mode); see [§ Lockfile-required engines](#lockfile-required-engines) |
| `ubel-go` | Go modules — `check` requires `go.sum` (no `install` mode); see [§ Lockfile-required engines](#lockfile-required-engines) |
| `ubel-dotnet` | .NET / NuGet — `check` requires `packages.lock.json` (no `install` mode); see [§ Lockfile-required engines](#lockfile-required-engines) |
| `ubel-dart` / `ubel-flutter` | Dart / Flutter (pub) — `check` requires `pubspec.lock` (no `install` mode); see [§ Lockfile-required engines](#lockfile-required-engines) |
| `ubel-swift` | SwiftPM — `check` requires `Package.resolved` (no `install` mode); see [§ Lockfile-required engines](#lockfile-required-engines) |
| `ubel-pipx` | pip, CLI-tool isolation mode — installs into a dedicated per-tool venv with a global shim, same idea as upstream `pipx`, now scan-gated |
| `ubel-apt` | apt (Debian/Ubuntu) |
| `ubel-dnf` | dnf (RHEL 8+, AlmaLinux, Rocky) |
| `ubel-yum` | yum (RHEL 7) |
| `ubel-docker` | scan a given docker image's OS and dependencies |
| `ubel-agent` | Fixed-config workspace scan for AI-agent sandboxes — see [Fixed-Configuration Scan CLIs](#fixed-configuration-scan-clis) |
| `ubel-cicd` | Fixed-config post-build scan for CI/CD pipelines — see [Fixed-Configuration Scan CLIs](#fixed-configuration-scan-clis) |
| `ubel-platform` | Fixed-config host/developer-machine scan (OS, runtimes, tools; no app dependencies) — see [Fixed-Configuration Scan CLIs](#fixed-configuration-scan-clis) |
| `ubel-secrets` | standalone secrets-only scan of a directory — see [Secrets Detection](#secrets-detection) |
| `ubel-license` | standalone inventory + license-compliance scan, no OSV/NVD or secrets — see [License Compliance](#license-compliance) |
| `ubel-resbom` | re-scan an SBOM that UBEL generated earlier (`latest.<tag>.cdx.json`) against the current vulnerability data — no project, lockfile or package manager needed; see [Re-scanning an SBOM](#re-scanning-an-sbom-ubel-resbom) |
| `ubel-sbom` | fill a CycloneDX SBOM's `vulnerabilities` with its components' known vulnerabilities plus KEV / EPSS (purl → OSV first, CPE → NVD as fallback); changes nothing else in the file; see [Filling an SBOM with vulnerabilities](#filling-an-sbom-with-vulnerabilities-ubel-sbom) |


> **yarn** has no lockfile-only dry-run — `yarn add` always writes `node_modules` immediately, with no resolution step that stops short of that the way npm/pnpm/bun each have — so `ubel-yarn check` never resolves anything: it **requires `yarn.lock` to already exist** and gates on what it pins (reading nothing else — no `package.json`, no yarn binary). There is no `ubel-yarn install`; run yarn's own frozen install after `check` passes. No lockfile, or a package argument, is refused with exit `1`. See [Firewall Mechanics § Lockfile-required engines](#lockfile-required-engines). The same model covers Bundler, Go, .NET, Dart, Flutter and SwiftPM. **yarn also supports the pre-commit hook** (`ubel-yarn install-hook`), which only needs a `health` scan.
>
> **composer** gets the same lockfile-backed firewall treatment as npm/pnpm/bun — see [Firewall Mechanics § composer](#composer) — via `composer require`/`update --no-install --no-scripts --no-plugins`, Composer's own equivalent of `--package-lock-only`. It needs the `composer` binary itself on `PATH`, separate from PHP — same one-binary-per-tool requirement as `ubel-pnpm` needing `pnpm`.
>
> **uv** shares `ubel-pip`'s eight modes, requirements.txt/pyproject.toml fallback, generated-requirements-file real install, and post-install manifest sync, but its dry-run mechanism is internally different (`uv pip install --dry-run`, not `pip install --dry-run --report`) since uv has no equivalent JSON install report — see [Firewall Mechanics § uv](#uv) for the honest difference this creates (no dependency-graph provenance from uv's resolution).
>
> **conda** shares `ubel-pip`'s eight modes and its `check`/`install` shape, but resolves with `conda create --dry-run --json` against a scratch prefix (so `check` creates nothing) and installs the exact scanned builds with `--no-deps`. OSV has no conda ecosystem, so only conda packages that are Python distributions are matched against it (as PyPI packages) — see [Firewall Mechanics § conda](#conda) for exactly what that does and doesn't cover. It needs the `conda` binary itself on `PATH` (or via `$CONDA_EXE`, or in a default install location); `mamba`/`micromamba` aren't driven directly.
>
> **poetry** shares `ubel-pip`'s eight modes and its `check`/`install` shape, but resolves in a **scratch copy of the project** (`poetry add --lock <packages>`; with no package arguments the project's own `poetry.lock` is scanned as-is), so `check` never modifies your `pyproject.toml` or `poetry.lock`. The scanned `poetry.lock` is the inventory — it carries the full dependency graph and the prod/dev groups — and a clean `install` writes the scanned `pyproject.toml` + `poetry.lock` into the project and runs `poetry install --no-root` with source distributions refused. See [Firewall Mechanics § poetry](#poetry). It needs the `poetry` binary itself on `PATH` (or in a default install location).
>
> **cargo** gates installs by resolving in a **scratch copy of the project** — `cargo add <crate>` (only if packages were given) then `cargo update --workspace`, both of which read the registry index only and never run build scripts — so `check` never modifies your tree. A clean `install` then writes the scanned `Cargo.toml`/`Cargo.lock` and runs `cargo fetch --locked`. Only crates.io crates are matched against vulnerability data; git and alternative-registry dependencies are listed in a warning but not scanned, and `build.rs`/proc-macros still run later at `cargo build`, outside the firewall — see [Firewall Mechanics § cargo](#cargo). It needs the `cargo` binary itself (found via `PATH`, then `$CARGO_HOME/bin`, then `~/.cargo/bin`); `init` has no environment to build, so it only creates the [asset id](#asset-id-ubel_assetjson).
>
> **apt / dnf / yum** are three separate binaries, each bound to exactly one native package manager — there's no auto-detection between them, the same one-binary-per-tool shape as `ubel-npm`/`ubel-pnpm`/`ubel-bun`. Running `ubel-dnf` on a host that only has `apt` fails with a clear "not found on PATH" error rather than silently falling back to a different manager.

---

## Requirements

- Node.js `>=18.0.0`
- The package manager binary being targeted (`npm`, `pnpm`, `bun`, or `composer`) must be available on `PATH`
- `ubel-pip`/`ubel-uv`/`ubel-pipx` additionally need a `python3`/`python` interpreter on `PATH` — Node.js can't provision one itself, it only shells out to it to create/manage the venv
- `ubel-uv` additionally needs the `uv` binary itself on `PATH`, separate from Python — same one-binary-per-tool requirement as `ubel-pnpm` needing `pnpm`
- `ubel-conda` additionally needs the `conda` binary itself — found via `PATH`, then `$CONDA_EXE` (exported by `conda init`'s shell hook), then conda's default install directories (`~/miniconda3`, `~/anaconda3`, `~/miniforge3`, `/opt/conda`, …). It doesn't need a Python interpreter on `PATH`
- `ubel-poetry` additionally needs the `poetry` binary itself — found via `PATH`, then Poetry's default install locations (`~/.local/bin`, `~/.poetry/bin`, the macOS/Windows installer directories, Homebrew) — and a Poetry release that supports `poetry add --lock` and the `installer.only-binary` setting (the latter is verified before every real install). Poetry brings its own Python handling; no separate interpreter is needed on `PATH` for UBEL itself
- `ubel-cargo` additionally needs the `cargo` binary itself (Rust toolchain) — found via `PATH`, then `$CARGO_HOME/bin`, then `~/.cargo/bin` — and cargo ≥ 1.62 when packages are given (`cargo add`). It doesn't need a Python interpreter on `PATH`
- `ubel-apt`/`ubel-dnf`/`ubel-yum` additionally need their specific package manager on `PATH` (each binary targets exactly one — no auto-detection between them) and, for `install` mode only, passwordless-or-prompted `sudo` access; `health`/`check` don't normally need elevated privileges, with one exception: if `dnf`/`yum install --assumeno` refuses to run as a non-root user, the dry-run is retried once with `sudo -n` (non-interactive), so `check` on dnf/yum may then need passwordless `sudo`

---

## Environment Variables

| Variable | Default | Effect |
|---|---|---|
| `UBEL_OSV_ENDPOINT` | `https://api.osv.dev` | Overrides the OSV API base used for live vulnerability queries. `/v1/querybatch` and `/v1/vulns/{id}` are appended to whatever base is set, so a mirror must expose the same path shape as the public API. A trailing slash is stripped automatically. |
| `UBEL_NVD_ENDPOINT` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Overrides the NVD CVE API endpoint used for host/platform CPE lookups (`?cpeName=...` is appended as a query string). A trailing slash is stripped automatically. |
| `UBEL_HOOK_STRICT` | unset | When set to `1`, the pre-commit hook **blocks the commit** if a ubel binary cannot be found on `PATH`, instead of warning and letting it through; it also turns the "staged file larger than the scan cap" warning into a failed scan. Useful in locked-down environments where a "tool missing" state should fail closed. |
| `UBEL_HOOK_SCA` | `always` | When the pre-commit hook runs its dependency scan: `always` = on every commit (default), `auto` = only when a manifest/lockfile is staged, `off` = never. The secrets scan is not affected. |
| `UBEL_STAGED_MAX_FILE_MB` | `128` | Per-file cap, in MB of added content, for `ubel-secrets --staged`. Past it the scan of that file stops and a warning is printed (nothing is dropped silently below it). |
| `UBEL_NO_IGNORE_FILES` | unset | When set to `1`, UBEL does not add `.ubel/` and `.ubelignore` to the working directory's `.gitignore` / `.dockerignore` before writing reports (see [Keeping UBEL's own files out of git and Docker](#keeping-ubels-own-files-out-of-git-and-docker)). |
| `UBEL_REDACT_PATHS` | unset | When set to `1`, same as passing `--redact-paths` — local project and home paths are stripped from reports (see [Redacting local paths](#redacting-local-paths---redact-paths)). |
| `UBEL_API_KEY` + `UBEL_ASSET_ID` | unset | Reserved for a remote mode that is **not implemented** in the Node CLI: if both are set (in the environment or a `.env` in the working directory), the pip/uv/pipx/conda/poetry/cargo/apt/dnf/yum and npm-family scans exit `1` with "Remote mode … is not yet implemented". Leave at most one of them set. (`UBEL_ENDPOINT` is read alongside them and is likewise unused.) |

Both `UBEL_OSV_ENDPOINT` and `UBEL_NVD_ENDPOINT` are intended for self-hosted or air-gapped deployments — e.g. an internal proxy in front of a local OSV data dump, or a cached/rate-limit-friendly NVD mirror — where UBEL should never reach the public internet to do a live scan. Neither variable changes the "view online" reference links (`osv.dev/vulnerability/{id}`, `nvd.nist.gov/vuln/detail/{id}`) shown per-finding in reports — those stay pointed at the public sites by default, since a private mirror generally doesn't serve an equivalent browsable web UI at the same path. If your mirror does, you can still open the report and follow the link manually; it just isn't rewritten automatically.

If a configured endpoint (or the public API) is unreachable, rate-limited, or returns an error or a malformed response, the scan **fails** (non-zero exit) instead of reporting a clean result — an air-gapped or mirrored deployment therefore needs a mirror that is actually reachable and complete.

Aside from these (and the OS/NVD-name CPE lookups they front), the only other outbound calls UBEL makes during a scan are the two exploit-intelligence lookups — the CISA KEV catalog (`www.cisa.gov`) and the FIRST EPSS API (`api.first.org`) — see [Exploit Intelligence](#exploit-intelligence-kev--epss). Unlike OSV/NVD, these are best-effort: if either is unreachable the scan still completes (and says so), and there is currently no endpoint override for them, so a fully air-gapped deployment runs without KEV/EPSS data. Earlier versions queried a third-party IP-lookup API (ipify) to record the host's public IP in reports; this was removed — it was a network call to an external service on every scan for a display-only field with no other consumer, which cut against the zero-third-party-dependency, fully-local-execution positioning above. (The EASM modules' private/own-address safety guard used the same service and now compares against the machine's own network interfaces instead — also with no network request.) The scan's *local* network interfaces are still recorded (used internally to tag which host a given inventory item's filesystem path came from, useful once reports from multiple hosts/containers get combined) — that information never leaves the machine.

```bash
# Point live queries at internal mirrors instead of the public APIs
export UBEL_OSV_ENDPOINT="https://osv-mirror.internal.example.com"
export UBEL_NVD_ENDPOINT="https://nvd-mirror.internal.example.com/rest/json/cves/2.0"

ubel-npm health
```

---

## Usage

```
ubel-npm   <mode> [packages...]
ubel-pnpm  <mode> [packages...]
ubel-bun   <mode> [packages...]
ubel-composer <mode> [packages...]
ubel-yarn  <mode>             # health | check (no package args; requires yarn.lock; no install mode) | ... see the lockfile-required line below

ubel-pip   <mode> [packages...]        # health | check | install | init | threshold | block-unknown | block-undetermined | reachable-only
ubel-uv    <mode> [packages...]        # same eight modes, same shape as ubel-pip
ubel-conda <mode> [packages...]        # same eight modes; check/install driven by conda
ubel-poetry <mode> [package[@constraint]...]   # same eight modes; check/install driven by poetry (init = `poetry init` if there is no pyproject.toml)
ubel-cargo <mode> [crate[@req]...]     # health | check | install | threshold | block-unknown | block-undetermined | reachable-only | init (asset id only)
ubel-pipx  <mode> [package]
ubel-yarn | ubel-bundle | ubel-go | ubel-dotnet | ubel-dart | ubel-flutter | ubel-swift  <mode>   # health | check | init (asset id only) | threshold | block-unknown | block-undetermined | reachable-only; NO install mode; every mode takes NO package arguments (any is an error, exit 1) and check requires the lockfile

ubel-apt   <mode> [packages...]        # dnf/yum below take the same shape
ubel-dnf   <mode> [packages...]
ubel-yum   <mode> [packages...]

ubel-resbom <sbom.cdx.json> [policy flags]   # no <mode>: re-scan an SBOM UBEL wrote earlier — see "Re-scanning an SBOM"
ubel-sbom    <sbom.cdx.json> [-o <file>]     # no <mode>: write vulnerabilities (+ KEV / EPSS) into a CycloneDX SBOM — see "Filling an SBOM with vulnerabilities"

# Pre-commit hook (any engine except docker and apt/dnf/yum):
ubel-npm   install-hook [--force]      # install the pre-commit hook (secrets scan + dependency scan)
ubel-npm   uninstall-hook              # remove it
ubel-pip   install-hook                # works on pip/pipx/uv/conda/poetry/cargo/composer/yarn/bundle/go/dotnet/dart/flutter/swift too

# Any of the above, on health | check | install — one-off policy overrides, nothing saved:
ubel-npm   check [packages...] [--threshold <level>] [--block-unknown [true|false]]
                               [--license-risk <level>] [--license-block-unknown [true|false]]
                               [--block-kev [true|false]] [--epss-threshold <fraction|percent|none>]
                               [--block-undetermined [true|false]] [--reachable-only [true|false]]
```

The policy flags are covered in [Per-run policy flags](#per-run-policy-flags).

Package arguments are optional for `check`/`install` on every engine, but what "omitted" falls back to differs: npm/pnpm/bun/composer use the existing lockfile in the working directory (`composer.lock`/`composer.json` for composer); `ubel-pip`/`ubel-uv` fall back to `./requirements.txt`, then `./pyproject.toml`'s `[project]` dependencies if that's absent too (erroring only if neither is present); `ubel-conda` falls back to `./environment.yml`, then `./environment.yaml` (the `dependencies:` list — see [§ conda](#conda)); `ubel-poetry` scans the project's existing `poetry.lock` (running `poetry lock` in the scratch copy only if there is none) and errors if there is no `pyproject.toml` (see [§ poetry](#poetry)); `ubel-cargo` uses the project's existing `Cargo.toml`/`Cargo.lock` (see [§ cargo](#cargo)); `ubel-apt`/`ubel-dnf`/`ubel-yum` have no fallback source — packages must be given explicitly. `ubel-pip`/`ubel-uv`/`ubel-conda`/`ubel-poetry`/`ubel-pipx`/`ubel-apt`/`ubel-dnf`/`ubel-yum` also support only eight modes (`health`, `check`, `install`, `init`, `threshold`, `block-unknown`, `block-undetermined`, `reachable-only`) — `license-risk`/`license-block-unknown` are npm-family-only, see [Modes](#modes). `ubel-cargo` supports the same, but `ubel-cargo init` has no environment to create: it only creates the [asset id](#asset-id-ubel_assetjson) and exits `0`. `install-hook`/`uninstall-hook` are supported on every engine except `docker` and `apt`/`dnf`/`yum`.

---

## Pre-commit Hook

`ubel-<engine> install-hook` writes **the** ubel git pre-commit hook into the current repository's hooks directory (respecting `core.hooksPath` and worktrees). It is one script that runs two scans:

1. **Secrets** — `ubel-secrets --staged`, on **every** commit.
2. **Dependencies** — `<engine> health` — a **dependency scan only**, never the OS scanner — on every commit (`UBEL_HOOK_SCA=auto` limits it to commits that stage a manifest or lockfile).

It blocks the commit on a non-zero exit from either. `ubel-<engine> uninstall-hook` (or `ubel-secrets --uninstall-hook`) removes it again.

`ubel-secrets --install-hook` writes the same hook. Each installer sets its own step and keeps the other's, so you can run both, in either order, **without `--force`** — you end up with one hook that has both steps. (The secrets step is always present; the dependency step exists once an engine has run `install-hook`.)

```bash
# Install the pre-commit hook (refuses if someone else's hook already exists)
ubel-npm install-hook

# Chain to an existing hook instead of refusing
ubel-npm install-hook --force

# Remove it again
ubel-npm uninstall-hook

# Same, from any supported engine
ubel-pnpm install-hook
ubel-composer install-hook
ubel-pip install-hook
ubel-uv install-hook
ubel-cargo install-hook
```

### What the hook does — and, importantly, what it doesn't

- **Dependency scan only, no OS scan.** The hook runs `<engine> health`, whose CLI path forces `scan_os: false`. It never touches the host's package database.
- **Both steps run on every commit.** The secrets step always runs. The dependency step runs on every commit too, once an engine has run `install-hook`. If a full `health` scan is too slow for your repo, set `UBEL_HOOK_SCA=auto` to run it only when a dependency file is staged (the hook lists the staged paths with `git -c core.quotepath=off diff --cached --name-only -z`, so paths with non-ASCII characters match, and looks for a manifest/lockfile anywhere in the tree: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `bun.lock(b)`, `yarn.lock`, `composer.json`/`.lock`, `requirements*.txt`/`.in` (including `requirements_dev.txt` and anything under `requirements/`), `constraints*.txt`, `pyproject.toml`, `Pipfile(.lock)`, `setup.py`/`.cfg`, `poetry.lock`, `uv.lock`, `pdm.lock`, `conda-lock.yml`, `environment.yml`/`.yaml`, `Cargo.toml`/`.lock`, `go.mod`/`.sum`/`.work`, `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile`, `libs.versions.toml`, `Gemfile(.lock)`, `Package.swift`/`.resolved`, `Cartfile(.resolved)`, `Podfile(.lock)`, `pubspec.yaml`/`.lock`, `packages.config`, `packages.lock.json`, `Directory.Packages.props`, `*.csproj`), or `UBEL_HOOK_SCA=off` to skip it.
- **Exit codes are told apart.** A dependency policy violation (exit `1`) prints "dependency policy violation"; a scan that did not complete — OSV unreachable, a crash — exits `2` and prints "scan did not complete". Both block the commit.
- **No lockfile mutation.** It's a `health` scan, not a `check` scan — nothing is dry-run, no lockfile is written or reverted. A broken scan can never leave the working tree half-mutated.
- **`health` scans the *installed* dependency graph**, so it catches what's currently on disk. If you've staged a `package.json` change but haven't yet run `install`, the new (potentially vulnerable) dependency won't be in the installed tree yet — the hook still runs, but it's scanning the previous state. For the fully accurate check of the *staged* dependency graph, run `ubel-<engine> check` yourself or in CI.
- **Chainable.** `--force` moves an existing foreign pre-commit hook to `pre-commit.local` and runs it *after* both scans pass. `uninstall-hook` moves it back. The hook never chains to itself.
- **Portable installs.** If the hooks directory is a committed `.githooks/` or husky-style path outside the git dir, the hook is written without any machine-specific absolute paths — it just finds `ubel-secrets` and `ubel-<engine>` on `PATH`, so it's safe to commit and share. Everyone on the team then needs it installed.
- **Fail-open for "tool missing", fail-closed for "tool failing".** If a ubel binary can't be found, the hook warns loudly on stderr and lets the commit through — set `UBEL_HOOK_STRICT=1` to block instead. If the binary runs and exits non-zero, the commit is always blocked: a broken scan must not look like a clean one.
- **Bypass once with `git commit --no-verify`.** Hooks are client-side, so this is also a reason to run the same scan in CI (see [CI/CD Integration](#cicd-integration)).

### Upgrading from the two-hook layout

Earlier versions installed the secrets hook and the dependency hook as two separate scripts that had to be combined with `--force`. That combination was broken: both scripts chained to `pre-commit.local`, which — once a hook had been moved there — is the script itself, so a manifest commit looped forever, and the dependency script exited before reaching the chain when no manifest was staged, so the secrets hook never ran on most commits. If you have that layout, run `ubel-secrets --install-hook` or `ubel-<engine> install-hook` again: both old scripts (including the one at `pre-commit.local`) are merged into the single hook and the stale `pre-commit.local` is removed. A foreign hook of your own is never touched without `--force`.

### Files the hook writes

- The hook itself, at `<hooks-dir>/pre-commit`.
- A chained foreign hook, at `<hooks-dir>/pre-commit.local` (only when `--force` was used and there was a foreign hook).
- Nothing else. Reports still go to the usual `<project>/.ubel/reports/latest.<tag>.*` copies and the `$HOME/.ubel/history/<asset_id>/` zip when the hook actually runs a scan that produces one.

---

## Firewall Mechanics

### npm

`ubel-npm check` and `ubel-npm install <pkg>` invoke npm's `--package-lock-only` flag, which resolves the full dependency tree and writes a candidate `package-lock.json` without touching `node_modules/`. UBEL scans the candidate lockfile, then makes a binary decision:

- **Clean** — the candidate lockfile is accepted and the actual install proceeds via `npm ci`.
- **Violation** — `package-lock.json` is reverted to its pre-scan state from the disk backup. `node_modules/` is never touched. The process exits non-zero.

### pnpm

Identical flow to npm, using pnpm's `--lockfile-only` flag. The candidate `pnpm-lock.yaml` is written, scanned, then either accepted or reverted. `node_modules/` is never written during the scan phase.

### bun

Uses bun's `--lockfile-only` flag. The candidate `bun.lock` is written and scanned before any `node_modules/` mutation. The revert path is identical to npm and pnpm.

### composer

`ubel-composer check` and `ubel-composer install <vendor/package>` invoke `composer require`/`update --no-install --no-scripts --no-plugins`, Composer's own equivalent of npm's `--package-lock-only` — it resolves the full dependency tree and writes a candidate `composer.lock` (and, for `require`, an updated `composer.json` with the requested constraint) without touching `vendor/`. UBEL scans the candidate lockfile, then makes the same binary decision as npm/pnpm/bun:

- **Clean** — the candidate lockfile is accepted and the actual install proceeds via `composer install --no-scripts --no-plugins`.
- **Violation** — `composer.json`/`composer.lock` are reverted to their pre-scan state from the disk backup. `vendor/` is never touched. The process exits non-zero.

Build/lifecycle scripts (`scripts.pre-install-cmd`, `post-install-cmd`, etc., declared in `composer.json`) are disabled with `--no-scripts`, and Composer plugins (PHP code Composer loads in-process at startup, which `--no-scripts` does not cover) are disabled with `--no-plugins`; both flags are passed on the dry-run and the real install (same reasoning as npm's `--ignore-scripts` — see below). If no `composer.json` exists yet, UBEL writes a minimal one (`{"name": "ubel/scan-temp", "type": "project"}`) rather than shelling out to `composer init`, since non-interactive `init` behavior isn't consistent across Composer versions.

### docker

`ubel-docker` scans a container image **without ever running it** – it creates a stopped container (`docker create`), exports its filesystem, and extracts the tar in‑process (no shell `tar`). This blocks path‑traversal attacks and never executes `ENTRYPOINT`/`CMD` or any scripts. The scan automatically includes OS packages (`scan_os: true`) and all application dependencies (`full_stack: true`).

**Installed OS packages are read straight from the extracted filesystem** — `dpkg`, `apk` and `rpm` are never executed, in any mode, so scanning works on hosts that have none of them (including Windows). The only external binary the docker engine runs is `docker` itself, to fetch and clean up the image (`inspect`, `pull`, `create`, `export`, `rm`, and `rmi` where the mode removes the image); none of that runs when you pass a local `.tar`. See [Platform scanning (Linux)](#platform-scanning-linux) for the package databases and formats read.

```bash
ubel-docker <health|check|install> <image|tar-path> [--no-pull] [--keep]
```

Modes:
- `health` — scan only, image left exactly as found.
- `check` — scan, then remove the image afterward — but only if this run pulled it. An image that was already on the machine before the scan is never removed (this includes `--no-pull`, which by definition scans an image that was already local).
- `install` — scan, then remove the image only if the scan results in a policy block (same "only if this run pulled it" rule); a clean scan leaves it in place.

Image removal uses `docker rmi` without `-f`, so an image still used by another container or tag fails to delete (with a warning) instead of being force-removed.

Flags:
- `--no-pull` — scan an image that only exists locally (e.g. right after `docker build`, before it's pushed); skips `docker pull`.
- `--keep` — skip cleanup of the extracted rootfs afterward, for debugging. It does not affect image removal, which follows the mode above.

In place of an image reference, `<image|tar-path>` also accepts a local image file or directory (e.g. from a prior `docker save`/`docker export`, `skopeo copy ... oci:`, or a CI artifact), detected automatically when the path exists: a `.tar`, a gzip-compressed `.tar.gz`/`.tgz` (decompressed for you; compression is sniffed from the content, so zstd streams and mislabelled files work too), or a directory that is an OCI image layout (`oci-layout` + `index.json`). A tar may hold a `docker export` filesystem (used as-is), a `docker save` archive (recognised by its `manifest.json`), or an OCI image layout; the latter two are flattened by applying their layers in order, honouring `.wh.` whiteouts (gzip and zstd layers are handled; zstd needs Node >= 22.15). For OCI layouts with several images the host's linux platform is preferred, buildx attestation entries are ignored, and a warning names the image scanned. This skips `docker pull`/`docker create`/`docker export` entirely; `--no-pull` is a no-op in that case, and `check`/`install` won't attempt `docker rmi` since there's no pulled image to remove. The input is never modified.

```bash
# Scan a base image before it's ever run
ubel-docker health node:20-alpine

# Pull, scan, and keep or remove based on policy
ubel-docker install node:20-alpine

# Scan a locally-built image without pulling
ubel-docker check myapp:latest --no-pull

# Scan a tar artifact from CI (e.g. docker save output) directly
ubel-docker health ./myapp-image.tar

# Compressed tarballs are decompressed for you
ubel-docker health ./myapp-image.tar.gz

# Scan an OCI image layout directory (e.g. from skopeo / buildah)
skopeo copy docker://node:20-alpine oci:./node-oci:20-alpine
ubel-docker health ./node-oci
```

### pip

`ubel-pip check` and `ubel-pip install <pkg>` invoke `pip install --dry-run --report <path>` (pip ≥22.2), which resolves the full candidate set — including transitive dependencies and their declared licenses — into a JSON report without installing anything. UBEL scans that report, then makes the same binary decision as the lockfile-based engines:

- **Clean** — the real install proceeds via `pip install --only-binary=:all: --no-deps -r <generated requirements file>` inside the target venv.
- **Violation** — the real install never runs. There's no lockfile to revert, so there's no revert step — a blocked scan simply means nothing happened.

Every `ubel-pip` invocation targets a venv: `<projectRoot>/venv` by default, or `ubel-pip init` (which also runs implicitly the first time `check`/`install` needs one) to provision it explicitly at a custom path. `check`/`install` accept packages on the command line, or fall back to `./requirements.txt`, then `./pyproject.toml`'s `[project]` dependencies if that's absent too. Either fallback source is just parsed into the same flat list of specifier strings fed into the dry-run above — a `pyproject.toml`-sourced check/install is never run as `pip install .`/`-e .` against the project itself, and the real install always goes through the same generated, exact-pinned requirements file either way (see the **Violation**/**Clean** decision above). Only the standard PEP 621 `[project]` table is read — Poetry's legacy `[tool.poetry.dependencies]` table uses a different, non-PEP-508 syntax and isn't parsed, and `[project.optional-dependencies]` (extras) are deliberately excluded, matching what a plain `pip install .` would resolve by default.

A successful **Clean** install additionally syncs whichever of `requirements.txt`/`pyproject.toml` already exists in the project directory to match what's now actually installed — this reuses the same `.dist-info` scan `health` mode already does (not a separate `pip freeze` shell-out), filtered to the venv's Python packages. For each file: an existing entry whose name matches an installed package gets its pin rewritten to the installed version; anything installed but not yet listed gets appended; comments, blank lines, and directives (`-r`/`-e`/`-c`/`--index-url` in requirements.txt, any table other than `[project].dependencies` in pyproject.toml) are left untouched. Neither file is created if it doesn't already exist, and a sync failure is logged rather than failing the install, since the install itself already succeeded by that point. One asymmetry worth knowing: pip's own bootstrap packages (`pip`, and on some Python versions `setuptools`) live inside a stdlib-created venv the same as anything else installed into it, so `setuptools` can still show up in a synced `requirements.txt` — the installer itself (`pip`/`uv`, which the dry-run records as a tool component) is never written to it or to `pyproject.toml`, and `uv venv`-created venvs don't bundle pip at all (see the uv section below).

**Source distributions are refused, not built.** Resolving a package's metadata can require building an sdist, and building an sdist runs arbitrary `setup.py`/build-backend code. So both the dry-run and the real install pass `--only-binary=:all:`: a package (or transitive dependency) with no compatible wheel makes the command fail — closed — instead of executing build code. The trade-off is that sdist-only packages can't be installed through `ubel-pip`. The real install additionally passes `--no-deps`: the generated requirements file is the exact-pinned full closure that was scanned, so pip installs precisely that set and resolves nothing further. (The dry-run deliberately does *not* use `--no-deps`; it has to resolve the transitive closure to scan it.)

### uv

`ubel-uv` is `ubel-pip`'s sibling — same eight modes, same requirements.txt/pyproject.toml fallback, same post-install manifest sync — driven by [uv](https://docs.astral.sh/uv/) instead of pip. It's implemented differently internally, though, for reasons worth explaining rather than glossing over.

`ubel-uv` uses `uv pip install --dry-run`: confirmed by testing directly against uv 0.11.7, it writes a flat `+ name==version` list to **stderr**, with no dependency relationships between packages, and — like pip's own `--dry-run --report` — it only reports what would *change*, so a fully-satisfied target prints nothing at all. That last part is a non-issue in practice here specifically because `ubel-uv` always runs this against a venv it just created/reused via `initUvVenv()` (see below), never one with unrelated packages already sitting in it, so every requested package and its transitive dependencies reliably show up as `+` lines. What doesn't come back, unlike `pip`'s report or the dependency-annotated resolution an earlier version of `ubel-uv` used (`uv pip compile`, which this replaced): any parent/child relationship between packages. Every uv-resolved component is reported as its own root — see the honesty note below for exactly what that costs downstream.

Venv provisioning is uv-native too, unlike every other engine here: `ubel-uv init` (and the first `check`/`install` that needs a venv) runs `uv init --bare` followed by `uv venv`, rather than the stdlib `venv` module `ubel-pip`/`ubel-pipx`/`ubel-apt`/`ubel-dnf`/`ubel-yum` all use. `--bare` keeps this from scaffolding a `README.md`/`main.py`/`.python-version` or running `git init` into what's very often the caller's actual project root — it writes only the minimal `pyproject.toml` uv needs to recognize the directory as a project. Both steps are skipped if already done (an existing `pyproject.toml`, an existing venv), so this is safe to call repeatedly.

- **Clean** — the real install proceeds via `uv pip install --only-binary=:all: --no-deps -r <generated requirements file>` inside the target venv — the exact same generated file `ubel-pip` would produce for the same resolved set, just installed with `uv` instead of `pip -m pip`. Same post-install sync as `ubel-pip` afterward, too — see [`install`](#install).
- **Violation** — same as pip: the real install never runs, nothing to revert.

One difference from `ubel-pip` is worth knowing about, and it's a consequence of what `uv`'s own dry-run output does and doesn't expose, not an implementation choice UBEL made: `uv pip install --dry-run`'s output is a flat `+ name==version` list rather than a dependency-annotated report, so it carries no parent/child relationships — every uv-resolved component comes back as its own root, with empty `introduced_by`/`parents`/`dependency_sequences`, unlike a pip-sourced scan (pip's `--dry-run --report` includes that provenance; uv's dry-run output simply doesn't carry it, so there's no report UBEL could parse it out of even if it wanted to). Vulnerability scanning is unaffected — that's purl-based, not graph-based — but dependency-provenance detail specifically is sparser from `ubel-uv` than from `ubel-pip` today. (License data is a separate question and not a `uv`-specific gap either way: license classification only ever runs on `health`-mode scans for every ecosystem, `uv` included — see [License Compliance](#license-compliance) — so it's not something a `check`/`install` dry-run needs from any installer, `uv`'s or otherwise.)

The same rule applies here: the dry-run and the real install both pass `--only-binary=:all:` (a source-only package fails closed instead of building), and the real install also passes `--no-deps` so exactly the scanned, pinned set is installed.

`uv` itself must be on `PATH`, separately from the `python3`/`python` interpreter that pip's stdlib-venv engines use — `ubel-uv` doesn't install or manage `uv`, only shells out to it. If `uv --version` isn't reachable as a bare command (a common gap: an installer that only updated PATH via a shell rc file `spawnSync` never sources), `ubel-uv` falls back through uv's own documented default install locations (`~/.local/bin`, `~/.cargo/bin`, Homebrew's prefixes, and the Windows equivalents) before reporting it as missing.

### pipx

`ubel-pipx install <pkg>` runs the same `--dry-run --report` scan against a fresh, isolated venv created specifically for that one CLI tool (mirroring what upstream `pipx` does), then — if clean — installs the tool into that venv and writes a shim on `PATH` (`~/.ubel/bin` by default) so the tool is runnable globally without polluting any project's own environment. `ubel-pipx check <pkg>` runs the same dry-run scan without installing. There's no `uv tool install`-equivalent CLI isolation mode here — `ubel-pipx` is pip-only.

```bash
ubel-pip check requests==2.31.0
ubel-pip install requests==2.31.0
ubel-pip install                       # falls back to ./requirements.txt, then ./pyproject.toml

ubel-uv check requests==2.31.0
ubel-uv install requests==2.31.0       # same fallback and generated-requirements-file install as ubel-pip

ubel-pipx check black
ubel-pipx install black                # installs into an isolated venv + global shim
```

### conda

`ubel-conda check` and `ubel-conda install <spec>` resolve the full package set with `conda create --dry-run --json` against a **scratch prefix that never exists** — conda fetches repodata and runs its solver, but downloads and links nothing. UBEL scans the resolved set, then makes the same binary decision as the other Python engines:

- **Clean** — the real install runs `conda create --no-deps --no-default-packages --file <specs>` into `<projectRoot>/conda-env` (or `conda install --no-deps --file <specs>` if that environment already exists). `create` is never run against an existing environment, because `conda create --yes` removes one first; a non-empty directory that isn't a conda environment is refused outright.
- **Violation** — the real install never runs. There's no lockfile to revert, and since the dry-run only ever touched the scratch prefix, `check` leaves no environment behind either.

Why this is built differently from `ubel-pip`:

- **Full closure, every time.** pip's and uv's dry-runs only report what would *change* in the target venv; a dry-run against a scratch prefix always reports everything the specs resolve to, whatever is already installed.
- **The scanned set is the installed set.** The resolved packages are written to `.ubel/dependencies/conda-specs.txt` as exact `channel::name==version=build` pins, and `--no-deps` stops the solver adding anything that wasn't scanned — if a pin can't be satisfied the install fails rather than substituting. The file's SHA-256 is recorded when it's written and re-checked immediately before conda runs; a mismatch aborts the install.
- **Channels come from conda's own configuration** (`.condarc`, `CONDARC`, `CONDA_*` variables) — UBEL doesn't add or override any. Option-shaped arguments (`-c …`), paths, URLs, and bare package-file names (`x.conda`, `x.tar.bz2`) are rejected before conda is invoked, so a specifier can't smuggle in a channel or install a file from disk. Which channels you trust remains your decision in `.condarc`.

```bash
ubel-conda check numpy=1.26 conda-forge::scipy
ubel-conda install numpy=1.26         # scan-gated; creates ./conda-env if it doesn't exist
ubel-conda install                    # no args → ./environment.yml, then ./environment.yaml
ubel-conda init                       # optional: create an empty ./conda-env up front
```

**What is and isn't matched against vulnerability data — read this before relying on it.** OSV has no conda ecosystem. UBEL treats a conda package as a Python distribution when its build string carries conda's `py` marker (`py311h…`, `pyh…`, `py_0`, `cpu_…_py311h…` — the convention used by both conda-forge and `defaults`) and reports it as `pkg:pypi/<name>@<version>`, so it's matched against PyPI advisories like any other Python package. A small built-in map covers names that differ from PyPI (`pytorch`→`torch`, `matplotlib-base`→`matplotlib`, …); a package whose conda name differs and isn't in that map is simply not matched (a missed finding, never a wrong one). Everything else — `openssl`, `libxml2`, `python` itself, … — is inventoried as `pkg:conda/<name>@<version>` and **is not matched against any database**. Those components stay in the `undetermined` state in the report rather than being marked `safe`, the `inventory_stats` summary counts them as `undetermined` (not `safe`), and every conda scan that contains any prints a warning with how many packages were left unmatched — a clean result therefore means "nothing found in the packages that could be checked", not "the whole environment is clean".

Other differences worth knowing:

- Like `ubel-uv`, conda's dry-run JSON carries no dependency edges, so every component is its own root (empty `introduced_by`/`parents`). Vulnerability scanning is unaffected — it's purl-based — but dependency provenance is sparser than from `ubel-pip`.
- `license` is `unknown` on `check`/`install` (the dry-run exposes no metadata beyond name/version/build); license classification only ever runs on `health` scans anyway.
- No manifest sync after a clean install: unlike `ubel-pip`/`ubel-uv`, nothing is written to `requirements.txt`, `pyproject.toml`, or `environment.yml`.
- `environment.yml` fallback reads the flat `dependencies:` list only. A nested `- pip:` block is skipped (those packages are installed by pip, outside this firewall — scan them with `ubel-pip`) and `channels:` is ignored (conda's configured channels apply); both are reported when present.
- `ubel-conda health` finds conda environments by their `conda-meta/` directory (including each environment under a conda base install's `envs/`) and inventories the Python packages inside them via the same `.dist-info`/`.egg-info` scan as `ubel-pip health`. Native conda packages aren't part of the `health` inventory.

### poetry

`ubel-poetry check` and `ubel-poetry install <package>` resolve in a **scratch copy of the project** — UBEL copies `pyproject.toml`, `poetry.lock`, `poetry.toml` (local config such as package sources) and the declared readme into a temporary directory and runs Poetry there, so your project is never modified before the scan passes. UBEL scans what Poetry resolved, then makes the same binary decision as the other Python engines:

- **Resolution** — with package arguments: `poetry add --lock <packages>` (adds to the main group, locks, installs nothing). With none: the project's existing `poetry.lock` is used as-is; `poetry lock` runs in the scratch copy only if there is no lockfile yet. Existing locked versions are never silently re-resolved.
- **Clean** — the scanned `pyproject.toml` and `poetry.lock` are written into the project and `poetry install --no-root` runs against them. If that install fails, the original `pyproject.toml` and `poetry.lock` are restored (a lockfile that didn't exist before is removed).
- **Violation** — the real install never runs, and since everything happened in the scratch copy there is nothing to revert.

Why this is built differently from `ubel-pip`:

- **The lockfile is the inventory.** `poetry.lock` holds the full transitive closure with exact versions, the dependency edges and the dependency groups, so `introduced_by`/`parents` are populated (unlike `ubel-uv`/`ubel-conda`) and packages only in non-`main` groups are scoped `dev`.
- **The scanned set is the installed set.** The scratch `pyproject.toml` and `poetry.lock` are SHA-256 recorded after resolution and re-checked immediately before the install; a mismatch aborts it. The project's own `pyproject.toml` must also be unchanged since the scan, so a concurrent edit is never overwritten. `poetry install` (never `update`) installs exactly what the lock pins and refuses a `pyproject.toml` that has drifted from the lock.
- **`--no-root`.** The project's own package is not built or installed, so its build backend is not executed by the firewall.
- **No source distributions.** The install runs with Poetry's `installer.only-binary = :all:`. Because an unknown `POETRY_*` setting is silently ignored by older releases, UBEL first asks the installed Poetry what value it will actually use and aborts (nothing installed) if it isn't honoured — upgrade Poetry in that case. The cost is the same as `--only-binary=:all:` for pip/uv: an sdist-only package can't be installed through this tool.
- **Package sources come from Poetry's own configuration** (`pyproject.toml` sources, `poetry.toml`, `config.toml`, `POETRY_*` variables). Option-shaped arguments, paths, URLs, whitespace, `:` and `;` are rejected before Poetry is invoked, so a specifier can't add a git/path/URL source or an environment marker.

```bash
ubel-poetry check requests@^2.31 "requests[socks]>=2,<3"
ubel-poetry install requests@^2.31   # scan-gated; updates pyproject.toml + poetry.lock only if clean
ubel-poetry install                  # no args → scan the existing poetry.lock, then install it
ubel-poetry init                     # optional: `poetry init --no-interaction` if there is no pyproject.toml
```

**What is and isn't matched against vulnerability data.** Registry packages — PyPI or any Poetry `legacy` index, treated the way pip treats a custom `--index-url` — are reported as `pkg:pypi/<name>@<version>` and matched against OSV like any other Python package. A package locked from **git, a URL, or a local file/directory** is not the registry package of the same name, so it is not queried and stays `undetermined` (reported with the `?vcs_url=` / `?download_url=` / `?file=` purl qualifier, never "safe"); they fail the install by default (`block-undetermined` is on; turn it off with `ubel-poetry block-undetermined false`).

Other differences worth knowing:

- Poetry can still build a source distribution **while locking** when an index publishes no wheel metadata for a package (rare on PyPI). That step is Poetry's own and can't be switched off from outside; it never happens at install time (see above).
- `license` is `unknown` on `check`/`install` (`poetry.lock` carries no license data); license classification only ever runs on `health` scans anyway.
- No `requirements.txt` sync after a clean install — Poetry owns `pyproject.toml` and `poetry.lock`, which are overwritten with the scanned versions. Only the main dependency group is touched by `poetry add`; `--group`/`--dev` and other options are not accepted.
- `venvDir` is not used: Poetry manages its own virtualenv.
- `ubel-poetry health` scans a project-local `.venv` like `ubel-pip health` does, and additionally asks Poetry for the project's environment (`poetry env info --path`), since Poetry keeps it in its cache directory unless `virtualenvs.in-project` is set. A failing Poetry probe never breaks `health`.
- Run `ubel-poetry` from the project root (the directory holding `pyproject.toml`); path dependencies with relative paths can't be resolved in the scratch copy and are reported as an error by Poetry.

### cargo

`ubel-cargo check` and `ubel-cargo install [crate[@req] ...]` resolve in a **scratch copy of the project**: UBEL copies it (minus `target/`, `.git/`, `node_modules/` and `.ubel/`) to a temp directory, runs `cargo add <specs>` there when packages were given, then `cargo update --workspace`. `--workspace` leaves every crate already in `Cargo.lock` where it is and only resolves what's missing, so the scanned set is your existing lockfile plus exactly what was added. Both commands read the registry index only — they download no crate sources and never run `build.rs` or proc-macros. UBEL scans the resulting `Cargo.lock`, then makes the same binary decision as the other engines:

- **Clean** — the scanned `Cargo.toml` (only if packages were added) and `Cargo.lock` are written into the project, then `cargo fetch --locked` runs. If the fetch fails, the original files are put back.
- **Violation** — nothing is written. The project was never modified, so there's nothing to revert; `check` never touches it either, even if the process is killed mid-scan.

Why this is built the way it is:

- **The scanned set is the fetched set.** `--locked` makes cargo fail instead of resolving anything that wasn't scanned. With no arguments the scanned set is the project's current `Cargo.lock` (generated in the copy if there isn't one).
- **Integrity.** The SHA-256 of the scanned files is recorded and re-checked immediately before they're written, and the project's own `Cargo.toml`/`Cargo.lock` are re-checked too — if either changed while the scan ran, the install aborts and you re-run.
- **`install` fetches; it doesn't build.** It leaves your project with the scanned manifest/lockfile and cargo's registry cache populated. `cargo build --locked` is still yours to run.
- Specifiers are `name` or `name@requirement` only; options, paths, URLs, spaces and git/registry sources are rejected before cargo is invoked.

```bash
ubel-cargo check serde@1 tokio
ubel-cargo install serde@1            # scan-gated; updates Cargo.toml/Cargo.lock, then cargo fetch --locked
ubel-cargo install                    # no args → scans ./Cargo.toml + ./Cargo.lock, then cargo fetch --locked
ubel-cargo health                     # SCA scan of Cargo.lock(s), unchanged from before
```

**What is and isn't scanned — read this before relying on it.** Only crates from crates.io are put in the inventory and matched against OSV (RustSec advisories). Workspace members and path dependencies are your own code and are left out. **Git dependencies and alternative registries are not scanned**: they're named in a warning on every run and the install is not blocked because of them. Resolving a git dependency clones the repository (nothing from it is executed).

Other differences worth knowing:

- **Build scripts aren't gated.** `cargo fetch` only populates the registry cache; `build.rs` and proc-macros execute later, at `cargo build`. What the firewall guarantees is that only the scanned crate versions are fetched — not that they're inert.
- Run it from a standalone package or a workspace root. A member of a parent workspace is refused, because the copy would resolve against a different lockfile than cargo uses in place. Path dependencies outside the project root can't be resolved in the copy, so the dry-run fails (closed) with cargo's own error.
- `license` is `unknown` on `check`/`install`; license classification only ever runs on `health` scans.
- Dependency edges come from `Cargo.lock`, so `introduced_by`/`parents` are populated (unlike `ubel-uv`/`ubel-conda`).
- **Scopes** (`prod` / `dev` / `build`) come from `Cargo.toml`: `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]`, written inline (`foo = "1"`), dotted (`foo.version = "1"`) or as a table (`[dev-dependencies.foo]`), including `[target.'cfg(…)'.…]` sections and renamed crates (`package = "real-name"`). The root manifest and every workspace member named in `[workspace] members` (minus `exclude`; `*` and `?` wildcards work within a path segment, `**` does not) are read. `[workspace.dependencies]` only declares versions, so it's skipped — what a member actually uses is taken from the member's own manifest. Scopes then propagate down `Cargo.lock` edges. This is a minimal TOML reader, not a full parser: a crate it can't attribute to any section defaults to `prod`, so an unusual manifest layout errs towards treating a dependency as production rather than hiding it.
- `cargo install <binary-crate>` isn't covered — only a project's dependencies are gated.
- Adding packages needs cargo ≥ 1.62 (`cargo add`).

### Lockfile-required engines

`ubel-yarn`, `ubel-bundle`, `ubel-go`, `ubel-dotnet`, `ubel-dart`, `ubel-flutter` and `ubel-swift` cover ecosystems where UBEL has no safe way to *resolve* a candidate lockfile first (`yarn add` always writes `node_modules`; SwiftPM resolving evaluates `Package.swift`; pub's dry-run prints a plan, not a lockfile). Instead of resolving, they **require the project's lockfile to already exist** and gate on what it pins:

| Engine | Lockfile (required) | Install it yourself with (after `check` passes) |
|---|---|---|
| `ubel-yarn` | `yarn.lock` | Yarn 1: `yarn install --frozen-lockfile --ignore-scripts`; Yarn 2+: `yarn install --immutable --mode=skip-build` |
| `ubel-bundle` | `Gemfile.lock` | `BUNDLE_FROZEN=true bundle install` |
| `ubel-go` | `go.sum` | `GOFLAGS=-mod=readonly go mod download` |
| `ubel-dotnet` | `packages.lock.json` | `dotnet restore --locked-mode` |
| `ubel-dart` / `ubel-flutter` | `pubspec.lock` | `dart pub get --enforce-lockfile` / `flutter pub get --enforce-lockfile` |
| `ubel-swift` | `Package.resolved` | `swift package resolve --force-resolved-versions` |

- **`check` is the only gate mode.** It reads **only the lockfile**, looks the pinned packages up, applies the policy, and stops. Nothing is installed, written or reverted; no manifest is required and the package manager does not need to be installed. It uses the `health` lockfile parsers but never falls back to anything else, so what is scanned is what the frozen install below would fetch: Go reads `go.sum` only (`go.mod` is not consulted, so every source version in `go.sum` is reported, stale ones included — over-reporting is the safe direction for a firewall; `health` still merges `go.mod`); Dart/Flutter read `pubspec.lock` only (not `.dart_tool/package_config.json`); .NET requires `packages.lock.json` (no fallback to `obj/project.assets.json`); SwiftPM reads `Package.resolved` only (no `.build/workspace-state.json` or `Cartfile.resolved`).
- **No `install` mode.** These engines don't install anything: run `ubel-<engine> check` first (locally or in CI), and only when it exits `0` run the package manager's own frozen/locked command from the table above, which fails instead of resolving anything the lockfile doesn't pin. **TOCTOU:** the lockfile is SHA-256-fingerprinted when it is read and re-hashed once the verdict is final; if it changed in between, `check` fails (exit `1`) instead of reporting a verdict for a file that is no longer on disk. On success it prints `<lockfile> sha256: <digest>`, so a CI step can compare that with the lockfile it installs from. UBEL cannot close the window between `check` and your own install, so run both in the same pipeline step from a committed lockfile.
- **No lockfile → refused.** A missing or empty lockfile, or **any package argument (in any mode, `health` included)**, exits `1` — adding a package means resolving it, which is the part that cannot be gated here. Add it with the package manager, review and commit the lockfile, then run `ubel-<engine> check` with no arguments. A lockfile that parses to zero packages is refused too, never reported as clean.
- **Reports** are tagged `<engine>_firewall` (e.g. `go_firewall`).
- **Install-time code:** UBEL does not run the install, so lifecycle scripts are up to you: yarn can skip them (`--ignore-scripts` / `--mode=skip-build`, in the commands above), but Bundler native extensions, SwiftPM manifests and NuGet-shipped MSBuild targets can run code during the install. `check` is the protection, not a sandbox. Dependencies from git/path/URL sources can't be matched against OSV and surface as `undetermined`.
- **Not gated:** Maven (no lockfile), Gradle (its lockfile is opt-in and it has no install step apart from a build), CocoaPods and Carthage.

### apt / dnf / yum

Three separate binaries, one per native package manager, no auto-detection between them. Each invokes that manager's own simulate/dry-run flag to resolve what *would* be installed — including exact resolved versions — without installing anything:

| Binary | Package manager | Dry-run command |
|---|---|---|
| `ubel-apt` | apt (Debian/Ubuntu) | `apt-get -s --no-install-recommends install <pkgs>` |
| `ubel-dnf` | dnf (RHEL 8+, AlmaLinux, Rocky) | `dnf install --assumeno <pkgs>` |
| `ubel-yum` | yum (RHEL 7) | `yum install --assumeno <pkgs>` |

UBEL parses the simulated-install output into the same PURL-tagged inventory shape used everywhere else, scans it, and only then runs the real install: `sudo <apt|dnf|yum> install -y <pkgs>`. As with pip, there's no lockfile, so a blocked scan just means the real install never runs. Unlike pip, this dry-run has no equivalent side-effect caveat — none of the three package managers execute arbitrary code to resolve a simulated install.

Reports and policy for all three live under `~/.ubel/local/{reports,policy}` rather than under the target project — there's no "project" for host-level OS packages, and keeping output under `$HOME` means routine `health`/`check` use never needs elevated privileges; only the real `sudo ... install` step does.

```bash
ubel-apt check curl
ubel-apt install curl
# ubel-dnf / ubel-yum take the same arguments against their own package manager
```

### UBEL's firewall always blocks pre/post install scripts to prevent running malicious scripts

npm/pnpm/bun/composer-specific: npm/pnpm/bun are triggered with the flag `--ignore-scripts`; composer with `--no-scripts --no-plugins` (Composer's own name for the script opt-out, plus the flag that stops Composer loading plugin code) — every dry-run *and* real-install invocation across all four passes them. pip/apt/dnf/yum don't have an equivalent opt-out flag for this document to invoke, because their dry-run modes don't run install-time lifecycle scripts to begin with — apt/dnf/yum's simulate flags never execute package maintainer scripts, and pip's `--dry-run` doesn't run a package's own `post_install` hooks (sdist build-backend code is a distinct concern, handled by `--only-binary=:all:` — see the pip section above).

conda is the one engine where the real install is *not* script-free: `conda create --dry-run` only solves and never links a package, but the real install runs each conda package's own pre/post-link scripts, and UBEL passes no flag to suppress them. What the conda firewall guarantees is that only the exact scanned builds are installed (exact pins plus `--no-deps`) — not that those packages' install-time scripts are inert.

poetry's real install is script-free for source builds: `poetry install --no-root` with `installer.only-binary = :all:` never runs a build backend (neither the project's nor a dependency's sdist). What the poetry firewall guarantees is that exactly the scanned `pyproject.toml`/`poetry.lock` pair is installed from wheels.

cargo's real install (`cargo fetch --locked`) is script-free too, but for a narrower reason: it only populates the registry cache, and `build.rs`/proc-macros run later at `cargo build`, which this firewall doesn't gate. See [§ cargo](#cargo).

### Lockfile backup and recovery

npm/pnpm/bun/composer-specific — pip/apt/dnf/yum have no lockfile, so there's nothing to back up or recover here; see their sections above for what "clean vs. violation" means for them instead.

Before any dry-run mutation, originals are backed up to `.ubel/lockfiles/<timestamp>/` (composer backs up both `composer.json` and `composer.lock` there, same as npm backs up `package.json`/`package-lock.json`). If the revert itself fails (e.g. a disk error mid-restore), the original lockfile is preserved at the backup path and its location is printed to stderr so the user can recover manually.

### TOCTOU integrity protection

npm/pnpm/bun/composer-specific, for the same reason as the backup/recovery section above — TOCTOU hashing exists to protect a *lockfile* between scan and install, and pip/apt/dnf/yum's revert-less design (nothing written to disk to gate on until the real install itself runs) doesn't have that window to close in the first place.

After the dry-run completes and the scan passes policy, there is a window between the scan decision and the real install during which the on-disk lockfile or manifest could be mutated — by another process, a racing script, or a compromised tool. UBEL closes this window with SHA-256 integrity checks before any real install is allowed to proceed.

At the end of every dry-run, UBEL captures two digests in memory:

- **`_candidateLockfileHash`** — SHA-256 of the raw candidate lockfile bytes written to disk by the dry-run (`package-lock.json`, `pnpm-lock.yaml`, `bun.lock`, or `composer.lock`).
- **`_candidatePackageJsonHash`** (`_candidateComposerJsonHash` for composer) — SHA-256 of `package.json`/`composer.json` as it exists on disk after the dry-run. For npm, this digest is re-captured after UBEL regenerates `package.json` with exact pinned versions from the lockfile, so the hash always reflects the file that will be present at install time; for composer, `composer require`/`update` already wrote the resolved constraint directly, so no separate reconciliation step is needed before the digest is taken.

Immediately before invoking the real install command (`npm ci`, `pnpm install --frozen-lockfile`, `bun install --frozen-lockfile`, `composer install --no-scripts --no-plugins`), both files are re-hashed from disk and compared against the in-memory digests. If either hash does not match, the install is aborted and the lockfile is reverted — nothing is written to `node_modules/`/`vendor/`. The mismatch details (expected hash, actual hash, file path) are printed to stderr.

```
Lockfile integrity check FAILED — the lockfile was modified after scanning.
  Expected : a3f1…
  Got      : 9c2b…
  File     : /project/package-lock.json
```

If no lockfile existed before the dry-run (fresh project), the absence itself is recorded as the expected state and enforced the same way.

This protection also extends to the backup manifest files created earlier before reverting the changes.

---

## Modes

### `health`

Scans the current project's installed dependency graph without running any install. For npm/pnpm/bun/yarn this walks the on-disk `node_modules/` tree (so it reflects what is really installed, not just what a lockfile declares); composer reads `vendor/composer/installed.json`, falling back to `composer.lock`; cargo reads `Cargo.lock`; `ubel-pip`/`ubel-uv`/`ubel-pipx`/`ubel-conda` walk the target venv / conda environments directly instead (see [Full-stack monorepo scanning](#full-stack-monorepo-scanning) below); `ubel-apt`/`ubel-dnf`/`ubel-yum` read the host's own package database. Lockfiles (npm v1–v3, pnpm v5/v6/v9, yarn classic and berry, bun `bun.lock`/`bun.lockb`) are parsed for the candidate resolution in `check`/`install`. All of them submit the resolved packages to OSV.dev and NVD's APIs (or your configured mirrors — see [Environment Variables](#environment-variables)).

This is also the mode the [pre-commit hook](#pre-commit-hook) runs — dependency scan only, no OS scan.

```bash
ubel-npm health
ubel-pnpm health
ubel-bun health
ubel-composer health
ubel-yarn health

ubel-pip health
ubel-apt health   # ubel-dnf / ubel-yum health work the same way
```

#### Full-stack monorepo scanning

When invoked programmatically with `full_stack: true`, `health` walks the entire directory tree from the project root and collects packages across all supported ecosystems in a single pass — no per-language configuration required. Mixed-stack monorepos (e.g. a Node.js frontend, Python backend, Rust service, Go tooling, and a Flutter or Swift mobile app in the same repo) are fully covered in one invocation.

| Ecosystem | Package Manager | Resolved From |
|---|---|---|
| Node.js | npm, pnpm, yarn, bun | `node_modules/` (on-disk walk) |
| Python | pip / virtualenv | `.venv`, `venv`, virtualenv directories |
| PHP | Composer | `vendor/`, `composer.lock` |
| Rust | Cargo | `Cargo.lock` (next to a `Cargo.toml`; workspace members are followed) |
| Go | Go Modules | `go.mod` (the module-root marker and selected versions) cross-referenced with `go.sum` (optional) |
| C# / .NET | NuGet | `packages.lock.json`, falling back to `obj/project.assets.json`; project root = a `*.csproj` / `*.fsproj` / `*.vbproj` |
| Java | Maven | `pom.xml` dependency declarations (parent poms on disk, `<dependencyManagement>`, `${…}` properties and `<modules>` followed); the full transitive tree when `.ubel/maven-deps.txt` exists |
| Ruby | Bundler | `Gemfile.lock` (requires a `Gemfile` alongside; the `Gemfile` supplies dev/test groups) |
| Swift | SwiftPM, Carthage | `Package.resolved` (also inside `.xcworkspace` / `.xcodeproj`), `.build/workspace-state.json` fallback, `Cartfile.resolved` |
| Flutter / Dart | pub | `pubspec.lock`, falling back to `.dart_tool/package_config.json` |

Each discovered package is deduplicated by PURL before submission, so packages shared across sub-projects are scanned exactly once.

**Go, Java, Ruby and .NET notes.** These four read manifests/lockfiles rather than an installed tree, so none of them needs a build, but each has limits worth knowing:

- **Go** — PURLs are `pkg:golang/<module-path>@<version>`. `go.mod` marks the module root and its `require` versions win over stale `go.sum` entries for other versions; `go.sum` may be absent or empty. Escaped module paths (`!azure`) are restored to their canonical form.
- **Java (Maven)** — only `pom.xml` is read (Gradle is not). Declared dependencies are resolved against `<properties>`, `<dependencyManagement>` and on-disk parent poms (`../pom.xml` or `<relativePath>`); a parent that exists only in a remote repository can't be read, so versions it manages stay unresolved. Unresolved versions are inventoried without a version, stay `undetermined`, and are not sent to OSV. Optional dependencies are skipped. Transitive dependencies are **not** resolved from `pom.xml` alone: generate the full tree with `mvn dependency:tree -DoutputFile=.ubel/maven-deps.txt` and UBEL uses it in preference to the declarations. Maven scopes map to `dev` (`test`) or `prod` (everything else).
- **Ruby** — a directory counts only when it has both `Gemfile` and `Gemfile.lock`; gems come from the lockfile's resolved graph, `Gemfile` groups only decide dev/test/prod scope.
- **C# / .NET** — nothing is reported for a project that has neither `packages.lock.json` nor `obj/project.assets.json` (run `dotnet restore` first). Each target framework's graph is kept separate, so dependency edges aren't collapsed across TFMs; versions always come from the lock/assets file (the resolved graph), and `<PackageReference>` entries in the project file seed the scopes, propagated down the graph (a `Condition` mentioning `debug`/`test` marks a package `dev`; anything unscoped defaults to `prod`).
- None of the four records license data, so every package here has license `unknown`.

**Swift and Flutter/Dart notes.** PURLs are `pkg:swift/<host>/<owner>/<repo>@<version>` (OSV ecosystem `SwiftURL`) and `pkg:pub/<name>@<version>`, with `?repository_url=` / `?vcs_url=` qualifiers on pub packages from a non-pub.dev registry or a git repository. Local packages (SwiftPM `fileSystem` / `localSourceControl`, pub `path`) and pub `sdk` packages are skipped, and CocoaPods (`Podfile.lock`) is intentionally not scanned because OSV has no CocoaPods ecosystem. A SwiftPM pin on a branch or bare commit is inventoried with an empty version and dropped from OSV queries. Scopes: Swift lockfiles carry no dev/prod signal, so every Swift package is `prod`; for pub, `direct dev` → `dev` and everything else → `prod` (a transitive dependency's origin isn't recorded), and the `package_config.json` fallback reports `prod`. Neither lockfile records a dependency graph or license data, so these packages have no introduced-by/parent edges and their license is `unknown`. Neither ecosystem has firewall (`check` / `install`).

#### Platform scanning (Linux)

When invoked with `scan_os: true` on Linux, the scanner reads the host's system package database directly — no elevated privileges required — and includes all installed system packages in the scan inventory.

| Distribution | Package Manager | Source | PURL type |
|---|---|---|---|
| Ubuntu | dpkg | `/var/lib/dpkg/status` | `pkg:deb/ubuntu/` |
| Debian | dpkg | `/var/lib/dpkg/status` | `pkg:deb/debian/` |
| Alpine / Alpaquita | apk | `/lib/apk/db/installed` | `pkg:apk/alpine/` |
| Red Hat / RHEL | rpm | rpm database (`rpmdb.sqlite` or `Packages`) | `pkg:rpm/redhat/` |
| AlmaLinux | rpm | rpm database (`rpmdb.sqlite` or `Packages`) | `pkg:rpm/almalinux/` |
| Rocky Linux | rpm | rpm database (`rpmdb.sqlite` or `Packages`) | `pkg:rpm/rocky-linux/` |
| CentOS / Fedora | rpm | rpm database (`rpmdb.sqlite` or `Packages`) | `pkg:rpm/redhat/` |

The distribution is read from `/etc/os-release` (`/usr/lib/os-release` as a fallback; under the image root for Docker scans): `ID` is tried first, then each `ID_LIKE` token, so derivatives such as Amazon Linux (`ID_LIKE="centos rhel fedora"`) resolve to their parent family. A distribution that matches none of Debian, Ubuntu, Alpine, Red Hat, AlmaLinux or Rocky (e.g. SUSE, Arch) stops the OS scan with an "Unsupported OS ecosystem" error rather than guessing.

Each package entry includes its binary install paths and direct dependency edges as reported by the package database. Each package is also tagged with the distro release it was read from (`almalinux-8.10`, …), which UBEL uses to match advisories to that release — see [OS Package Release Matching](#os-package-release-matching).

**No package-manager binaries are executed to read installed packages** (`dpkg`, `apk` and `rpm` are not required, on a live host or in a Docker image scan). The rpm database is parsed in-process (`sca/rpmdb_reader.js`), and the format is detected from the file's magic bytes rather than its name:

- Berkeley DB Hash, `Packages` — RHEL/CentOS/Alma/Rocky ≤ 8, Amazon Linux 2 (little- and big-endian).
- SQLite, `rpmdb.sqlite` — RHEL/Alma/Rocky ≥ 9, Fedora, Amazon Linux 2023, including committed but not yet checkpointed `-wal` data.
- Searched in `/var/lib/rpm`, `/usr/lib/sysimage/rpm`, `/usr/share/rpm` (under the image root for Docker scans).
- Not supported: NDB (`Packages.db`, SUSE) — the scan stops with a clear error.

When the scan runs on Windows (e.g. `ubel-docker` against an extracted image), extracted files carry no POSIX permission bits, so whether an rpm-owned file counts as executable is taken from the mode recorded in the rpm header.

#### Platform scanning (Windows)

When invoked with `scan_os: true` on Windows, the scanner probes the registry and known binary paths — no elevated privileges required — and enumerates the following software components using CPE 2.3 identifiers:

| Category | Components |
|---|---|
| Operating system | Windows 10 / 11 (build-accurate CPE version) |
| Security | Windows Defender |
| Runtimes | Node.js, Python, PHP, Go, Rust, Ruby, JRE, JDK |
| .NET | All installed .NET Core / Desktop / ASP.NET runtimes (multi-version) |
| Browsers | Chrome, Firefox, Microsoft Edge |
| Developer tools | Git, Docker Desktop, Visual Studio Code / Visual Studio IDE, Cursor, VSCodium, Claude Code |
| Shell | PowerShell |

Each component is reported with its actual license or vendor EULA (see [License Compliance](#license-compliance)) — proprietary Microsoft/vendor components (Windows itself, Defender, Edge, VS Code/Visual Studio IDE, Chrome, Docker Desktop, Cursor, Claude Code) resolve to a `LicenseRef-*` identifier rather than `unknown`; open-source runtimes and tools resolve to their real SPDX id (e.g. `MIT` for Node.js/.NET, `PSF-2.0` for Python, `GPL-2.0-only WITH Classpath-exception-2.0` for JRE/JDK).

**Component ids are CPE 2.3 strings, not PURLs.** A Windows component's `id` is its full CPE (e.g. `cpe:2.3:a:python:python:3.12.4:*:*:*:*:*:*:*`), its `ecosystem` is `windows`, and the same string is the `affected_package_id` of every NVD finding against it. The version is part of the id, so the same product installed at several paths with one version is **one** component (all paths listed under `paths`), and an upgraded product is a different id. This is what the [Diffs](#diffs-against-the-previous-report) of an `os_sca` report compare on.

---

### `check`

Dry-run: resolves the given packages (or, for npm/pnpm/bun/composer, the existing lockfile) via each ecosystem's own dry-run mechanism, scans the resolved set, and exits. Nothing is installed; npm/pnpm/bun/composer's lockfiles are fully reverted to their original state afterwards (pip/uv/apt/dnf/yum have no lockfile to revert — see [Firewall Mechanics](#firewall-mechanics)).

```bash
# Scan specific packages without installing
ubel-npm check lodash express

# Scan the current lockfile with no changes
ubel-npm check

# PHP: scan a specific package, or the existing composer.lock with no changes
ubel-composer check monolog/monolog
ubel-composer check

# Python and Linux equivalents
ubel-pip check requests==2.31.0
ubel-uv check requests==2.31.0
ubel-conda check numpy=1.26
ubel-apt check curl
```

Exits `0` if policy passes, `1` if policy blocks or the scan fails.

---

### `install`

Same pipeline as `check`, but proceeds to install if and only if the policy decision is **allow** — via `npm ci` / `pnpm install --frozen-lockfile` / `bun install` for the npm family, `composer install --no-scripts --no-plugins` for composer, `pip install --only-binary=:all: --no-deps -r <requirements>` / `uv pip install --only-binary=:all: --no-deps -r <requirements>` for pip/uv (the same generated file either way), `conda create|install --no-deps --file <exact-pinned specs>` for conda, or `sudo <apt|dnf|yum> install -y` for the Linux host binaries.

```bash
ubel-npm install lodash@4.17.21 express
ubel-npm install                          # resolves from existing lockfile

ubel-pnpm install react react-dom
ubel-bun install

ubel-composer install monolog/monolog:^3.0
ubel-composer install                     # resolves from existing composer.lock

ubel-pip install requests==2.31.0
ubel-pip install                          # resolves from ./requirements.txt
ubel-uv install requests==2.31.0          # same fallback and generated-file install as ubel-pip
ubel-pipx install black                   # isolated venv + global shim

ubel-apt install curl                     # ubel-dnf / ubel-yum work the same way
```

If the policy blocks, installation is aborted and the process exits `1`. For npm/pnpm/bun/composer the lockfile is also reverted; pip/uv/apt/dnf/yum have nothing to revert — the real install command simply never runs.

---

### `init`

Every `init` creates the folder's [asset id](#asset-id-ubel_assetjson) (`.ubel/ubel_asset.json`; `$HOME/.ubel/ubel_machine.json` for `ubel-apt`/`ubel-dnf`/`ubel-yum`) if it doesn't exist, and prints it — `[+] Asset id created: <id>` the first time, `Asset id already exists: <id>` after that (the id never changes), or the `--asset-id` value with nothing written. It exits `1` if the file can't be written. Beyond that, `init` is a no-op on npm/pnpm/bun/yarn/composer/cargo (nothing to provision — a lockfile is created lazily by the package manager itself on first `check`/`install`; for composer, a minimal `composer.json` is likewise created lazily on first `check`/`install` if one doesn't already exist — see [Firewall Mechanics § composer](#composer)). On `ubel-pip`/`ubel-pipx`/`ubel-apt`/`ubel-dnf`/`ubel-yum`, it provisions a stdlib `venv` at `<projectRoot>/venv` (or wherever `venvDir` is set programmatically) and exits — this happens **regardless of which of those five binaries you run**, including the Linux ones, since venv provisioning is shared, generic setup rather than something specific to any one package manager. `ubel-uv init` is the one exception: it provisions the venv via uv's own `uv init --bare` + `uv venv` instead, so the result is a project uv itself recognizes (`pyproject.toml` present), not just a stdlib interpreter uv is pointed at via `--python`; `--bare` skips uv's normal `README.md`/`main.py`/`.python-version`/`git init` scaffolding, since this is very often being run straight in the caller's real project root, not a fresh scratch directory. Both steps are skipped if already done (existing `pyproject.toml`, existing venv), so it's safe to call repeatedly. `ubel-pip`/`ubel-uv`/`ubel-pipx` all still run their respective provisioning implicitly on first `check`/`install` if the venv doesn't exist yet, so calling `init` explicitly is only needed to provision ahead of time or at a non-default path.

```bash
ubel-pip init
```

`ubel-conda init` creates an empty conda environment at `<projectRoot>/conda-env` with `conda create --yes --prefix`, and does nothing if one is already there. It's never required — `ubel-conda check` creates nothing and `install` creates the environment when it needs it — it just provisions ahead of time.

---

### `install-hook` / `uninstall-hook`

Install / remove the single ubel git pre-commit hook: a secrets scan on every commit, plus `<engine> health` — a **dependency scan only**, no OS scan — on every commit too (set `UBEL_HOOK_SCA=auto` to run it only when a commit stages a package manifest or lockfile, or `off` to skip it). See [Pre-commit Hook](#pre-commit-hook) above for the full behavior, chaining rules, and file patterns.

```bash
ubel-npm install-hook              # install the pre-commit hook (secrets + dependency scan)
ubel-npm install-hook --force      # chain to an existing foreign hook
ubel-npm uninstall-hook            # remove it again
```

Supported on every engine except `docker` (no repo checkout) and `apt`/`dnf`/`yum` (they scan the host, not a repo).

---

### `threshold`

Sets the severity level at or above which vulnerabilities block the scan. Accepts `low`, `medium`, `high`, `critical`, or `none` (disable threshold blocking). Available on every engine.

```bash
ubel-npm threshold high       # block high and critical
ubel-npm threshold critical   # block critical only
ubel-npm threshold none       # disable severity blocking

ubel-composer threshold high  # composer works the same way

ubel-pip threshold high
ubel-uv threshold high
ubel-apt threshold high       # ubel-dnf / ubel-yum work the same way
```

Infections (`MAL-*` advisories) are always blocked regardless of this setting.

The threshold is persisted to the local policy file and applies to all subsequent scans until changed. To apply a level to a single run without saving it, use [`--threshold`](#per-run-policy-flags) instead.

---

### `block-unknown`

Controls whether packages with unknown-severity vulnerabilities are blocked. Available on every engine.

```bash
ubel-npm block-unknown true
ubel-npm block-unknown false

ubel-composer block-unknown true

ubel-pip block-unknown true
ubel-uv block-unknown true
```

Like `threshold`, this is persisted. For a one-off run use [`--block-unknown`](#per-run-policy-flags).

---

### `license-risk`

**npm/pnpm/bun/yarn/composer only** — not exposed as a subcommand on `ubel-pip`/`ubel-uv`/`ubel-pipx`/`ubel-apt`/`ubel-dnf`/`ubel-yum`, matching those CLIs' narrower eight-mode surface (`health`/`check`/`install`/`init`/`threshold`/`block-unknown`/`block-undetermined`/`reachable-only`) — `ubel-cargo` shares it too, but its `init` only creates the asset id. Sets the license risk level at or above which a `health` scan is blocked. Accepts `none`, `low`, `medium`, or `high`. Order: `low → medium → high`.

```bash
ubel-npm license-risk high     # block only high-risk licenses (e.g. GPL/AGPL, proprietary EULAs)
ubel-npm license-risk medium   # block medium and up (also weak-copyleft: MPL, LGPL, EPL, CDDL)
ubel-npm license-risk none     # disable license-risk blocking (default)
```

Unlike `threshold`/`block-unknown`, this gate is only ever evaluated on `health`-mode scans — see [License Compliance](#license-compliance) for why license classification itself is restricted to `health` mode. Setting it on `check`/`install` policy files has no effect on those scans.

---

### `license-block-unknown`

**npm/pnpm/bun/yarn/composer only**, same scope restriction as `license-risk` above. Separately controls whether packages whose license couldn't be classified at all cause a block — distinct from `license-risk` above, which only governs the `low`/`medium`/`high` buckets and deliberately never blocks on `unknown`.

```bash
ubel-npm license-block-unknown true
ubel-npm license-block-unknown false   # default
```

---

### `block-undetermined`

**All engines.** Blocks the scan when any component is left `undetermined` — it has no version, or it was resolved from git, a tarball URL or a local path (or is a non-Python conda package), so it was never matched against a vulnerability database. See [Policy](#policy) for the full semantics.

```bash
ubel-npm block-undetermined true    # default
ubel-npm block-undetermined false
```

On by default: a component UBEL could not check against vulnerability data is a failure rather than a warning, so a clean result is never silently partial. Turn it off where conda and VCS/URL dependencies are common and a warning is enough. The block reason names the offending components.

---

### `reachable-only`

**All engines.** Controls whether the vulnerability policy rules apply to every vulnerability or only to *reachable* ones — see [Policy](#policy) for the full semantics.

```bash
ubel-npm reachable-only true
ubel-npm reachable-only false   # default
```

Off by default. Secrets and license rules are never affected by it.

Same `health`-mode-only scope as `license-risk`. Off by default: an `unknown` classification is usually a detection gap (unparseable free-text license, missing metadata) rather than an actual compliance finding, so this is opt-in even on a strict `license-risk` policy — a fresh scan of an unfamiliar codebase can otherwise block on packages nobody has actually looked at yet, purely because their metadata didn't parse.

---

## Per-run policy flags

Every policy field that has a mode can also be passed as a flag on `health`, `check`, and `install`. A flag overrides the saved policy **for that one invocation only** — the policy file is restored when the process exits (clean run, policy block, scan failure, or Ctrl-C), so it's byte-for-byte what it was before. Use the modes above (`threshold`, `block-unknown`, ...) when you want the change to stick.

| Flag | Overrides | Values | Engines |
|---|---|---|---|
| `--threshold <level>` | `severity_threshold` | `low` \| `medium` \| `high` \| `critical` \| `none` | all |
| `--block-unknown [true\|false]` | `block_unknown_vulnerabilities` | `true` \| `false` (bare flag = `true`) | all |
| `--license-risk <level>` | `license_risk_threshold` | `none` \| `low` \| `medium` \| `high` | npm/pnpm/bun/yarn/composer |
| `--license-block-unknown [true\|false]` | `block_unknown_license_risk` | `true` \| `false` (bare flag = `true`) | npm/pnpm/bun/yarn/composer |
| `--block-kev [true\|false]` | `block_kev` | `true` \| `false` (bare flag = `true`) | all |
| `--epss-threshold <value>` | `epss_threshold` | a fraction in (0, 1] (`0.1`), a percentage (`10%`), or `none` | all |
| `--block-undetermined [true\|false]` | `block_undetermined` | `true` \| `false` (bare flag = `true`) | all |
| `--reachable-only [true\|false]` | `reachable_only` | `true` \| `false` (bare flag = `true`) | all |

Both `--flag value` and `--flag=value` are accepted, and flags can sit anywhere among the package arguments. Anything that isn't one of these flags is treated exactly as before. An invalid value, or a license flag on pip/uv/pipx/poetry/conda/cargo/apt/dnf/yum, exits `1` with an error before any scan starts. For `--epss-threshold`, a bare number above 1 (e.g. `10`) is rejected as ambiguous — write `0.1` or `10%` — and `0` is rejected because it would block everything; use `none` to disable. `--block-kev` and `--epss-threshold` have no persistent mode: to change them permanently, edit `config.json` (see [Policy](#policy)). `ubel-docker` has its own flags (`--no-pull`, `--keep`) and doesn't take these.

```bash
# Block only critical vulnerabilities for this run; saved policy untouched
ubel-npm check --threshold critical

# Stricter gate for one install
ubel-pnpm install --threshold=medium --block-unknown react

# CI: fail a health scan on high-risk licenses without editing the shared policy file
ubel-npm health --license-risk high --license-block-unknown

# Linux / Python engines take the vulnerability flags (severity, unknown, KEV, EPSS)
ubel-apt check --threshold critical curl
ubel-pip install --threshold high requests==2.31.0

# Block anything with EPSS >= 5% for this run, but don't block on KEV membership
ubel-npm check --epss-threshold 5% --block-kev false

# Only let vulnerabilities that are reachable from your code fail this run
ubel-npm health --reachable-only
ubel-npm --reachable-only          # same: a flag with no mode runs `health`
```

`license-risk` / `license-block-unknown` keep their usual scope: they're only evaluated on `health` scans, so passing them to `check`/`install` has no effect on the result.

**Precedence:** flag > saved policy > default policy.

---

## Policy

Policy is stored as JSON at `.ubel/local/policy/config.json` relative to the project root — except for `ubel-apt`/`ubel-dnf`/`ubel-yum`, where it's relative to `$HOME` instead (`~/.ubel/local/policy/config.json`), since there's no "project" for host-level OS packages; see [Firewall Mechanics](#firewall-mechanics). The schema and every field below is identical either way.

Default policy created on first run:

```json
{
    "severity_threshold": "high",
    "block_unknown_vulnerabilities": true,
    "license_risk_threshold": "none",
    "block_unknown_license_risk": false,
    "block_undetermined": true,
    "block_kev": true,
    "epss_threshold": 0.1,
    "reachable_only": false
}
```

**Severity threshold** — vulnerabilities at or above this level cause a block. Severity order: `low → medium → high → critical`.

**Block unknown** — when `true`, any vulnerability whose severity cannot be determined also causes a block.

**License risk threshold** — packages whose license risk is at or above this level cause a block. Risk order: `low → medium → high`. Defaults to `"none"` (disabled) — unlike the vulnerability gates above, this is opt-in even when license classification runs, because license detection has real gaps (free-text licenses, missing metadata) and legal risk tolerance for e.g. weak copyleft varies by organization. This threshold never blocks on `unknown` regardless of how strict it's set — see `block_unknown_license_risk` below. This gate is also a no-op outside `health`-mode scans, since `license_stats` is only populated there — see [License Compliance](#license-compliance).

**Block unknown license risk** — separately controls whether packages whose license couldn't be classified at all cause a block. Defaults to `false`, for the same reason `license_risk_threshold` excludes `unknown` from its ordered levels: an unclassified license is more often a detection gap than a real finding. Same `health`-mode-only scope.

**Block undetermined** — when `true`, any component whose state is `undetermined` causes a block: a component with no version, one resolved from git, a tarball URL or a local path (the lockfile parser marks these with a `vcs_url` / `download_url` / `file` purl qualifier), or a non-Python conda package. None of these is matched against OSV/NVD, so a clean result says nothing about them. Defaults to `true`; the block reason lists the component names. It is not affected by `reachable_only`, since there is no vulnerability to be unreachable. Set it persistently with `ubel-npm block-undetermined true`, or for one run with `--block-undetermined`.

**Block KEV** — when `true` (the default), any vulnerability listed in the CISA Known Exploited Vulnerabilities catalog causes a block, regardless of its severity. Policy files created before this field existed pick up the default automatically.

**EPSS threshold** — vulnerabilities whose EPSS score is at or above this value cause a block, regardless of severity. Stored as a fraction (`0.1` = 10%); defaults to `0.1`. Set to `"none"` to disable.

Both rules need data from an external feed; if it couldn't be fetched the rule cannot fire — see [Exploit Intelligence](#exploit-intelligence-kev--epss).

**Reachable only** — when `true`, the vulnerability rules above (severity threshold, block unknown, KEV and EPSS) are applied to **reachable vulnerabilities only**. A vulnerability the [reachability analysis](#reachability-analysis) confirms is unreachable (`reachability.reachable === false`) is still listed in the report, but it is marked `allow` (with `policy_exempt: "unreachable"`) and never blocks. A vulnerability with no reachability result is not exempted. Defaults to `false`, in which case reachability has no effect on the verdict. Set it persistently with `ubel-npm reachable-only true`, or for one run with `--reachable-only`. A passing verdict says how many findings were skipped, e.g. `Policy passed (note: 3 unreachable vulnerabilities not evaluated (reachable_only))`.

It does **not** change the always-enforced rules: infections (`MAL-`) and secrets always block, and a **KEV** vulnerability still blocks even if it was judged unreachable (while `block_kev` is on) — it is known to be exploited, so the static estimate doesn't override it. The license rules are untouched. EPSS, severity and unknown-severity findings in unreachable packages are skipped. If the reachability analysis fails during a scan, nothing is exempted and a warning is printed.

**Infections** — advisories with IDs beginning `MAL-` are always blocked and are not subject to any of the settings above.

---

## Exploit Intelligence (KEV & EPSS)

Severity says how bad a flaw *could* be; these two feeds say whether it is actually being exploited or is likely to be. Every vulnerability is enriched with:

| Field | Source | Meaning |
|---|---|---|
| `is_kev` | [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | `true` if the CVE is in the catalog, `false` if not, `null` if the catalog couldn't be fetched |
| `kev_added` | CISA KEV | Date the CVE was added to the catalog (`YYYY-MM-DD`), else `null` |
| `kev_deadline` | CISA KEV | CISA's remediation due date, else `null` |
| `epss_score` | [FIRST EPSS](https://api.first.org/data/v1/epss) | Probability (0–1) of exploitation in the next 30 days, else `null` |
| `epss_percentile` | FIRST EPSS | Percentile (0–1) of that score among all scored CVEs, else `null` |

`null` always means *unknown* (feed down, or no EPSS score exists for the CVE), never "not exploited" or `0`. The HTML report shows `epss_score` and `epss_percentile` as percentages (×100) and flags KEV entries with a badge; The JSON report keeps the raw 0–1 values. The SBOM and SARIF outputs carry them too — see [Output](#exploit-intelligence-output).

**CVE matching.** OSV advisories are frequently GHSA/other ids, so the CVE is taken from the vulnerability `id` if it starts with `CVE-`, and from its `aliases` otherwise. If an advisory maps to several CVEs, it is KEV if any of them is, and the highest EPSS score is reported. The CVE ids are also printed next to the advisory id in the console findings list:

```
• GHSA-xxxx-xxxx-xxxx  [CVE-2026-88779]  HIGH (8.1)
```

**Policy.** With the defaults, a scan blocks on any KEV entry (`block_kev: true`) and on any vulnerability with `epss_score >= 0.1` (10%), whatever its severity. Both are tunable with [`--block-kev` / `--epss-threshold`](#per-run-policy-flags) or in `config.json`. The block reason names the offending ids, e.g. `Blocked by policy: 1 known-exploited (CISA KEV) vulnerability detected: GHSA-xxxx-xxxx-xxxx`.

**When a feed is unreachable.** Unlike OSV/NVD (where a failed lookup fails the scan, because a missing answer would look like "no vulnerabilities"), KEV/EPSS only *add* risk signal, so an outage degrades the result instead of aborting it:

- the scan completes and the affected fields are `null`;
- a warning is printed, shown in the HTML decision box, and recorded under `threat_intel` in the report (`status` of `ok`, `partial`, `unavailable` or `skipped` per feed, plus the error);
- the matching policy rule is not enforced for that run, and a passing verdict says so — e.g. `Policy passed (note: CISA KEV data unavailable — not enforced for this scan)`;
- other rules (severity, the other feed, infections, secrets) are unaffected.

Each feed is tried with a 15-second timeout and two retries. There is currently no endpoint override for either feed.

### Exploit intelligence output

<a id="exploit-intelligence-output"></a>

- **JSON**: the five fields above on every vulnerability, plus `threat_intel` (feed status and warnings).
- **SBOM (CycloneDX v1.6)**: on each `vulnerabilities[]` entry, the properties `kev.listed` (`true`, `false` or `unknown`), `kev.date_added` and `kev.due_date` (KEV entries only), and `epss.score` / `epss.percentile` (raw 0–1; `unknown` when no score). A KEV entry also gets an advisory link to the CISA catalog. EPSS is also added as a second `ratings[]` entry (`method: "other"`, source `FIRST EPSS`) whose `score` is the raw 0–1 probability (the same scale as the `epss.score` property; the `justification` text states the percent), since CycloneDX 1.6 has no EPSS method. Nothing is written when enrichment never ran. The root `properties` carry `kev_vulnerabilities` (count) and `ubel:threat_intel` (feed status as a JSON string) — read the count together with that status, because a feed outage leaves the count at 0.
- **SARIF 2.1.0**: rules and results carry `is_kev`, `kev_added`, `kev_deadline`, `epss_score` and `epss_percentile` in `properties` (`null` = unknown); rules get the tags `kev` / `known-exploited` / `epss` where they apply. Each result gets a `rank` (0–100): 100 for a KEV entry, otherwise the EPSS probability ×100, omitted when there is no signal. A KEV result is reported at level `error` whatever its severity — reachability never downgrades it. The run's `properties.threat_intel` holds the feed status.

---

## Fixed-Configuration Scan CLIs

`ubel-agent`, `ubel-cicd`, and `ubel-platform` are thin wrappers around the same `health`-mode scan engine as `ubel-npm health` — each hardcodes a specific `SCA_scan()` option set for one deployment context, rather than exposing the full `<engine> <mode>` argument surface. All three: take a single optional path argument (defaults shown below), print the full JSON report to stdout, always write reports to disk exactly like any other scan (see [Reports](#reports)), and use the same exit-code contract as `check`/`install` — `0` if policy passes, `1` if policy blocks or the scan itself throws.

| Binary | Target (arg default) | `scan_os` | `scan_node` (full-stack) | `scan_secrets` | Fixed `scan_scope` |
|---|---|---|---|---|---|
| `ubel-agent` | `process.cwd()` | ✅ | ✅ | default | `agent` |
| `ubel-cicd` | `process.cwd()` | ✅ | ✅ | default | `cicd` |
| `ubel-platform` | home directory (`os.homedir()`) | ✅ | ❌ | ❌ (forced off) | `developer_platform` |
| `ubel-secrets` | `process.cwd()` | ❌ | ❌ | ✅ (forced on; `scan_os`/`scan_node` forced off) | `secrets` |
| `ubel-license` | `process.cwd()` | ❌ | ✅ (full-stack) | ❌ (forced off; `scan_vulns` also forced off) | `license` |

```bash
# Scan an AI agent's sandboxed working directory before it's allowed to run
# further tool calls — OS packages + every app ecosystem in the sandbox.
ubel-agent /path/to/agent/workspace

# Post-build CI/CD scan of the final built workspace (after install, before deploy)
ubel-cicd /path/to/build/output

# Host/developer-machine platform scan — OS packages and installed dev
# tools/runtimes only, no application dependency resolution. Defaults to
# the invoking user's home directory when no path is given.
ubel-platform
ubel-platform /path/to/specific/directory
```

`scan_scope` only affects labeling in the report (`scan_info.scan_scope`), how reports are filed and named, and the report's [`asset_type`](#asset-types-asset_type) — `license` and `secrets` select the `.licenses` / `.secrets` report tag and history folder (see [File naming](#file-naming-the-tag)); `agent` makes the asset type `agent`, `developer_platform` makes it `machine`, and `cicd` leaves it `codebase` — it has no effect on scan behavior itself. All three are also reachable programmatically via `SCA_scan()`/`main()` with the same options, for embedding in a VS Code extension, an orchestration agent, or a custom CI step (see [Programmatic API](#programmatic-api)).

---

## Re-scanning an SBOM: `ubel-resbom`

`ubel-resbom` takes an SBOM that **UBEL itself wrote earlier** and scans it again against today's vulnerability data. It is the answer to *"a release we shipped three months ago was clean — is it still?"*: every other CLI resolves dependencies from a project, a lockfile, an installed environment or an image, while `ubel-resbom` needs none of those. The component list and the dependency graph are read out of the SBOM, then the engine's own pipeline runs on them — OSV / NVD lookup, [KEV and EPSS](#exploit-intelligence-kev--epss), [policy](#policy), [suggested fixes](#recommended-package-fixes), [executive summary](#executive-summary), JSON / HTML / SBOM / SARIF — exactly as for any other scan.

- **Nothing is resolved, installed or reverted.** No package manager runs, no lockfile is read or touched, no dry-run happens — so there is no `check` / `install` mode and no [firewall mechanics](#firewall-mechanics) involved. It works on a machine that has none of the project's tooling (a CI job, a scheduled audit runner, a laptop without the language toolchain).
- **It only needs the network for the lookups.** The same OSV / NVD / KEV / EPSS access as any scan; `UBEL_OSV_ENDPOINT` / `UBEL_NVD_ENDPOINT` apply (see [Environment Variables](#environment-variables)).
- **Same exit-code contract as the policy gate** — see [Exit codes](#exit-codes-ubel-resbom) — so it can fail a scheduled job when a shipped artifact turns vulnerable.

### Usage

```
ubel-resbom <sbom.cdx.json> [policy flags] [--asset-id <asset-id>] [--redact-paths]
```

There is exactly one positional argument, the path of the SBOM. There are no modes (`health`, `check`, `install`, `init`, … do not exist here) and `install-hook` / `uninstall-hook` are not available. `ubel-resbom --help` prints the usage.

```bash
# Re-scan the SBOM of the last scan in this folder
ubel-resbom .ubel/reports/latest.sca.cdx.json

# An SBOM from a CI artifact, a release bundle, or an old history zip (unzipped first — see "Input")
ubel-resbom ./release/report.sca.cdx.json

# Stricter gate for this run only: the saved policy is untouched
ubel-resbom latest.npm_firewall.cdx.json --threshold high --block-kev

# Only fail on vulnerabilities that are reachable
ubel-resbom latest.sca.cdx.json --reachable-only

# File the new reports under a different asset instead of the SBOM's own
ubel-resbom latest.sca.cdx.json --asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13
```

**Policy.** The policy is the one in `./.ubel/local/policy` of the **current directory** — that folder (not the SBOM's original project) is where `ubel-resbom` reads the policy from and where it writes the `latest.*` reports. The per-run flags override it for this run only and leave the saved policy as it was, exactly like on the other CLIs (see [Per-run policy flags](#per-run-policy-flags)): `--threshold`, `--block-unknown`, `--block-kev`, `--epss-threshold`, `--block-undetermined`, `--reachable-only`, `--license-risk`, `--license-block-unknown`. Malicious-package (infection) findings block whatever the policy says. `--asset-id` and `--redact-paths` work as on every UBEL CLI (see [`--asset-id`](#setting-the-asset-id-for-one-run---asset-id) and [`--redact-paths`](#redacting-local-paths---redact-paths)); `asset-id`, `set-asset-id` and `version` act on the current folder's asset like on any other CLI — not on the SBOM's.

### Input

`ubel-resbom` reads a **CycloneDX JSON SBOM written by UBEL**:

| Accepted | Not accepted |
|---|---|
| `latest.<tag>.cdx.json` from `.ubel/reports/` | A report bundle — the `.zip` from `$HOME/.ubel/history/<asset_id>/` or `latest_reports/` has to be **unzipped first**; use the `report.<tag>.cdx.json` inside it |
| `report.<tag>.cdx.json` from a history zip | Any non-CycloneDX document (SPDX, a UBEL JSON report, …) — `bomFormat` must be `CycloneDX` |
| A `*_resbom` SBOM (re-scanning a re-scan keeps the tag; it never grows to `…_resbom_resbom`) | A CycloneDX document without a `components` array |

An unreadable file, invalid JSON, a non-CycloneDX document or a missing `components` array stops the run with exit code `2` and a message saying which. Any SBOM UBEL writes qualifies — SCA `health`, host `os_sca`, `docker_sca`, `agent_sca`, editor-extension and firewall (`check` / `install`) SBOMs. (`ubel-license` and `ubel-secrets` write no SBOM.)

An SBOM is recognized as UBEL's when its `metadata.properties` carry a `report_id` or its tool is named UBEL. A CycloneDX file from another tool is still re-scanned, best effort, with a warning on stderr: scan type, asset and environment are unknown and the run is treated as a `health` scan. Warnings are also printed when the SBOM has no valid report id (the report type is then worked out from the scan type, engine and scope the SBOM recorded), when components without a `bom-ref` or `purl` had to be skipped, and when the SBOM lists no components (the new reports are then empty).

### What is read from the SBOM, and what is computed again

| From the SBOM | Used for |
|---|---|
| Each component's `purl` / `bom-ref`, `name`, `version`, `type`, `licenses`, `cpe`, `hashes` | The inventory that is looked up. The ecosystem is taken from the purl. A component with no `version` stays `undetermined`; duplicates (same `bom-ref`) are merged |
| The `dependencies` graph | Dependency edges — `introduced_by` and `parents` are derived from it again |
| Component properties `scopes`, `paths`, `distro` | Dev / prod scope, install paths, and — for `deb` / `rpm` / `apk` packages — the distro release (`ubuntu-24.04`, `almalinux-8`, …) the advisories are matched against (see [OS Package Release Matching](#os-package-release-matching)) |
| `metadata.properties` | What the original scan was — scan type (`health` / `check` / `install`), scan scope, engine and engine version, report type, asset id / name / type, machine id, runtime, git branch / commit / URL, OS id / name / version |
| The root property `ubel:secrets` | The secrets-in-source findings of the original scan |
| `reachability.*` properties on each vulnerability | The reachability verdicts the original scan reached (see below) |

Computed **again, from current data**: the vulnerability lookup (OSV / NVD) and its enrichment (CVSS, fixes, references), KEV and EPSS, the component `state` (`safe` / `vulnerable` / `infected`), the policy decision and per-vulnerability policy marks, [suggested fixes](#recommended-package-fixes), [compliance mapping](#compliance-framework-mapping), the [executive summary](#executive-summary), and the JSON / HTML / SBOM / SARIF reports. [License classification](#license-compliance) is computed again too, but — as everywhere — only when the SBOM came from a `health` scan; SBOMs of `check` / `install` scans carry none, so `--license-risk` and `--license-block-unknown` have nothing to act on there.

**Carried over unchanged**, because there is no project here to look at again:

- **Asset identity** — asset id, name, type and machine id (see below).
- **Environment** — the runtime (environment, version, platform, architecture, cwd), git metadata and OS metadata the SBOM recorded: the report describes the environment the SBOM was made in, not the machine it is re-scanned on. (An SBOM from before the OS was recorded gets the OS of this machine, unless it came from another platform or from a container image.)
- **Secrets-in-source findings** — never re-scanned (there is no source tree); the findings in the SBOM are carried into the new report with their compliance mapping. An SBOM that carried none gives a report with the secrets pass disabled.
- **Reachability verdicts** — see below.

**Reachability.** Without a source tree there is no import scan. Findings the SBOM already had keep the verdict it recorded (reached with the source in hand: `reachable`, `level`, `confidence`, `rationale`, `tags` and the underlying signals), matched by `<advisory id>|<purl>`. A finding that is **new** since the SBOM was written gets the graph-only analysis (package type, scope, depth, attack vector, number of paths) — without import confirmation, so treat its verdict as less certain than the carried-over ones. `--reachable-only` uses both. See [Reachability Analysis](#reachability-analysis).

**Older SBOMs.** SBOMs written before `ubel-resbom` existed lack a few properties — component `distro`, OS and engine info. They are optional and simply absent from the re-scan; in particular an OS-package SBOM without `distro` cannot be scoped to a release.

### Outputs

The reports follow the scan the SBOM came from. The [file tag](#file-naming-the-tag) is **`<source tag>_resbom`**:

| SBOM's scan | Tag of the re-scan | JSON | HTML | SBOM | SARIF |
|---|---|:---:|:---:|:---:|:---:|
| `sca`, `docker_sca`, `agent_sca`, `<editor>_sca` | `sca_resbom`, `docker_sca_resbom`, `agent_sca_resbom`, `<editor>_sca_resbom` | ✅ | ✅ | ✅ | ✅ |
| `os_sca` | `os_sca_resbom` | ✅ | ✅ | ✅ | ❌ |
| `<engine>_firewall`, `docker_firewall` | `npm_firewall_resbom`, `apt_firewall_resbom`, … | ✅ | ✅ | ✅ | ❌ |

```
.ubel/reports/latest.<tag>_resbom.json
.ubel/reports/latest.<tag>_resbom.html
.ubel/reports/latest.<tag>_resbom.cdx.json
.ubel/reports/latest.<tag>_resbom.sarif.json          ← only for the tags marked ✅ above

$HOME/.ubel/history/<asset_id>/<timestamp>.<tag>_resbom.zip        ← report.<tag>_resbom.*
$HOME/.ubel/latest_reports/<asset_id>/latest.<tag>_resbom.zip
```

(`<tag>` in `latest.<tag>_resbom.*` is the source scan's tag — `latest.sca_resbom.json`, `latest.npm_firewall_resbom.html`, …) A re-scan therefore never overwrites the `latest.<tag>.*` files of the scan it came from. The reports are written whether the policy passes or blocks. The new report carries a fresh [`report_id`](#report-id-report_id) (`UBEL-<tag>_resbom-<asset_id>-<uuid>`), and `scan_info.type` keeps the original scan type (`health`, `check` or `install`). The new SBOM is derived from the old one — its `metadata.properties` keep the asset, environment, git and secrets data — so a re-scan can itself be re-scanned later.

### Asset

By default the new reports are filed under **the asset the SBOM came from**: the SBOM's asset id puts the zip into the same `$HOME/.ubel/history/<asset_id>/` folder as the original scan's zips, and the asset name, asset type and machine id are carried over too (the report's `machine_id` is the machine the SBOM was made on, not the one running `ubel-resbom`). Nothing is written to `ubel_asset.json` for it.

- `--asset-id <id>` wins: the reports are filed under that id, and — when it differs from the SBOM's — the SBOM's asset name, type and machine id are **not** carried onto it; they are derived as for any scan in the current folder.
- An SBOM with no usable asset id (from another tool, or from before asset ids existed) is filed under the current folder's own asset, like any scan.

### Exit codes (`ubel-resbom`)

| Code | Meaning |
|---|---|
| `0` | The scan completed and the policy passed |
| `1` | The policy blocks (vulnerabilities, infections, KEV / EPSS, license risk, … per the policy), or the command line is wrong (no SBOM path, more than one, an unknown option, an invalid policy-flag value) |
| `2` | The scan did not complete: the SBOM is unreadable or invalid, the advisory lookup was incomplete (it fails closed, like every scan), a report could not be written, or `--asset-id` is not a valid id |

Set `DEBUG=1` for the stack trace of an exit-`2` failure.

### Programmatic use

```js
import { resbomScan } from "@arcane-spark/ubel-node/sca";

const report = await resbomScan({
  sbom: "./latest.sca.cdx.json",            // path of the .cdx.json, or the already-parsed SBOM object
  projectRoot: process.cwd(),                // folder whose .ubel/ holds the policy and the "latest" reports (default: cwd)
  policyOverrides: { severity_threshold: "high", block_kev: true },   // per-run, like the CLI flags
  is_script: true,                           // no stdout; report paths still go to stderr
  save_reports: true,
});
// report is the full report object, as returned by every other scan;
// report.report_locations lists the files that were written
```

`policyOverrides` take the field names of the policy (`severity_threshold`, `block_unknown_vulnerabilities`, `block_kev`, `epss_threshold`, `block_undetermined`, `reachable_only`, `license_risk_threshold`, `block_unknown_license_risk`). Unlike the overrides of `SCA_scan()`, they are **not saved**: the saved policy is put back when the process exits. When the policy blocks, `resbomScan()` throws a `PolicyViolationError` with the full report on `err.report`; any other failure throws a plain `Error`.

### Limits

- **It cannot find what the SBOM does not list.** The component list is the scan's only input — a dependency that was not in the original scan is not in the re-scan. Re-scan to learn what *newly published advisories* say about a known set of components, not to re-discover the set.
- **Anything that cannot be matched stays unmatched**, as in the original scan: a component without a version is `undetermined`, and (as in every scan) packages from a VCS URL, a download URL or a file path are not matched against registry data.
- **Reachability of new findings is graph-only** (see above), and secrets are never re-detected.
- Only CycloneDX JSON is read. SPDX and other SBOM formats are not supported.

---

## Filling an SBOM with vulnerabilities: `ubel-sbom`

`ubel-sbom` takes a **CycloneDX JSON SBOM from any tool** and writes the known vulnerabilities of its components into the SBOM's `vulnerabilities` array, each enriched with CISA KEV and FIRST EPSS. It is deliberately narrow: **only `vulnerabilities` is written.** No reachability analysis, no VEX `analysis`, no policy decision, no executive summary, no JSON / HTML / SARIF report, no history zip, no asset id — and no other part of the SBOM (components, dependencies, metadata, serial number, version) is modified.

It differs from [`ubel-resbom`](#re-scanning-an-sbom-ubel-resbom), which re-runs the whole pipeline over an SBOM *UBEL wrote* and produces reports and an exit code from the policy. Use `ubel-sbom` when the thing you want is the SBOM itself, carrying its vulnerabilities — e.g. an SBOM from Syft, Trivy or cdxgen that a downstream tool (a dashboard, Dependency-Track, a VEX workflow) will read.

### Usage

```
ubel-sbom <sbom.cdx.json> [-o <file>]
```

There is exactly one positional argument, the path of the SBOM. `ubel-sbom --help` prints the usage; `ubel-sbom version` prints the version.

```bash
# Fill the SBOM in place
ubel-sbom ./bom.cdx.json

# Keep the original untouched; write the filled copy elsewhere
ubel-sbom ./bom.cdx.json --output ./bom.with-vulns.cdx.json
```

| Option | Effect |
|---|---|
| `-o`, `--output <file>` | Write the SBOM with its vulnerabilities to `<file>`. The input file is left untouched. Without it the input is rewritten in place. |
| `-h`, `--help` | Print the usage. |

The write is atomic (a temporary file in the same folder, then a rename) and happens only after every lookup succeeded, so an interrupted or failed run never leaves a half-written SBOM. File mode, indentation (the file's own — or a single line, if that is how it was written) and a trailing newline are kept; an SBOM that is a symlink stays one and its target is updated.

### Lookup: purl first, CPE as a fallback

Each component is resolved to **one** lookup, in this order:

| # | The component has… | Looked up | Source |
|---|---|---|---|
| 1 | a purl OSV can be asked about | by **purl** | OSV (`api.osv.dev`) |
| 2 | no such purl, but a usable CPE | by **CPE** | NVD (`services.nvd.nist.gov`) |
| 3 | neither | not looked up — counted and reported on stderr | — |

A purl is "one OSV can be asked about" when it is a well-formed `pkg:` URL **with a version**, is not a VCS-URL / download-URL / file source (`?vcs_url=`, `?download_url=`, `?file=` — not the registry package of that name), and is of a type UBEL matches against OSV: `npm`, `pypi`, `maven`, `golang`, `cargo`, `gem`, `nuget`, `composer`, `swift`, `pub`, `deb` (`debian`, `ubuntu`), `rpm` (`redhat`, `almalinux`, `rocky-linux`) and `apk` (`alpine`) — the same list the other CLIs use. (`pkg:conda` is excluded, as everywhere: OSV has no conda ecosystem.)

**Priority, not union.** A component with a usable purl is looked up by purl *only*. If it also carries a CPE, that CPE is ignored — it is not a second opinion. A purl is an exact package coordinate; a CPE is a vendor:product guess, and querying both would add look-alike NVD matches on top of an OSV answer that is already complete. Only a component whose purl cannot be used falls through to its CPE.

For the CPE fallback, a CPE 2.2 URI (`cpe:/a:vendor:product:1.0`) is converted to the 2.3 formatted string NVD takes, and a wildcard or "not applicable" version (`*`, `-`) is replaced by the component's own `version`; a CPE that already names a version keeps it. A CPE with no version and a component with none either is skipped. NVD matches are re-checked locally against the version's range, as in every scan. NVD is queried serially at the public rate limit (about one CPE every 5 seconds), so an SBOM with many purl-less components takes time — an SBOM whose components have purls does not touch NVD at all.

Components that resolve to the same purl (or the same CPE) are queried once, and the resulting finding's `affects` lists every one of their `bom-ref`s. Nested components (`components[].components`) are included; `metadata.component` (the SBOM's subject) is not looked up.

### What is written

`vulnerabilities[]` entries in the same shape an SBOM from a UBEL scan carries — one per (advisory, package) — minus the parts that need a scan:

| Written | Not written |
|---|---|
| `id`, `source` (`osv` / `nvd`), `description`, `published` / `updated`, `cwes`, `advisories` (references; the CISA KEV catalog entry for KEV-listed CVEs) | `analysis` (VEX state / justification — derived from reachability, which `ubel-sbom` does not run) |
| `ratings`: the CVSS score / vector / method, plus a **FIRST EPSS** rating (`score` = probability of exploitation in the next 30 days, 0–1) | `reachability.*`, `policy.*` and suggested-fix properties |
| `properties`: `kev.listed` (`true` / `false` / `unknown`), `kev.date_added`, `kev.due_date`, `epss.score`, `epss.percentile`; `os.release_confidence` for OS packages | Any change to `components`, `dependencies`, `metadata`, `serialNumber`, `version` or other keys |
| `affects`: the component's `bom-ref` (the purl / CPE if it has no `bom-ref` — components are never modified, and a warning says how many findings are affected) | |
| `recommendation`: the upgrade advice (fixed versions) | |

KEV and EPSS are the same lookups as in every scan — see [Exploit Intelligence](#exploit-intelligence-kev--epss). Advisories that name the same issue (a GHSA and its CVE) are collapsed to one finding per package. OS-package (`deb` / `rpm` / `apk`) advisories are scoped to the release in the purl's `distro` qualifier (`?distro=debian-12`) or the component's `distro` property, and advisories for other releases are dropped. Findings are ordered by severity, then score. Dates NVD stamps without a time zone are written as UTC (`…Z`), and on a CycloneDX 1.4 / 1.5 SBOM a CVSS 4.0 rating gets the method `other` (the `CVSSv4` method exists from 1.6; score and vector are unchanged).

An existing `vulnerabilities` array in the file is **replaced**, not merged — running `ubel-sbom` again refreshes the data, but a VEX analysis or findings added by another tool are lost; use `-o` to keep the original.

### Input

| Accepted | Not accepted |
|---|---|
| CycloneDX **JSON**, spec **1.4 or newer** (`vulnerabilities` does not exist before 1.4), from any tool, with a `components` array (an empty one is fine) | CycloneDX XML, SPDX, a UBEL JSON report, a `.zip` bundle (unzip it first) |

An unreadable file, invalid JSON, a non-CycloneDX document, a pre-1.4 spec version or a missing `components` array stops the run with exit code `2` and a message saying which; the file is not touched.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The SBOM was written. This says nothing about what was found — `ubel-sbom` has no policy and never fails because of a vulnerability |
| `1` | The command line is wrong (no SBOM path, more than one, an unknown option, `-o` without a file) |
| `2` | Nothing was written: the SBOM is unreadable or invalid, or the OSV / NVD lookup was incomplete (it fails closed, like every scan — an incomplete lookup is never turned into an SBOM that reads as clean) |

Set `DEBUG=1` for the stack trace of an exit-`2` failure. An unreachable KEV / EPSS feed is **not** an exit-`2` condition (same as in every scan): the SBOM is written with `kev.listed` / `epss.score` = `unknown` for the affected findings and a warning on stderr — check stderr, or look for `unknown`, in a pipeline that relies on exploit intelligence.

### Network and environment

OSV, NVD, the CISA KEV catalog and the FIRST EPSS API, exactly as for a scan; only package identifiers (purls / CPEs) and CVE ids leave the machine. `UBEL_OSV_ENDPOINT` / `UBEL_NVD_ENDPOINT` apply (see [Environment Variables](#environment-variables)).

### Programmatic use

```js
import { sbomVulnsScan } from "@arcane-spark/ubel-node/sca";

const { file, replaced, summary } = await sbomVulnsScan({
  sbom: "./bom.cdx.json",
  output: "./bom.with-vulns.cdx.json",   // optional; default: rewrite `sbom` in place
  log: () => {},                          // optional progress sink; default console.log
});
// summary: { components, looked_up_by_purl, looked_up_by_cpe, not_looked_up: { <reason>: n },
//            vulnerabilities, infections, by_severity, kev, epss_scored, threat_intel, … }
```

It rejects with an `Error` for the exit-`2` cases above (a `VulnLookupError` when the OSV / NVD lookup was incomplete) and writes nothing.

### Limits

- **It only looks up what the SBOM lists**, and only what can be identified: a component with no purl or CPE that UBEL can use is reported as not looked up, not treated as clean. Check the stderr summary.
- **CPE matching is a fallback, and it is looser than purl matching.** NVD's CPE data names products, not packages, so a CPE-resolved component can produce false positives and misses that a purl lookup would not.
- **No reachability, no VEX.** Every finding is reported as found; whether it is exploitable in your product is not assessed (the entries carry no `analysis`).
- **CycloneDX JSON, 1.4+, only.**

---

## Reachability Analysis

Every vulnerability in the report is annotated with a heuristic reachability assessment. The analyzer operates on the existing report fields — package type, scope, dependency depth, CVSS attack vector, and the dependency graph — and optionally performs a source-level import scan over the project files to confirm or refute whether the vulnerable package is actually used by application code.

The goal is prioritization: to separate vulnerabilities in packages your code actively exercises from those in packages that are installed but unreachable from any production code path.

By default reachability is informational and does not change the policy verdict. Set `reachable_only` (`--reachable-only` / `ubel-npm reachable-only true`) to apply the vulnerability policy to reachable vulnerabilities only — see [Policy](#policy).

### Decision ladder

Signals are evaluated in strict priority order. The first matching rule wins.

Each rung yields a `reachable` flag and a `level`. Unconditional reachability is reported as `level: "critical"` (the standalone analyzer's console summary labels these "Total").

| Priority | Signal | Verdict (`reachable` · `level`) | Confidence |
|---|---|---|---|
| 0a | Vuln ID starts with `MAL-` | reachable · `critical` | high |
| 0b | Package scope includes `env` | reachable · `critical` | high |
| 1 | Package type is non-library (app, framework, plugin, OS package, …) | reachable · `critical` | high |
| 2 | Scope is `dev` or `test` | unreachable · `low` | high |
| 3 | Import scan: package imported in source files | reachable · `high` or `medium` | high |
| 4a | Import scan: direct import absent, but importing parent found | reachable · `medium` or `low` | medium |
| 4b | Import scan: no direct or parent import found | unreachable · `low` | medium |
| 5 | Orphan tool (no dependents in graph, no import scan available) | unreachable · `low` | medium |
| 6 | Depth + attack vector heuristics | reachable (`high`/`medium`) or unreachable (`low`) | low |

**Priority 0a (MAL-)** — Malware advisories represent active supply-chain infections. The vulnerable code *is* the infection vector; reachability is unconditional regardless of how or whether the package is imported.

**Priority 0b (env scope)** — Packages carrying the `env` scope are part of the execution environment itself — OS packages, system libraries, runtimes, container-layer components. They are not imported by application code; they *are* the environment. Reachability is unconditional.

**Priority 1 (non-library type)** — Frameworks, applications, plugins, and OS-level packages have no meaningful import boundary. The component itself is the attack surface.

**Priority 2 (dev/test scope)** — Packages that are exclusively development or test dependencies are excluded from production runtimes. Scope is derived from `package.json` `devDependencies` (for Rust, from the `[dev-dependencies]` / `[build-dependencies]` sections of `Cargo.toml` and its workspace members) and propagated through the dependency graph via BFS.

**Priorities 3–4 (import scan)** — When a project root is provided, UBEL scans source files for import statements matching the package. For transitive dependencies where the package itself is not directly imported, it checks whether any of the package's parents in the dependency graph are imported — confirming that the transitive path is exercised.

**Priority 5 (orphan tool)** — Root packages with no dependents and no import scan result are most likely standalone CLI tools included in the environment but not called by application code.

**Priority 6 (heuristics)** — When no higher-priority signal is available, depth in the dependency tree and the CVSS attack vector are used as weak proxies. A root dependency (depth 0) with a network vector is `high`, with a local/physical vector `medium`; a transitive dependency (depth ≥ 1) with a network vector is `medium`, while a transitive one with only a local/physical vector is judged unreachable (`low`). Any other vector (adjacent, or unknown) falls back to reachable · `medium`.

### Import scan coverage

Source files are scanned for ecosystem-appropriate import patterns:

| Ecosystem | Extensions | Patterns matched |
|---|---|---|
| Node.js | `.js` `.ts` `.mjs` `.cjs` `.jsx` `.tsx` | `require('<pkg>')`, `from '<pkg>'` |
| Python | `.py` | `import <pkg>`, `from <pkg>` |
| Java / Kotlin | `.java` `.kt` `.groovy` `.scala` | `import <group>.<artifact>` |
| C# / .NET | `.cs` `.vb` `.fs` `.fsx` | `using <Namespace>` |
| PHP | `.php` | `use <Vendor>\\`, `require '<pkg>'` |
| Go | `.go` | `"<module-path>"` |
| Rust | `.rs` | `use <crate>::`, `extern crate <crate>` |
| Ruby | `.rb` | `require '<gem>'` |
| Flutter / Dart | `.dart` | `import 'package:<pkg>/…'`, `export 'package:<pkg>/…'` |
| Swift | `.swift` `.m` `.mm` `.h` | `import <Module>`, `@import <Module>`, `#import <Module/…>` |


### Output fields

Each vulnerability record in the enriched report includes a `reachability` object:

```json
{
  "reachability": {
    "reachable": true,
    "level": "high",
    "confidence": "high",
    "rationale": "Import of this package was found in project source code. Found in 2 source file(s): src/index.js, src/utils.js. Depth=0, AV=N.",
    "tags": ["import_confirmed", "network_av"],
    "signals": {
      "depth": 0,
      "attack_vector": "N",
      "is_orphan_tool": false,
      "scope": "prod",
      "num_paths": 3,
      "introduced_by_count": 1,
      "pkg_type": "library",
      "is_non_library": false,
      "is_malware": false,
      "has_env_scope": false,
      "import_scan": {
        "searched": true,
        "found": true,
        "files_scanned": 87,
        "matched_files": ["src/index.js", "src/utils.js"],
        "skipped_no_source": false
      }
    }
  }
}
```

| Field | Description |
|---|---|
| `reachable` | `true` if the vulnerable code is considered reachable from production |
| `level` | `critical` (unconditional reachability), `high`, `medium`, or `low` |
| `confidence` | `high`, `medium`, or `low` — reflects how much evidence backs the verdict |
| `rationale` | Human-readable explanation of which signal drove the decision |
| `tags` | Machine-readable labels identifying which signals fired (e.g. `import_confirmed`, `dev_scope`, `malware`, `env_scope`) |
| `signals` | Full signal snapshot — all inputs that were considered, regardless of which rule fired |

---

## Secrets Detection

Every `health`-mode scan includes a secrets pass by default (`scan_secrets: true`); `check` and `install` never run one, whatever `scan_secrets` is set to. (`ubel-docker` is the one place this looks different from the CLI: all three of its modes run the same `health`-mode pipeline on the extracted image, so image scans always include secrets.) It's also reachable standalone via `ubel-secrets`, which runs a secrets-only pass with no dependency resolution and no LLM calls:

```bash
ubel-secrets /path/to/project
```

`ubel-secrets` also scans git history, scans exactly what is staged for commit, installs a git pre-commit hook, and baselines existing findings — see [Git history](#git-history), [Pre-commit hook](#pre-commit-hook-staged-changes), [Baselining](#baselining) and the [flag reference](#ubel-secrets-flag-reference). Run with none of those flags, it is the plain secrets-only pipeline scan above.

`ubel-license` never runs a secrets pass: `scan_secrets` is forced off, and the `license` scope skips secrets regardless of what a caller passes.

### Ruleset

The builtin ruleset (`sca/vendor/trivy/rules.js`, `sca/vendor/trivy/allow-rules.js`) is ported from [Trivy's](https://github.com/aquasecurity/trivy) built-in secret scanner (`pkg/fanal/secret/builtin-rules.go`), Apache-2.0, with full attribution in [`sca/vendor/trivy/NOTICE`](https://github.com/AlaBouali/ubel/blob/main/sca/vendor/trivy/NOTICE) and [`LICENSE`](https://github.com/AlaBouali/ubel/blob/main/sca/vendor/trivy/LICENSE). It's a generated snapshot of Trivy's ruleset, regenerated from upstream when that ruleset changes — not a live mirror.

On top of the ported set, `sca/secrets.js` defines an `extraRules` array covering credential types not present in Trivy's current builtin rules, including:

- HashiCorp Vault tokens (`hvs.` prefix)
- Google Cloud API keys (`AIza…`) and OAuth access tokens (`ya29.`)
- Anthropic and OpenRouter API keys
- Firebase server tokens
- Amazon MWS auth tokens
- Square OAuth secrets and access tokens, Braintree access tokens. A Square `EAAA…` token must be a standalone string with enough entropy: it is not reported when it sits inside a longer base64/base64url run (inlined wasm, data URIs), which the unbounded upstream pattern flagged dozens of times per file
- Stripe live restricted keys (`rk_live_`) — Trivy covers publishable/secret keys but not this format. This extra rule deliberately skips test-mode keys (`rk_test_`), which can only reach test-mode data
- Credentials embedded in a git remote URL (`https://user:token@host/...`) — a different injection vector from the token-format-specific rules above. Covers GitHub, GitLab, Bitbucket, Azure DevOps, Codeberg, Gitea, Gitee and SourceHut, self-hosted instances whose hostname starts with `git`, `gitlab`, `bitbucket`, `gitea`, `gogs` or `forgejo`, and any other host when the URL is a `.git` remote. Placeholder passwords (`password`, `token`, `xxxx`, …) and `${VAR}` references are ignored
- Database and broker connection strings with an embedded password — three forms, all reporting the password only:
  - **URL**: `postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mongodb://` / `mongodb+srv://`, `redis://` / `rediss://` (including the empty-user `redis://:pass@host`), `amqp://` / `amqps://`, `mssql://`, `sqlserver://`, `cockroachdb://`, `clickhouse://`, `neo4j://`, `bolt://`, and SQLAlchemy-style `postgresql+psycopg2://` (rule `database-url-credentials`)
  - **Key/value**: ADO.NET, ODBC and libpq strings such as `Server=…;Database=…;Password=…` or `host=… password=…`; a host/database key must appear earlier on the same line, so a bare `password=` is left to the generic rule (rule `database-connection-string-password`)
  - **JDBC**: `jdbc:mysql://host/db?user=u&password=…`, `jdbc:sqlserver://host;…;password=…` (rule `jdbc-url-password`)

  Not reported: placeholders and templates (`${DB_PASS}`, `$DB_PASS`, `<password>`, `{0}`, `%PWD%`, `@param`, `%s`, `changeme`, `YOUR_PASSWORD`, `xxxx`, …), `user:user` pairs such as `guest:guest`, default passwords (`postgres`, `root`, `admin`, `test`, …) against `localhost`, `127.0.0.1`, `host.docker.internal` or a bare docker-compose service name, and hosts containing `example`. The same default password against a real hostname *is* reported. Switch a rule off with `rule:<id>` in `.ubelignore`; the per-rule allow-lists are part of the rule, not builtin allow-rules, so `unallow:` does not affect them
- Generic high-entropy fallback for unknown vendors — a vendor-style prefix (`sk-`, `pk_`, `xox*`, `api_`, `key_`, `token_`) followed by 32+ characters, where the part after the prefix must also clear a Shannon-entropy check (at least 4.0 bits per character, or 3.0 for hex-only values), so repeated runs and plain snake_case identifiers aren't reported
- Generic key-value fallback — `password`/`secret`/`token`/`api_key`/`private_key` assigned a 32+ character value; there is no entropy check here, the key name is the signal

Twilio SIDs are intentionally not detected: the `AC…`/`AP…` + 32-character pattern has no checksum or distinguishing context and produced far too much noise.

`.env*` files are skipped in repository scans (they aren't meant to be committed) but scanned in Docker image scans, where a baked-in `.env` ships with the image. The global allow-rules still apply, so a file such as `.env.example` is skipped either way.

### What gets scanned

- **Every match on every line** is reported, not just the first per rule; overlapping matches collapse to one finding (a specific rule beats a generic one).
- **Private keys**: PEM blocks are matched across lines (finding points at the `BEGIN` line and carries `end_line`), including encrypted/legacy PEM and PGP blocks with `Proc-Type`/`DEK-Info`/`Version` headers. Extensionless key files are opened too: `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519` (and `id_rsa.bak`-style variants) are always scanned, and files with no extension or a backup-style one (`.bak`, `.old`, `.orig`, `.p8`, `.ppk`, `.asc` …) are scanned if they start with a PEM private-key header.
- **Skipped directories**: dependency trees, build output and caches are skipped (`node_modules`, `vendor`, `target`, `dist`, `build`, `out`, virtualenvs, …). `packages`, `bin`, `obj` and `env` are ambiguous names, so they are skipped only when the layout says they hold generated content — a NuGet `packages/` (next to a `.sln`, or containing `repositories.config`), a .NET `bin/`/`obj/` (next to a `.sln`/`.csproj`), a Python venv (`pyvenv.cfg`). A monorepo's `packages/*` and a Node `bin/` are scanned. Any default-skipped directory can be re-included (below). The exceptions are VCS metadata (`.git`, `.svn`, `.hg`) and UBEL's own `.ubel/` directory: those are never walked and cannot be re-included.

### Suppressing findings

Put a `.ubelignore` file at the scan root (or pass `ignoreFile` / `ignorePatterns`). One entry per line; `#` starts a comment.

```gitignore
docs/generated/                 # skip a directory
*.snap                          # skip files by glob, at any depth
/fixtures/keys/*.pem            # leading "/" anchors to the scan root
src/seed.js rule:generic-key-value-credential   # suppress one rule (comma list ok) on matching paths
rule:generic-fallback           # disable a rule everywhere
fingerprint:3f9a1c0be27d4a55    # accept one specific finding
include-dir:dist                # scan a directory that is skipped by default
exclude-dir:generated           # skip a directory name wherever it appears
unallow:tests                   # switch off a builtin allow-rule (e.g. scan test paths)
```

Or mark the line in the source, in any comment syntax:

```js
const k = "..."; // ubel:ignore
const k = "..."; // ubel:ignore[aws-access-key-id]
// ubel:ignore-next-line
```

Every finding carries a `fingerprint` — a hash of rule id, path and the secret, stable across line moves and never containing the secret itself. `ubel-secrets <path> --write-baseline` appends the current findings' fingerprints to `.ubelignore` so you can adopt the scanner on an existing codebase and only be told about *new* secrets. Review that diff before committing it. The scan result also reports `suppressed` (how many findings the ignore rules dropped).

Note the builtin allow-list still skips paths containing `test`/`example` and secrets whose text contains "example"; `unallow:tests` / `unallow:examples` turn those off.

### Git history

```bash
ubel-secrets /path/to/repo --history
ubel-secrets --history --rev=origin/main..HEAD     # only a branch's new commits
ubel-secrets --history --since=2025-01-01 --max-commits=500
ubel-secrets --history --json
```

Most leaked secrets are in commits, not in today's tree. `--history` runs the normal working-tree scan **and** a history scan in one pass: it streams `git log -p` and scans the lines each commit **added**, so a secret committed and later deleted is still found. Contiguous added lines are scanned together, so multi-line PEM blocks are caught. Only `git` is used (via argument arrays, never a shell) and nothing is written to disk.

Results use the same rules, allow-lists, entropy gates and `.ubelignore` as a tree scan. Each history finding adds `commit`, `commit_date` and `author`, and the oldest commit that introduced a given (rule, path, secret) is the one reported — later re-additions (reverts, cherry-picks, merges of the same content) are not repeated. A secret still in the tree is annotated with its introducing commit (`in_history`); one that has since been deleted is listed as `history_only`. The text output shows `[<commit> <date>, history only]` next to each such finding. `.env*` files are scanned in history (if one is in history, it was committed).

`--rev` selects what to walk (default: all refs) and may be repeated; a value starting with `-` is rejected. `--since` takes any date git accepts, and `--max-commits` must be a positive integer.

A secret in history is compromised even if it is no longer in the tree: **rotate it** — rewriting history alone is not enough. In a shallow clone (CI's default `fetch-depth: 1`) older commits do not exist, and the result carries a `shallow` warning (`history.warnings`); fetch full history first (`git fetch --unshallow`, or `fetch-depth: 0` in GitHub Actions). The result's `history` object reports `commits_scanned`, `shallow`, `warnings` and `history_only_findings`.

### Pre-commit hook (staged changes)

```bash
ubel-secrets --install-hook            # install .git/hooks/pre-commit (the single ubel hook)
ubel-secrets --install-hook --force    # keep an existing foreign hook and chain to it
ubel-secrets --uninstall-hook          # remove it again
ubel-secrets --staged                  # what the hook runs; also usable on its own
```

`--staged` scans what is in the **index** (staged vs `HEAD`), not the working tree: unstaged edits are ignored, and a secret you staged but then deleted from the file on disk is still caught. It works before the first commit (it diffs against the empty tree) and uses rename detection, so moving a file never re-flags secrets it already had. A clean staged scan prints nothing — it runs on every commit.

**What a staged scan covers.** The skip lists of a whole-tree scan (above) exist to keep that scan fast and quiet; they are not applied to a file somebody is explicitly staging. Staged files are scanned wherever they live and whatever they are called — including `build/`, `out/`, `dist/`, `vendor/`, `coverage/`, test and example paths, `docs/*.md`, notebooks, `Jenkinsfile`, `Procfile`, `.tfstate`, `.env*`, and files git's attributes mark `-diff`/`binary` (they are diffed as text). Only these are skipped: installed-dependency trees (`node_modules`, `site-packages`, virtualenvs), machine-generated lockfiles, files that are binary (a NUL byte in the first 8000 bytes, or an image/archive/font/media extension), and what you exclude in `.ubelignore` (path globs, `exclude-dir:`). `include-dir:` and `unallow:` still apply. Placeholder-looking values (`example`, `${VAR}`, `process.env.X`) are still ignored by the content rules.

**Large additions are never dropped.** An added block is scanned in slices (each slice re-scans the tail of the previous one, so a multi-line key straddling a boundary is still found), and a single huge line is split with an overlap. Only a file adding more than 128 MB in one diff is cut short; that is reported as a warning (`[!] <path>: more than 128 MB added - only the first 128 MB was scanned`, and `incomplete: true` in `--json`), and with `UBEL_HOOK_STRICT=1` it fails the scan (exit `2`) instead. Change the cap with `UBEL_STAGED_MAX_FILE_MB`. `--history` uses the same slicing.

The hook is the single ubel pre-commit hook (see [Pre-commit Hook](#pre-commit-hook)): a small POSIX `sh` script that runs `ubel-secrets --staged` on every commit — and, if you also ran `ubel-<engine> install-hook`, the dependency scan too — and blocks the commit on a non-zero exit (`1` = findings, `2` = the scan itself failed).

- **Idempotent** — re-installing replaces UBEL's own hook (recognised by a marker comment).
- **Never clobbers someone else's hook.** Without `--force` it refuses. With `--force` the existing hook is moved to `pre-commit.local` and still runs after a clean secrets scan; `--uninstall-hook` moves it back. It refuses to remove a hook it did not install.
- **Respects `core.hooksPath` and git worktrees** — the hooks directory comes from `git rev-parse --git-path hooks`.
- **Shareable.** If the hooks directory lives outside the git dir (a committed `.githooks/`, husky-style), the script embeds no machine-specific paths and finds `ubel-secrets` on `PATH`, so every contributor needs it installed. Otherwise it embeds the absolute paths of the `node` binary and CLI script that installed it.
- **Tool missing vs. tool failing.** If `ubel-secrets` cannot be found, the hook warns loudly that the staged changes were **not** scanned and lets the commit through; set `UBEL_HOOK_STRICT=1` to block instead. If the tool runs and fails, the commit is blocked — a broken scan must not look like a clean one.

Skip once with `git commit --no-verify`. Hooks are client-side and local, so also run `ubel-secrets --history` in CI.

To add the dependency scan to the same hook, run `ubel-<engine> install-hook` (see [Pre-commit Hook](#pre-commit-hook)); neither order needs `--force`.

### Baselining

```bash
ubel-secrets --write-baseline              # accept the current tree's findings
ubel-secrets --history --write-baseline    # ...including history findings
ubel-secrets --staged --write-baseline     # ...or the staged ones
```

Baselining adopts the scanner on an existing codebase: it appends `fingerprint:<hex>  # <rule> <path>:<line>` entries to `.ubelignore` (or the file given by `--ignore-file`) under a dated `# baseline` header, skipping fingerprints already present, so you are only told about *new* secrets afterwards. It prints how many findings it baselined and exits `0` — accepting the current state is a success. Review the diff before committing it, and rotate anything that was real.

### `ubel-secrets` flag reference

| Flag | Meaning |
|---|---|
| `[path]` | Directory to scan (default: the current directory) |
| `--history` | Scan the working tree and git history |
| `--rev=<range>` | With `--history`: revisions/ranges to walk (repeatable; default: all refs) |
| `--since=<date>` | With `--history`: only commits after this date |
| `--max-commits=<n>` | With `--history`: only the `n` most recent commits |
| `--staged` | Scan only what is staged for commit (cannot be combined with `--history`) |
| `--install-hook` / `--uninstall-hook` | Install / remove the pre-commit hook (cannot be combined with a scan option; mutually exclusive) |
| `--force` | With `--install-hook`: move an existing foreign hook aside and chain to it |
| `--write-baseline` | Append the current findings' fingerprints to `.ubelignore` instead of reporting them |
| `--include-env` | Also scan `.env*` files in a working-tree scan |
| `--include-dir=<name>` | Scan a directory that is skipped by default (repeatable) |
| `--exclude-dir=<name>` | Skip a directory name wherever it appears (repeatable) |
| `--unallow=<id>` | Switch off a builtin allow-rule, e.g. `tests`, `examples` (repeatable) |
| `--ignore-file=<path>` | Use this ignore file instead of `<root>/.ubelignore` |
| `--json` | Print the result object as JSON on stdout; progress output is silenced |

The shared options (`--include-dir`, `--exclude-dir`, `--unallow`, `--ignore-file`, `--include-env`) are also honoured on their own — they select this scan path rather than being silently ignored by the full pipeline scan. Unknown flags and a second positional argument are errors. Exit codes: `0` clean (or baselined, hook installed/removed), `1` findings, `2` error.

### Keeping UBEL's own files out of git and Docker

UBEL writes `.ubel/` (reports, policy, extracted images, dependency scratch space) and, for suppressions, `.ubelignore` into your project. Before anything else runs, the entry point (`main.js`) makes sure `.gitignore` **and** `.dockerignore` in the working directory ignore both, creating either file if it does not exist. This is done by the entry point only — the secrets scanner, CLI, git and hook modules never edit those files.

- **Idempotent.** An entry counts as covered if any equivalent pattern is present (`.ubel`, `/.ubel/`, `.ubel/*`, `.ubel*`, …), so a hand-written entry is never duplicated.
- **Append-only.** Existing content, ordering and line endings (LF/CRLF) are preserved; new entries go under a `# ubel:` comment.
- **Opt-out respected.** A negation such as `!.ubelignore` means you want that entry tracked, so it is not re-added — this is how you commit a shared baseline while everything else stays ignored.
- **Never fails a scan.** A read-only checkout or a permissions problem is swallowed (with `DEBUG` set, it is logged).
- **Once per directory per process.** Changed files are announced with one `[ubel] Created|Updated …` line on stderr (CLI only; not with `--json`).
- **Where it applies.** The working directory for every CLI engine except `ubel-apt`/`ubel-dnf`/`ubel-yum` (their reports and policy live under `~/.ubel`, not the project); for `ubel-docker`, the working directory, where its `.ubel/<uuid>` scratch space is created — never the extracted image rootfs. Programmatically, `projectRoot`, except for `docker` and the `container-image` and `developer_platform` (home directory) scopes. `ubel-secrets --staged` and `--uninstall-hook` skip it: they run inside `git commit`, where mutating the tree would be surprising (`--install-hook` already did it).
- **Kill switch:** `UBEL_NO_IGNORE_FILES=1`.

`ubel-secrets` runs its extra flags without ever reaching the main scan engine, so its `bin/secrets.js` wrapper calls the exported `ensureUbelIgnoreFilesForSecrets(argv)` from `main.js` before dispatching.

### Output

The SBOM and SARIF bullets below describe the secrets pass inside a regular `health` scan (`sca` / `docker_sca` reports); a standalone `ubel-secrets` run writes JSON and HTML only (see [File naming](#file-naming-the-tag)).

- **HTML report**: a dedicated Secrets tab (category, severity, file/line, redacted match preview — the raw secret value is never written to any report or log).
- **SBOM (CycloneDX v1.6)**: exposed as a `ubel:secrets` entry in the root `properties` array, as a JSON-string value. Not a top-level `x-`-prefixed key — CycloneDX's root schema sets `additionalProperties: false`, so a custom root key would fail strict schema validation; the `properties` array is the schema's actual documented extension point.
- **SARIF 2.1.0**: its own `run`, with a dedicated `tool.driver` and rule set, kept separate from the dependency-vulnerability run.

---

## License Compliance

Every `health`-mode scan classifies each inventory item's declared license by default — no separate flag needed. Classification is restricted to `health` scans: license risk is a compliance/legal concern over software already installed on the machine, not an install-time security gate, and running it during `check`/`install` would let the license-risk policy gate (see [Policy](#policy)) fire in a context it wasn't meant for — those pre-install dry-run scans are evaluating whether it's safe to add a new dependency, a separate question. `check`/`install` reports simply have no `license_info` on inventory items and no `stats.license_stats`; every downstream consumer (report UI, SBOM builder) already falls back gracefully when it's absent. The classification itself is purely additive: the raw `license` field reported by the package manager is left untouched, and a `license_info` object is added alongside it.

For an inventory + license-only scan with no OSV/NVD vulnerability lookups and no secrets scan, use the standalone `ubel-license` command (`bin/license.js`), or pass `scan_vulns: false, scan_secrets: false` to `SCA_scan()`/`main()` programmatically. `scan_vulns: false` skips OSV/NVD entirely — no network calls are made for vulnerability data — while dependency resolution and license classification run exactly as they do in any other `health` scan.

### Normalization

Licenses arrive in wildly inconsistent shapes across ecosystems, and all of the following are normalized to the same canonical SPDX identifier before classification:

- Case and whitespace variants — `mit`, `MIT`, `Mit` → `MIT`
- Free text — `"Apache 2.0"`, `"apache2"`, `"Apache License 2.0"` → `Apache-2.0`
- SPDX boolean expressions — `(MIT OR Apache-2.0)`, `GPL-2.0-or-later`, `GPL-2.0+`
- SPDX `WITH` exception expressions — `GPL-2.0-only WITH Classpath-exception-2.0` (as reported for JRE/JDK by the Windows host scanner) is recognized as a distinct, lower-risk case rather than falling through as unparseable free text — the Classpath exception permits linking without inheriting GPL's copyleft obligations, so it's capped at `medium` risk instead of plain GPL's `high`
- `LicenseRef-*` identifiers — SPDX's convention for a real, named license or vendor EULA with no registered SPDX id (used by the Windows host scanner for OS/vendor components — e.g. `LicenseRef-Microsoft-Windows-EULA`, `LicenseRef-Google-Chrome-TOS`, `LicenseRef-Proprietary`); classified as a known proprietary-leaning license rather than "unrecognized"
- Legacy npm object/array forms — `{ type: "ISC", url: "..." }`, `[{type:"MIT"}, {type:"Apache-2.0"}]`
- Python trove classifiers — `"License :: OSI Approved :: MIT License"` → `MIT`
- npm's `"UNLICENSED"` sentinel — a *proprietary* marker (all rights reserved), deliberately not confused with the SPDX `Unlicense` public-domain license
- `"SEE LICENSE IN <file>"` — flagged as unverifiable rather than guessed at
- Missing, empty, `null`, or `"unknown"` values — classified as `none` rather than silently dropped

Dual/multi-licensed packages (`OR`) are classified using the most favorable component, since the consumer may legally choose it; conjunctively-licensed packages (`AND`) are classified using the most restrictive component, since all obligations stack.

### Risk classification

Each normalized license is checked against a curated OSI-approved license table and assigned a category and risk level:

| Category | Examples | Risk |
|---|---|---|
| Permissive | MIT, Apache-2.0, BSD-2/3-Clause, ISC, 0BSD, PHP-3.01, Ruby, BlueOak-1.0.0 | `low` |
| Public domain | Unlicense (OSI-approved), CC0-1.0 (not OSI-approved but permissive in practice) | `low` |
| Weak copyleft | MPL-2.0, LGPL-2.1/3.0, EPL-2.0, CDDL | `medium` |
| Strong copyleft (with linking exception) | GPL-2.0-only WITH Classpath-exception-2.0 (Oracle/OpenJDK JRE/JDK) | `medium` |
| Strong copyleft | GPL-2.0/3.0, AGPL-3.0 | `high` |
| Source-available / rejected by OSI | SSPL-1.0, BUSL-1.1, Elastic-2.0 | `high` |
| Proprietary | npm `UNLICENSED`, `"Proprietary"`, `LicenseRef-*` vendor EULAs (Windows OS/Defender, Chrome, Docker Desktop, Visual Studio, …) | `high` |
| None / unrecognized | missing, `unknown`, or unparseable text | `unknown` |

`osi_approved` is `true` only for licenses on the [OSI-approved list](https://opensource.org/licenses); `false` for a real, identifiable license that isn't on it (proprietary, source-available, or non-software licenses like Creative Commons); `null` when there's nothing to check (missing license, or text that couldn't be parsed).

### Output fields

Each inventory item gets a `license_info` object:

```json
{
  "license": "UNLICENSED",
  "license_info": {
    "raw": "UNLICENSED",
    "spdx": null,
    "identifiers": [],
    "osi_approved": false,
    "risk": "high",
    "category": "proprietary",
    "reason": "npm \"UNLICENSED\" marker — explicitly no license grant (all rights reserved). Not to be confused with the SPDX \"Unlicense\" public-domain license."
  }
}
```

The `stats.source.license_stats` field (the engine's own `stats`, kept under `stats.source` in the saved report) summarizes the whole inventory:

```json
{
  "total": 142,
  "osi_approved": 118,
  "not_osi_approved": 9,
  "unknown": 15,
  "by_risk": { "low": 112, "medium": 6, "high": 9, "unknown": 15 }
}
```

### Output

The SBOM and SARIF bullets below apply to the license classification inside a regular `health` scan (`sca` / `docker_sca` reports, plus the SBOM of `os_sca`); a standalone `ubel-license` run writes JSON and HTML only (see [File naming](#file-naming-the-tag)).

- **HTML report**: the inventory table and per-package detail modal render `license_info` as a risk-badged license table (SPDX id, identifiers, OSI-approved, risk, category, reason) rather than a bare string.
- **SBOM (CycloneDX v1.6)**: `components[].licenses` uses the normalized SPDX `expression` form when a usable identifier was found, falling back to free-text `license.name` otherwise; `license.osi_approved` / `license.risk` / `license.category` / `license.reason` are added as component `properties`. Root-level `properties` include `license_osi_approved` / `license_not_osi_approved` / `license_unknown` counts.
- **SARIF 2.1.0**: a dedicated `ubel-license-compliance` run, separate from both the dependency-vulnerability run and the secrets run. Only packages that need review are reported — any package with `risk: "high"`, or `osi_approved` not equal to `true` (i.e. `false` or `null`) — so a fully permissively-licensed tree produces no findings. Rules are deduplicated per license classification (one rule per distinct SPDX id / category combination); result `level` maps from risk (`high` → `error`, `medium` → `warning`, `low` → `note`).

---

## Compliance Framework Mapping

Every dependency vulnerability and secrets-in-source finding is mapped onto industry compliance/security frameworks by default — no separate flag or mode needed, and included in every report format. This is distinct from [License Compliance](#license-compliance) above, which is about license-obligation risk on installed software; this section is about mapping *security* findings onto the frameworks an org is typically audited against.

Mapping works by first assigning each finding one or more internal risk categories (e.g. `injection`, `secrets_management`, `vulnerable_components`) — for a dependency vulnerability, from its advisory's CWE(s), always including `vulnerable_components` as a baseline since every SCA finding is a known-vulnerable-component finding by definition; for a secrets finding, always `secrets_management`. Each category then carries a fixed list of framework control references, so two findings with the same underlying risk always map identically.

### Frameworks covered

| Framework | Notes |
|---|---|
| OWASP Top 10 (2021) | Category codes (`A01:2021`–`A10:2021`) |
| PCI DSS v4.0 | Requirement numbers |
| HIPAA Security Rule | §164.312 / §164.308 citations |
| SOC 2 (Trust Services Criteria) | `CC*`/`A1.*` codes |
| ISO/IEC 27001:2022 (Annex A) | `A.*` control numbers |
| NIST SP 800-53 Rev. 5 | Control IDs (e.g. `SI-10`, `AC-3`) |
| GDPR | Article citations |
| CIS Controls v8 | Numbered controls |

**This is best-effort guidance, not a certified compliance assessment.** Control identifiers are the stable, publicly documented ones for each framework, but framework text, versioning, and applicable scope can change, and always depend on the org's own environment. Every report carries this disclaimer verbatim in `compliance_summary.disclaimer` — treat the mapping as a starting point for an audit conversation, not a citation to quote in one.

### Output fields

Each vulnerability and secrets finding gets a `compliance` object:

```json
{
  "compliance": {
    "categories": ["vulnerable_components", "injection"],
    "frameworks": [
      {
        "id": "owasp_top10_2021",
        "name": "OWASP Top 10 (2021)",
        "controls": [
          { "id": "A06:2021", "title": "Vulnerable and Outdated Components" },
          { "id": "A03:2021", "title": "Injection" }
        ]
      }
    ]
  }
}
```

The top-level `compliance_summary` field aggregates every vulnerability and secrets finding in the report into per-framework, per-control finding counts:

```json
{
  "disclaimer": "Compliance framework references are best-effort guidance ...",
  "frameworks": [
    {
      "id": "owasp_top10_2021",
      "name": "OWASP Top 10 (2021)",
      "findings_count": 14,
      "controls": [
        { "id": "A06:2021", "title": "Vulnerable and Outdated Components", "findings_count": 11 },
        { "id": "A03:2021", "title": "Injection", "findings_count": 3 }
      ]
    }
  ],
  "by_category": { "vulnerable_components": 11, "injection": 3, "secrets_management": 2 }
}
```

### Output

- **HTML report**: a dedicated Compliance tab with one card per framework (control breakdown + finding counts), plus a Compliance Frameworks section in each vulnerability's detail modal.
- **JSON report**: `details.compliance` on every vulnerability and secrets finding (`findings[]`), plus the report-level `compliance_summary` described above.
- **SARIF 2.1.0**: `compliance_categories` / `compliance_frameworks` on each rule, and the full `compliance` object on each result — in both the dependency-vulnerability run and the secrets run.

---

## Package Argument Validation

All package specifiers passed to `check` and `install` are validated before any subprocess is invoked — the exact rule differs by ecosystem, since npm/pip/apt specifiers don't share a syntax.

**npm/pnpm/bun** — validated against a strict allow-list pattern. Accepted formats:

```
name
name@version
@scope/name
@scope/name@version
```

Specifiers containing shell metacharacters or other unsafe characters are rejected immediately.

**composer** — validated against its own allow-list pattern, since Composer specifiers are always `vendor/package` rather than npm's `name`/`@scope/name` shape:

```
vendor/package
vendor/package:constraint
```

Specifiers containing shell metacharacters or other unsafe characters are rejected immediately, same as npm/pnpm/bun.

**pip/pipx/apt/dnf/yum** — validated more permissively, to allow the specifier shapes those ecosystems actually use (`black[d]>=24`, `requests==2.31.0`, a bare Linux package name): every character in `=._+-@/~[]<>!` is stripped from the specifier, and what remains must be alphanumeric. This rejects shell metacharacters, whitespace, quotes, and other characters that aren't part of a legitimate version/extras specifier. A specifier that starts with `-` is rejected, so option-shaped arguments such as `--no-deps` or `--allow-unauthenticated` cannot be smuggled in as package names. It still checks *characters*, not full structure, so don't forward untrusted input to these CLIs.

**conda** — validated against its own, stricter pattern, because `ubel-conda` allows `:` (for `channel::name`), which the loose pattern above would turn into a way to pass a URL. A specifier must start with a letter, digit or underscore (so no option-shaped arguments like `-c` or `--file`) and may then contain only letters, digits and `. _ - + * ! < > = , ~ : [ ]` — no `/`, `\`, spaces or quotes, so no paths or URLs — and must not end in `.conda` or `.tar.bz2` (conda installs those from disk, bypassing the channel resolution UBEL scans). `numpy`, `numpy=1.26`, `python>=3.10,<3.13` and `conda-forge::scipy` are accepted.

**poetry** — validated against its own pattern: a package name, optionally followed by `[extras]`, then optionally `@constraint` or a PEP 440 / Poetry operator constraint (`==`, `>=`, `<=`, `!=`, `~=`, `===`, `>`, `<`, `^`, `~`). It must start with a letter or digit (so no option-shaped arguments like `--git` or `-e`) and may not contain whitespace, `/`, `\\`, `:` or `;` — no paths, URLs, git sources or environment markers. `requests`, `requests@^2.31`, `requests==2.31.0` and `requests[socks]>=2,<3` are accepted.

**cargo** — validated against a strict `name` or `name@requirement` pattern: the name must start with a letter or underscore (so no option-shaped arguments like `--git`), and the optional requirement after `@` may contain only letters, digits and `. ^ ~ = < > * + ! , -` — no spaces, `/`, `:` or quotes, so no paths, URLs or sources. `serde`, `serde@1.0` and `tokio@^1.35` are accepted.

Either way, a rejected specifier exits non-zero before any filesystem or network operation occurs.

---

## Programmatic API

`main()` doubles as a programmatic entry point for agents, platform scanners, and the VS Code extension:

```js
import { SCA_scan } from "@arcane-spark/ubel-node/sca";

const report = await SCA_scan({
  projectRoot : "/abs/path/to/project",
  engine      : "npm",   // npm | pnpm | bun | yarn | composer | docker | pip | uv | pipx | conda | poetry | cargo | apt | dnf | yum
  mode        : "health",
  is_script   : true,
  save_reports: true,
  scan_os     : false,
  full_stack  : false,
  scan_node   : true,
  scan_scope  : "repository",   // repository | agent | developer_platform | editor_extension | cli_tool | linux_machine | cicd | container-image  (also sets asset_type, see Asset types)
});
// report is the full finalJson object (inventory, vulnerabilities, decision, …)
```

Further options, all optional:

| Option | Default | Effect |
|---|---|---|
| `packages` | `[]` | Package specifiers for `check` / `install` |
| `scan_secrets` | `true` | Run the secrets pass (only ever runs on `health`; `ubel-platform` turns it off) |
| `scan_vulns` | `true` | `false` skips every OSV/NVD lookup — inventory and license classification only, as `ubel-license` does |
| `severity_threshold`, `block_unknown_vulnerabilities`, `license_risk_threshold`, `block_unknown_license_risk`, `block_undetermined`, `reachable_only` | unset | Policy overrides, validated like the CLI modes of the same name. Unlike the per-run CLI flags these are **written to the saved policy file** (`setPolicyField`), so they persist for later scans. `block_kev` / `epss_threshold` can't be passed this way — edit `config.json` |
| `scan_scope` | `"repository"` | Also accepts `license` and `secrets` (the scopes `ubel-license` / `ubel-secrets` use) |

Two additional options only apply to the pypi-family engines (`engine: "pip"`, `"uv"` or `"conda"`):

```js
const report = await SCA_scan({
  projectRoot: "/abs/path/to/project",
  engine     : "pip",    // or "uv" / "conda" — same two options each time
  mode       : "health",
  scan_venv  : true,     // default true — include the project's venv in a health scan
  venvDir    : "/abs/path/to/a/custom/venv",   // overrides the default `<projectRoot>/venv` (`<projectRoot>/conda-env` for conda)
});
```

They're accepted and simply ignored for every other `engine` value — no need to omit them conditionally.

When called this way, the banner and interactive console output are suppressed. The return value is the engine's own report object (what the canonical report is translated from) with `report_locations` added, not the file written to disk: read the file at `report_locations.json` for the canonical report, and see [The report: canonical JSON](#the-report-canonical-json) for where each field went.

Re-scanning an SBOM is a separate entry point, `resbomScan()` — see [Re-scanning an SBOM § Programmatic use](#programmatic-use).

The pre-commit hook installer is not exposed programmatically; use the CLI (`ubel-<engine> install-hook` / `uninstall-hook`) if you need to wire it up.

---

## Reports

Every scan overwrites the `latest.<tag>.*` convenience links for its scan type and saves a timestamped, zipped snapshot:

```
.ubel/reports/latest.<tag>.json          ← always current
.ubel/reports/latest.<tag>.html          ← always current
.ubel/reports/latest.<tag>.cdx.json      ← always current (CycloneDX SBOM)
.ubel/reports/latest.<tag>.sarif.json    ← always current
.ubel/ubel_asset.json                  ← this asset's id and name (id created once, never changed)

$HOME/.ubel/history/<asset_id>/
    <timestamp>.<tag>.zip                ← YYYY_MM_DD__HH_MM_SS (UTC)
        report.<tag>.json
        report.<tag>.html
        report.<tag>.cdx.json
        report.<tag>.sarif.json
```

### The report: canonical JSON

`latest.<tag>.json` (and `report.<tag>.json` in the zip) is the **canonical report**, schema `0.2.0`: the one JSON format every UBEL scanner writes (SCA, SAST / malware, cloud, vm / k8s, ad / eid, runtime, EASM, mobile / binary / package, MCP), and `latest.<tag>.html` is rendered from it. The contract is [`canonical/SCHEMA.md`](../canonical/SCHEMA.md) (machine-readable: [`schemas/0.1.0.json`](../schemas/0.1.0.json)). The engine's own report object is never saved, so wherever this README names a field of a vulnerability, secret, package or the scan, this is where it is in the saved file:

| In the engine's own report | In the canonical JSON |
|---|---|
| `vulnerabilities[]` (advisories), `secrets.findings[]`, and the license observations | `findings[]`. The engine's record is kept whole in the finding's `details` (`details.compliance`, `details.reachability`, `details.fingerprint`, `details.affected_dependency_sequences` …) |
| `inventory[]` (packages, applications) | `inventory[]`. The engine's record is the entry's `details` (`details.suggested_fixes`, `details.license_info` …) |
| `scan_info`, `tool_info`, `git_metadata` | `metadata.scan_info`, `metadata.tool_info`, `metadata.git_metadata`. `asset_id`, `asset_name`, `asset_type`, `machine_id` and `report_id` are in `metadata.scan_info` |
| `stats` | `stats.source` (so `stats.source.license_stats`); `stats.findings` and `stats.inventory` are the uniform counts the canonical layer adds |
| `policy`, `decision` | `policy.gate` and `policy.decision` (`allowed`, `reason`, `source`) |
| `compliance_summary`, `executive_summary`, `diffs`, `threat_intel` | root keys of the same names; `diffs.canonical` is the uniform finding-by-finding comparison with the previous report |

A finding's `title`, `description` and `remediation` (and the same keys of its `details`, where the record has them) are language objects, `{ "en": "…" }`, so a report can carry translations; see [Translatable text](../canonical/SCHEMA.md#translatable-text).

### File naming: the `<tag>`

A scan-type **tag** sits between the file name and the real extension (`<file_name>.<tag>.<extension>`), so reports from different scanners never overwrite one another and can be told apart at a glance. The file name itself is `latest` for the always-current copies, a `YYYY_MM_DD__HH_MM_SS` UTC timestamp for the zip, and always `report` for the files *inside* the zip.

| Scan | `<tag>` | Example (latest) | Example (zip) |
|---|---|---|---|
| SCA — `health` (`ubel-npm health`, `ubel-pip health`, …) | `sca` | `latest.sca.json` | `2026_10_10__12_30_05.sca.zip` |
| Host OS — `health` with `scan_os` on Linux or Windows (`ubel-platform`, `ubel-cicd`) | `os_sca` | `latest.os_sca.json` | `2026_10_10__12_30_05.os_sca.zip` |
| Agent — `ubel-agent` | `agent_sca` | `latest.agent_sca.json` | `2026_10_10__12_30_05.agent_sca.zip` |
| Editor extensions — the VS Code extension's *Scan VS Code Extensions* (one tag per editor) | `vscode_sca`, `cursor_sca`, `vscodium_sca` | `latest.cursor_sca.json` | `2026_10_10__12_30_05.cursor_sca.zip` |
| Docker — `ubel-docker health` | `docker_sca` | `latest.docker_sca.json` | `2026_10_10__12_30_05.docker_sca.zip` |
| Firewall — `check` / `install` (SCA, or OS packages for apt/dnf/yum) | `<engine>_firewall` | `latest.npm_firewall.html`, `latest.apt_firewall.json` | `2026_10_10__12_30_05.pip_firewall.zip` |
| Docker firewall — `ubel-docker check` / `install` | `docker_firewall` | `latest.docker_firewall.json` | `2026_10_10__12_30_05.docker_firewall.zip` |
| Licenses — `ubel-license` | `licenses` | `latest.licenses.json` | `2026_10_10__12_30_05.licenses.zip` |
| Secrets — `ubel-secrets` | `secrets` | `latest.secrets.json` | `2026_10_10__12_30_05.secrets.zip` |
| Re-scan of an SBOM — `ubel-resbom` | `<source tag>_resbom` | `latest.sca_resbom.json`, `latest.npm_firewall_resbom.html` | `2026_10_10__12_30_05.sca_resbom.zip` |

`<engine>` is the binary that ran the firewall scan: `npm`, `pnpm`, `bun`, `yarn`, `composer`, `pip`, `pipx`, `uv`, `conda`, `poetry`, `cargo`, `apt`, `dnf`, `yum`, `docker`. `ubel-docker` always runs the same scan pipeline; its CLI mode only picks the tag, and it files under the `sca` history folder in all three modes. As with every firewall (`check` / `install`) run, `docker_firewall` gets the JSON, HTML and SBOM but no SARIF; `docker_sca` also gets SARIF. The SBOM and SARIF files keep their compound extensions after the tag (`.cdx.json`, `.sarif.json`).

**Tag shape.** A tag is either a bare scanner name (`sca`, `licenses`, `secrets`, `sast`, `malware`, `cloud`, `url`, `domain`, `host`, `easm`) or `<qualifier>_<scanner>`, with the qualifier first and the scanner last: `os_sca`, `agent_sca`, `docker_sca`, `<editor>_sca`, `<engine>_firewall`, `docker_firewall`.

Which files each tag gets:

| Tag | JSON | HTML | SBOM (`.cdx.json`) | SARIF (`.sarif.json`) |
|---|:---:|:---:|:---:|:---:|
| `sca`, `docker_sca`, `agent_sca`, `<editor>_sca` | ✅ | ✅ | ✅ | ✅ |
| `os_sca` | ✅ | ✅ | ✅ | ❌ |
| `<engine>_firewall` (incl. `docker_firewall`) | ✅ | ✅ | ✅ | ❌ |
| `licenses`, `secrets` | ✅ | ✅ | ❌ | ❌ |
| `<tag>_resbom` (`ubel-resbom`) | ✅ | ✅ | ✅ | as its source tag: ✅ for `sca`, `docker_sca`, `agent_sca`, `<editor>_sca`; ❌ otherwise |

So the secrets and license findings carried in SBOM/SARIF (see [Secrets Detection](#secrets-detection) and [License Compliance](#license-compliance)) are those of a regular `sca` / `docker_sca` `health` scan; standalone `ubel-secrets` and `ubel-license` runs write JSON and HTML only. The History zip contains exactly the files its tag gets. `os_sca` is chosen from the platform the scan runs on (Linux or Windows); on any other platform the tag stays `sca`.

A `ubel-resbom` re-scan takes the tag of the scan its SBOM came from and appends `_resbom` (`sca` → `sca_resbom`, `npm_firewall` → `npm_firewall_resbom`; a re-scan of a re-scan keeps `…_resbom`), and gets the files that source tag gets — see [Re-scanning an SBOM](#re-scanning-an-sbom-ubel-resbom).

A Docker image scan is never `os_sca` — it uses `docker_sca` / `docker_firewall`. The SAST/malware, EASM and cloud scanners use the same scheme with their own tags — see their READMEs.

**Editor-extension tags (`<editor>_sca`)** — the VS Code extension's *Scan VS Code Extensions*:

- `<editor>` is the editor that was scanned: `vscode`, `cursor` or `vscodium`.
- Files and zips use the tag (`latest.cursor_sca.json`, `<timestamp>.cursor_sca.zip`); zips file under the `sca` history folder.
- A new editor scan uses the [machine id](#machine-id-ubel_machinejson) as its asset id; the tag tells the editors apart. An extensions folder that already has a `ubel_asset.json` keeps it.
- They get JSON, HTML, SBOM and SARIF, like `sca`.


### History: `$HOME/.ubel/history/<asset_id>/`

Every timestamped zip — from every project and every scanner on the machine — is kept in one place, in a sub-folder named after the id of the asset it came from — `$HOME/.ubel/history/<asset_id>/<timestamp>.<tag>.zip` (see [Asset id](#asset-id-ubel_assetjson)). There is no mode folder: the tag in the file name already says what produced the zip. The `latest.<tag>.*` copies stay per project under `<project>/.ubel/reports/`.

The newest zip of each tag is also kept in a folder of its own, apart from the history — **`$HOME/.ubel/latest_reports/<asset_id>/latest.<tag>.zip`** (e.g. `latest.sca.zip`, `latest.docker_sca.zip`, `latest.npm_firewall.zip`, `latest.secrets.zip`) — one folder per asset, with no mode folder (the tag in the file name says what produced each zip). It is a copy of the zip just written, refreshed after every scan: written to a temp file and renamed into place, so it is never half-written. `history/` itself holds only timestamped zips and is never touched by this. Zips filed by earlier versions under `history/<mode>/<asset_id>/` are left where they are.

Every report file UBEL writes — the `latest.<tag>.*` files under `<project>/.ubel/reports/`, the timestamped history zips and the `latest_reports/` copy — is written the same way, for every scanner (SCA, firewall, OS, licenses, secrets, SAST, malware, cloud, EASM): the content goes to a temp file in the same folder and is then renamed over the target in one step. A script, CI step or browser tab that reads `latest.<tag>.json` / `.html` / `.zip` while a scan is finishing sees either the complete previous file or the complete new one, never a partial file. If a write fails, the temp file is removed, the previous file is left as it was, and the scan reports the error.

| `<mode>` folder | Holds |
|---|---|
| `sca` | health scans (`ubel-npm health`, `ubel-agent`, `ubel-cicd`, `ubel-platform`, …) and every `ubel-docker` scan (`health`, `check`, `install`) |
| `firewall` | `check` / `install` for npm, pnpm, bun, yarn, composer, pip, pipx, uv, conda, poetry, cargo |
| `os` | `check` / `install` for apt, dnf, yum |
| `licenses` | `ubel-license` |
| `secrets` | `ubel-secrets` |
| `sast`, `malware`, `cloud`, `easm`, `host`, `domain`, `url` | the other scanners — see their READMEs |

The `<mode>` is a filing label, not the report's [`asset_type`](#asset-types-asset_type): `ubel-agent` and `ubel-platform` file under `sca` but are typed `agent` and `machine`, and `ubel-docker` is typed `docker`.

One asset's zips sit together in its own `<asset_id>` folder, so listing an asset's history is `ls ~/.ubel/history/<asset_id>/` — and the newest scan of each tag is always at `~/.ubel/latest_reports/<asset_id>/latest.<tag>.zip`. The same id and name are written into every report (see below), so a zip that has been moved or renamed still says which asset it is from. If two runs of the same project finish in the same second the later zip gets a `_2` suffix (`2026_10_10__12_30_05_2.sca.zip`) instead of overwriting the first.

For `ubel-apt`/`ubel-dnf`/`ubel-yum` specifically, the `latest.apt_firewall.*` copies are also rooted at `$HOME` rather than the project (`~/.ubel/reports/latest.apt_firewall.json`) — see [Firewall Mechanics](#firewall-mechanics) for why.

### Diffs against the previous report

`health`-mode reports carry `diffs` — shown as the **Diffs** tab of the HTML report — that says what changed since the previous report of the same asset and the same [tag](#file-naming-the-tag): an `os_sca` scan is compared only with an earlier `os_sca` scan, an `sca` scan only with an earlier `sca` scan. The previous report is read from the newest earlier `<timestamp>.<tag>.zip` in the asset's [history folder](#history-homeubelhistoryasset_id) (its `report.<tag>.json`, the canonical report); a zip that cannot be read is skipped in favour of the next older one. It is read before this scan's own zip is written, so the previous report is always an earlier one. Other modes (`check`, `install`, …) write `diffs: { "enabled": false }`.

The comparison is made on the canonical report alone. Every finding of this report — vulnerabilities, secrets, license findings and observations alike, whatever their severity — is matched with the previous report's by `finding_id`: **new** (in this report only), **existing** (in both) or **fixed** (in the previous report only). `new` + `existing` is always the number of findings in the report (the Findings tab's count). The result is `diffs.canonical` (contract: [`canonical/SCHEMA.md`](../canonical/SCHEMA.md#following-a-finding-across-scans)), and the Diffs tab draws one card per severity level with the three counts; a count opens the list behind it.

- **What the same finding is across scans.** A vulnerability's `finding_id` comes from the advisory id and the component (`advisory-ecosystem-name@version`), a secret's from the rule, the file and the masked match — never from the line, which moves when the file is edited, and never from the text. A component whose version changed is a different component, so its vulnerabilities appear once as *fixed* (old version) and once as *new* (new version); the same CVE on a second component is *new*.
- **Fixed means "not in this report".** The comparison does not know what a scan did not look at: a run without the secrets scan reports the earlier secrets as fixed. Compare scans made with the same options.
- **False positives and observations are included** and carry their `status` / `observation` flag, so the counts agree with the Findings tab.
- **First report.** With no earlier report for the asset and tag there is no `diffs.canonical`, and the tab says there is nothing to compare against.
- **Failure.** If the comparison throws, the scan still completes: the report is written without `diffs.canonical` and a warning is printed.
- **Older previous reports.** A previous report in the module's own format (written before the canonical report existed) is translated to the canonical format before it is compared.

```json
"diffs": {
  "enabled": true,
  "previous": { "report_id": "UBEL-<tag>-…", "generated_at": "2026-10-10T12:30:05.000Z", "bundle": "2026_10_10__12_30_05.<tag>.zip" },
  "canonical": {
    "basis": "finding_id",
    "previous": { "report_id": "UBEL-<tag>-…", "generated_at": "2026-10-10T12:30:05.000Z", "bundle": "2026_10_10__12_30_05.<tag>.zip" },
    "counts": { "total": 17, "new": 2, "existing": 15, "fixed": 3, "observations": { "new": 0, "existing": 1, "fixed": 0 },
                "by_severity": { "critical": { "new": 0, "existing": 1, "fixed": 0 }, "high": { "new": 1, "existing": 4, "fixed": 2 }, "…": {} } },
    "new": [], "existing": [], "fixed": []
  }
}
```

Each entry of `new` / `existing` / `fixed` is `{ finding_id, rule_id, title, severity, type, status, observation, affected_component_name }` (`title` is a language object, like a finding's); `fixed` entries come from the previous report. Any other key of `diffs` is an empty leftover of the module's former own comparison and is not used.

### Asset id: `ubel_asset.json`

Every `.ubel/` folder a UBEL CLI runs in holds a small `ubel_asset.json`:

```json
{
  "asset_id": "3f6c2a9e1b7d4c589a426e0d8b5f7a13",
  "asset_name": "shop",
  "created_at": "2026-10-10T12:30:05.000Z"
}
```

An **asset id is 32 hex characters**: a UUID without hyphens (case-insensitive; stored lowercase). Ids assigned earlier, including the hyphenated `<uuid>` and `<uuid>-<uuid>` forms, are kept; nothing is migrated.

A **new asset** gets its id as follows, unless `--asset-id` is given:

| Scan | Asset name | Asset id |
|---|---|---|
| `ubel-platform`, `ubel-runtime`, host OS scans, editor extensions, `ubel-vm` without `--root`, `ubel-apt` / `-dnf` / `-yum` | the machine | the machine id |
| EASM (`ubel-url`, `-domain`, `-host`, `-easm`), `ubel-mcp-server` with a URL | root domain or IP (several are sorted and comma-joined) | UUID v5 of the name |
| `ubel-mobile` | app id (the file name if the package has none) | UUID v5 of the name |
| `ubel-binary` | the binary's file name | UUID v5 of the name |
| Everything else: code, package, repo, skill, MCP client, MCP server without a URL, agent, CI/CD, Docker, cloud, k8s, AD, EID, `ubel-vm --root` | `<git origin url>#<branch>`, else the folder's name | UUID v5 of the name |

On a detached HEAD the branch comes from GitLab CI (`CI_COMMIT_BRANCH`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `CI_COMMIT_REF_NAME`) or GitHub Actions (`GITHUB_HEAD_REF`, `GITHUB_REF_NAME`); tag builds have no branch. The console receives at most 80 characters of a name: the end of it.

- **Created on first use.** The first scan in a folder writes the id and name. A name-based asset follows its folder (another branch is another asset); any other id never changes. The file sits inside `.ubel/`, which UBEL already adds to `.gitignore` / `.dockerignore`. An existing file whose `asset_id` is not a valid id is replaced.
- **`asset_name`** is what the id is derived from. Credentials in a remote URL are never stored. A name you edit by hand is never overwritten, and that asset then keeps its id.
- **Files the history.** Zips go under `$HOME/.ubel/history/<asset_id>/`, so each asset's zips stay together instead of mixing in one flat folder.
- **Written into every report.** The JSON report carries `asset_id`, `asset_name`, `asset_type` and the scanning machine's [`machine_id`](#machine-id-ubel_machinejson) — and a per-report [`report_id`](#report-id-report_id) — (in `metadata.scan_info`, the same place for every scanner), and the HTML report shows them as *Asset*, *Asset ID* and *Asset type* next to the other scan details. The id is therefore in the zip's path *and* in the report inside it. Unlike the id and name, the type is **not stored in `ubel_asset.json`** — it is worked out from the scan that ran (see [Asset types](#asset-types-asset_type)).
- **`asset_type` says what kind of thing was scanned** — one of `codebase`, `cloud`, `vm`, `k8s`, `ad`, `eid`, `easm`, `mobile`, `machine`, `agent`, `editor` or `docker`. It is defined once, in [Asset types](#asset-types-asset_type) below.
- **Also in the SBOM and SARIF.** The CycloneDX SBOM (`*.cdx.json`) has `asset_id`, `asset_name` and `asset_type` among its `metadata.properties`. In SARIF (`*.sarif.json`) they are in the `properties` of every run — the main run, plus the secrets and license runs when present; `ubel-sast` / `ubel-mal` write them to their one run.
- **Every CLI creates it if it doesn't exist, when it starts** — before any network call, install or LLM request, and for every mode, including ones that never write a report (`init`, `threshold`, `block-unknown`, `install-hook`, …) and `asset-id` itself. A new id is announced with one line on **stderr** (`[+] New asset id created: …`), so JSON on stdout stays clean; nothing is printed when it already existed. `--help` and `version` create nothing, and neither does a run with `--asset-id` (see below). `ubel-<cli> init` does the same explicitly and prints the id on stdout.
- **Folder file.** `ubel-docker` keeps it in the `.ubel/` of the directory you run it from (an image's own `ubel_asset.json` is never copied over it). Scans named after a target (EASM, mobile, binary, MCP server URL) do not use a name-based folder file; a folder that already had an earlier id keeps it.
- **Machine assets** use `$HOME/.ubel/ubel_machine.json` instead of a folder file. See [Machine id](#machine-id-ubel_machinejson).
- If the file can't be written (read-only folder), the scan still runs, a warning is printed, the report's `asset_id` / `asset_name` are `null`, and that zip is written straight into `history/` without an asset folder.

Zips written by earlier versions sit in `history/<mode>/<asset_id>/` (or directly in `history/<mode>/`) and are left where they are. A `ubel_project.json` left by an earlier version is no longer read: the next scan creates a `ubel_asset.json` with a new id.

### Machine id: `ubel_machine.json`

Every report also says **which machine produced it**. `$HOME/.ubel/ubel_machine.json` holds that id, created the first time any UBEL CLI runs:

```json
{ "machine_id": "3f6c2a9e1b7d4c589a426e0d8b5f7a13", "created_at": "2026-10-10T12:30:05.000Z" }
```

- **Id only — no name.** A random UUID v4 without hyphens (32 hex characters), never changed unless you run `set-machine-id`.
- **Written into every report, of every scanner** (SCA, SAST/malware, cloud, EASM, licenses, secrets, docker): `machine_id` in the JSON (`metadata.scan_info`), a `machine_id` property in the SBOM `metadata.properties` and the SARIF run `properties`, and *Machine ID* in the HTML scan-info panel. File names never contain it.
- **Also the asset id of machine scans** (platform, runtime, OS, editor, live `ubel-vm`). For every other scan the asset id says *what* was scanned and the machine id *where* the scan ran.
- **Commands (every CLI):** `get-machine-id [--json]` prints it (creating it if missing); `set-machine-id <id>` links the machine to an existing id (e.g. a reinstalled machine); `asset-id --machine` / `set-asset-id --machine` do the same.
- **Upgrading:** earlier versions kept the machine tag in `$HOME/.ubel/ubel_asset.json`. If there is no `ubel_machine.json` yet, its id is copied over once, so existing OS zips (`history/os/<id>/` from earlier versions) stay with the same machine.
- If the file can't be written, the scan still runs and the reports' `machine_id` is `null`.


#### Asset types: `asset_type`

Every report, SBOM and SARIF carries an **`asset_type`**: what *kind* of thing the scan looked at. It is always exactly one of these twelve values — never the scan mode, never `null`:

| `asset_type` | What was scanned | Scan modes (history `<mode>`) | Scans that produce it |
|---|---|---|---|
| `codebase` | A source repository or project folder: dependencies, source code, malicious code | **`sca`, `firewall`, `sast`, `malware`** — and, because they scan the same folder with the same engine, `licenses` and `secrets` | SCA `health` and firewall `check` / `install` for `ubel-npm` / `-pnpm` / `-bun` / `-yarn` / `-pip` / `-pipx` / `-uv` / `-conda` / `-cargo` / `-composer`; `ubel-sast`; `ubel-mal`; `ubel-license`; `ubel-secrets`; `ubel-cicd`; and the VS Code extension's *Scan Project*, *Scan project for Exposed Secrets* and *Scan project for License Compliance* |
| `cloud` | A cloud account's configuration (AWS / GCP / Azure) | **`cloud`** | `ubel-cloud` |
| `vm` | A Linux virtual machine / server (or a mounted disk image) audited against a hardening baseline | **`vm`** | `ubel-vm` |
| `k8s` | A Kubernetes cluster, or a set of manifest files | **`k8s`** | `ubel-k8s` |
| `ad` | An Active Directory domain (audited over LDAP) | **`ad`** | `ubel-ad` |
| `eid` | A Microsoft Entra ID tenant (audited through Microsoft Graph) | **`eid`** | `ubel-eid` |
| `easm` | Externally exposed infrastructure: URLs, domains, IPs and hosts | **`easm`** — the EASM module's other modes `url`, `domain` and `host` too | `ubel-easm`, `ubel-url`, `ubel-domain`, `ubel-host` |
| `mobile` | A mobile app package (Android `.apk` / iOS `.ipa`) | **`mobile`** | `ubel-mobile` |
| `machine` | A host machine: its OS packages and installed developer tools and runtimes | `os` (and `sca` health scans with scope `developer_platform`) | `ubel-apt`, `ubel-dnf`, `ubel-yum`, `ubel-platform`, and the VS Code extension's *Scan Host Platform* |
| `agent` | An AI-agent workspace or sandbox (OS, runtimes, tools and dependencies) | `sca` with scope `agent` | `ubel-agent` |
| `editor` | An editor's installed extensions | `sca` with scope `editor_extension` | the VS Code extension's *Scan VS Code Extensions* |
| `docker` | A container image | `sca` with scope `container-image` | `ubel-docker` |

How it is decided (`assetTypeFor()` in `sca/report_naming.js`, the only place the mapping lives):

1. A scan's **`scan_scope`** wins when it names one of the special kinds: `agent` → `agent`; `editor_extension` → `editor`; `container-image` → `docker`; `developer_platform`, `cli_tool` or `linux_machine` → `machine`.
2. Otherwise the scan's **history mode** decides: `os` → `machine`; `cloud` → `cloud`; `vm` → `vm`; `k8s` → `k8s`; `ad` → `ad`; `eid` → `eid`; `mobile` → `mobile`; `easm`, `host`, `domain` and `url` → `easm`.
3. Everything else — the `sca`, `firewall`, `sast` and `malware` scans (plus `licenses` and `secrets`, and the `repository` and `cicd` scopes) — is `codebase`.

Three things to keep straight:

- **Type is not mode.** The mode (`sca`, `os`, `url`, …) still names the history folder and the file tag; the type is what you filter on to ask "show me all cloud scans" or "all agent scans". `ubel-agent` and `ubel-platform` file under the `sca` mode but are typed `agent` and `machine`.
- **The id belongs to the folder, the type to the scan.** `ubel_asset.json` holds only the id and name, so one folder shared by, say, `ubel-npm health` (`codebase`) and `ubel-cloud` (`cloud`) reports the same `asset_id` with two different `asset_type` values.
- **Where it appears.** JSON report (`metadata.scan_info.asset_type`, for every scanner), the *Asset type* row of the HTML report's scan details, the CycloneDX SBOM's `metadata.properties`, and the SARIF `properties` of every run.

#### Reachability verdicts in the SBOM and SARIF (VEX)

One rule (`vex.js`) drives both formats. A finding is **not affected** only when reachability says `reachable: false` with `high` or `medium` confidence **and** it is neither an infection nor listed in CISA KEV (exploited in the wild — a static "no import found" never downgrades it).

- **SBOM:** `analysis.state: "not_affected"` with a `justification` — `code_not_present` for dev/test-scoped packages, `code_not_reachable` otherwise — and no `response`. Everything else is `exploitable` (`response: ["update"]`; infections `["rollback","can_not_fix"]`).
- **SARIF:** not-affected results keep their severity-based `level` and carry a `suppressions` entry (`kind: external`, `status: accepted`, with the justification and rationale) instead of being dropped to level `none`. `ruleId` is the advisory id (`GHSA-…`, `CVE-…`), and each message names the package (`<advisory> in <package>@<version>: …`). A result's locations are the affected package's own install paths, not those of every package on the way to it.
- **SBOM details:** `ratings[].method` is derived from the CVSS vector when the parser did not record one (`CVSSv3`, `CVSSv31`, `CVSSv4`, `CVSSv2`); each vulnerability has a `bom-ref` (`<advisory>|<purl>` — one advisory affecting several packages is several entries, each with its own reachability analysis); the document has a `serialNumber`; components carry `hashes` where the lockfile records them (Cargo.lock `checksum` → SHA-256).

#### Redacting local paths: `--redact-paths`

Reports record absolute paths (the scan's cwd and each package's install path), which include the local user and folder names. `--redact-paths` (any UBEL CLI, any position; or `UBEL_REDACT_PATHS=1`) rewrites the scanned project's path to `<project>` and the home directory to `~` in the SCA JSON, HTML, SBOM and SARIF. Off by default; SAST, cloud and EASM reports are not covered.

#### Report ID: `report_id`

Every report carries its own **report id**, in this format:

```
UBEL-<tag>-<asset_id>-<report_uuid>
UBEL-sca-3f6c2a9e1b7d4c589a426e0d8b5f7a13-bc7a66bc328541398ce34825a9bd2a16
```

| Part | What it is |
|---|---|
| `UBEL` | fixed prefix |
| `<tag>` | the report's [file tag](#file-naming-the-tag): `sca`, `docker_sca`, `os_sca`, `agent_sca`, `vscode_sca` / `cursor_sca` / `vscodium_sca`, `<engine>_firewall` (firewall `check` / `install`), any of the SCA tags with `_resbom` appended (`ubel-resbom`), `licenses`, `secrets`, `sast`, `malware`, `cloud`, or the EASM mode `url`, `domain`, `host`, `easm` (a hyphen in a tag is written `_`, as in file names) |
| `<asset_id>` | the scan's [asset id](#asset-id-ubel_assetjson), embedded whole (32 hex). Every report of one asset has the same value, so you can group reports by asset. 32 zeros when the scan has no asset id |
| `<report_uuid>` | a fresh random UUID (v4) without hyphens (32 hex), different for every report |

- **One id per scan, shared by every file.** It is generated once, when the scan resolves its asset, so the JSON, HTML, SBOM and SARIF of one run (all in the same zip) carry the same id. A new scan — even of the same folder, with nothing changed — gets a new id.
- **Where it appears.** JSON report: `metadata.scan_info.report_id` (for every scanner) and `executive_summary.cover.report_id`; the HTML report's *Report ID* on the executive summary cover; the CycloneDX SBOM's `metadata.properties` (`report_id`); the `properties` of every SARIF run (`report_id`).
- **Reports without one.** A report that was built without a report id (for example an executive summary re-generated from an older report) still shows a content-derived id of the old form, `UBEL-SCA-<10 hex>` / `UBEL-SAST-…` / `UBEL-MAL-…` / `UBEL-CLOUD-…` / `UBEL-EASM-…`. Every report a current UBEL writes has the new form.
- **Not stored anywhere else.** Unlike the asset id, the report id lives only in the reports themselves (there is no file to read it back from); it is not an input to anything.


#### Setting the asset id for one run: `--asset-id`

Every UBEL CLI accepts `--asset-id <asset-id>` (or `--asset-id=<asset-id>`), anywhere on the command line:

```bash
ubel-npm health --asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13
ubel-sast ./src --asset-id=3f6c2a9e1b7d4c589a426e0d8b5f7a13
ubel-cloud --asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13
ubel-apt check nginx --asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13
```

For that run the given id replaces the one in `ubel_asset.json`: it is written into the report, SBOM and SARIF, and the zip is filed under `history/<asset_id>/` and `latest_reports/<asset_id>/`. **Nothing is saved** — `ubel_asset.json` is neither created nor changed, so the next run without the flag uses the folder's own id again (use `set-asset-id` below to make an id permanent). `asset_name` is the one stored for that same id when there is one, otherwise it is derived as usual. An id that is not 32 hex characters (or a legacy hyphenated UUID form), or a flag with no value, stops the CLI with exit code `2` before anything is scanned.

#### Linking a folder to an existing asset id

The id lives in the folder's own `.ubel/ubel_asset.json`, so a fresh clone, a second checkout, or a deleted `.ubel/` would otherwise start a **new** asset and file its zips under a new id. Reconnect it to the original instead. These are commands of **every** UBEL CLI (`ubel-npm`, `ubel-pip`, `ubel-cargo`, `ubel-docker`, `ubel-secrets`, `ubel-license`, `ubel-sast`, `ubel-mal`, `ubel-cloud`, `ubel-url`, … — not separate binaries), so use whichever one you already have:

```bash
ubel-npm asset-id                      # print this folder's id (created if missing; just the id, pipe-friendly)
ubel-npm asset-id --json               # { asset_id, asset_name, created_at, file, created }
ubel-npm asset-id /path/to/project     # a folder other than the current one

ubel-npm set-asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13                 # link the current folder
ubel-npm set-asset-id 3f6c2a9e1b7d4c589a426e0d8b5f7a13 /path/to/project
ubel-npm set-asset-id <id> --name shop # also set the readable name

ubel-npm version                       # print the installed UBEL version (--json adds name, Node version, platform)
```

Every CLI behaves the same (`ubel-sast asset-id`, `ubel-cloud set-asset-id <id>`, `ubel-url version`, …) because they all read and write the same `.ubel/ubel_asset.json`; the command is only handled when it is the **first** argument, so a scan of a folder literally named `version` is written `./version`.

- **`ubel-apt` / `ubel-dnf` / `ubel-yum`** have no asset folder: their commands act on the machine id, `$HOME/.ubel/ubel_machine.json`, directly (`ubel-apt asset-id`, `ubel-apt set-asset-id <id>`) and refuse a folder argument. Any other CLI can reach the machine id with `--machine` (or `get-machine-id` / `set-machine-id`) (`ubel-npm asset-id --machine`; it can't be combined with a folder).
- **`ubel-docker`, `ubel-cloud` and the EASM CLIs** keep their id in the `.ubel/` of the directory you run them from (see above), so run the command there, or pass the folder.
- **`set-asset-id`** only replaces the **id** (and the name with `--name`). `created_at`, the existing `asset_name` and any other field in the file are kept; a missing or corrupt file is recreated with the id and a derived name. It does not move or rewrite any history — new zips simply land in `history/<mode>/<asset_id>/` next to the old ones.
- It checks `$HOME/.ubel/history/` for zips already filed under the id and lists the modes it finds. If there are none it still links the folder but prints a warning, since the usual cause is a mistyped id (or old history that lives on another machine).
- **`asset-id`** prints the id, creating it first if the folder has none yet (`created: true` in `--json`, and a `[+] New asset id created` line on stderr), like every other CLI does when it starts. Exit codes: `0` ok, `2` error (bad arguments, or the file can't be written). `set-asset-id` exits `0` on success and `2` on a bad id, a missing folder or a write failure.

The HTML report is fully self-contained (no server required) and includes:

- Dashboard with severity breakdown chart and policy decision
- Executive Summary tab (right after the Dashboard) — plain-language risk rating, key findings, and recommended actions for non-technical readers, with a one-page layout and a Print / save as PDF button, see [Executive Summary](#executive-summary)
- Searchable, filterable vulnerability table
- Full inventory with state (safe / vulnerable / infected / undetermined)
- Interactive force-directed dependency graph with vulnerable-subtree filter
- Per-vulnerability detail modals (CVSS vector, fix recommendations, OSV/NVD references)
- Per-package detail modals with **Suggested Fixes** — upgrade versions grouped by range, plus the vulnerabilities that have no fix, see [Recommended Package Fixes](#recommended-package-fixes)
- Dedicated Secrets tab (category, severity, file/line, redacted match preview)
- License Risk stats card (low/medium/high/unknown breakdown, OSI-approved count) — populated on `health`-mode scans, see [License Compliance](#license-compliance)
- Dedicated Compliance tab — per-framework cards showing which controls a scan's findings touch and how often, see [Compliance Framework Mapping](#compliance-framework-mapping)
- System and runtime metadata (OS, git info, engine/tool versions) — SCA reports record no IP addresses or ports: no local interface addresses in `os_metadata`, and inventory paths are `{ "type": "system_path", "text": "<path>" }` with no host IP or port list

The JSON report is the canonical report: the full machine-readable equivalent, in the same shape for every scanner (see [The report: canonical JSON](#the-report-canonical-json)), and it can be consumed by CI/CD tooling directly.

---

## Executive Summary

Every report (JSON and HTML) carries an `executive_summary` written for readers who don't work with CVEs, CVSS scores, or package URLs — management, risk and compliance teams, product owners. It is derived entirely from the data already in the report (no extra scanning or network calls), so the JSON field and the HTML tab always show the same content. It is generated by `executive_summary.js` after the policy decision is made, and it never fails a scan: if it can't be built, only the summary is omitted.

### Overall risk rating

| Rating | Assigned when |
|---|---|
| Critical | any malicious (`MAL-*`) component was found |
| High | any Critical/High-severity vulnerability that isn't confirmed unreachable, any [CISA KEV](#exploit-intelligence-kev--epss) vulnerability that isn't confirmed unreachable (whatever its severity), or any exposed High/Critical credential |
| Medium | Medium/unrated issues, vulnerabilities at or above the EPSS threshold, lower-severity secrets, or Critical/High/KEV issues that reachability analysis confirmed are not used by production code |
| Low | only Low-severity issues (none at or above the EPSS threshold), or Medium/unrated issues that reachability analysis confirmed are all unused |
| Minimal | nothing found |
| Not assessed | the scan skipped vulnerability lookups (`scan_info.vulnerability_scan: false`, e.g. `ubel-license`) and nothing else raised the rating — shown instead of "Minimal" so an unchecked scan is never read as a clean one |

Reachability is a heuristic (see [Reachability Analysis](#reachability-analysis)); a finding with no reachability result is treated as potentially reachable.

The rating and the policy verdict are independent. The rating discounts findings that reachability analysis confirmed unused; the verdict comes from `policy.js`, which counts every finding at or above the blocking thresholds (and any exposed secret, of any severity) — unless `reachable_only` is on, in which case findings confirmed unreachable are left out of the vulnerability rules — so by default a report can be rated Medium yet still be blocked.

### Exploit intelligence in the summary

The summary uses the same two signals the policy blocks on (see [Exploit Intelligence](#exploit-intelligence-kev--epss)), so a report is never rated "Low" while the policy blocks it for an actively exploited vulnerability:

- **Known-exploited (`is_kev: true`)** — gets its own key finding (with CISA's earliest remediation due date), an *Immediately* suggested action, the **Known to be exploited** card, and raises the rating to High unless reachability analysis confirmed the code unused (then Medium). Components with a known-exploited issue rank first among the non-malicious ones and carry an *Exploited* badge.
- **High EPSS** — vulnerabilities at or above `epss_threshold` that aren't already KEV get a key finding and, when they are lower-severity, a *Within days* action; they set a floor of Medium. If the EPSS rule is turned off in the policy, 10% is still used for this informational reporting, and the text says the policy doesn't block on it.
- **Unknown stays unknown** — if a feed was unreachable, the matching figures are `null` (shown as "n/a", never `0`), a key finding says so, the methodology shows the lookup as *incomplete*, and a Low/Medium rating notes that it could be understated.

### JSON structure

```json
{
  "executive_summary": {
    "overall_risk": { "level": "high", "label": "High", "rationale": "...", "business_impact": "..." },
    "cover": { "title": "...", "subject": "my-app", "report_id": "...", "generated_at": "2026-10-06T09:30:00Z", "tool": "...", "classification": "...", "statement": "..." },
    "bottom_line": { "risk_label": "High", "summary": "...",
                     "top_risks": [ { "severity": "high", "title": "...", "detail": "..." } ],
                     "do_first": [ { "action": "...", "timeframe": "Immediately", "owner": "..." } ],
                     "figures": [ { "label": "...", "value": 9, "sub": "...", "tone": "high" } ] },
    "glance_cards": [ { "label": "...", "value": 142, "sub": "...", "tone": null } ],
    "headline": "This scan reviewed 142 software components and found ...",
    "verdict": { "status": "blocked", "label": "Does not meet security policy", "statement": "...", "technical_reason": "..." },
    "at_a_glance": { "vulnerabilities_assessed": true, "components_reviewed": 142, "components_with_issues": 4, "malicious_components": 0,
                     "total_vulnerabilities": 9, "by_severity": { "critical": 1, "high": 2, "medium": 4, "low": 2, "unknown": 0 },
                     "fix_available": 7, "fix_available_percent": 78, "likely_in_use": 6, "not_in_use": 3,
                     "blocking_policy": 3, "exposed_credentials": 2,
                     "known_exploited": 1, "high_exploit_likelihood": 2, "exploit_data_complete": true },
    "key_findings": [ { "severity": "high", "title": "...", "detail": "..." } ],
    "components_to_fix_first": [ { "name": "lodash", "version": "4.17.15", "issue_count": 3, "worst_severity": "critical",
                                   "worst_severity_label": "Critical", "likely_in_use": true, "blocks_policy": true, "known_exploited": 1, "max_epss": 0.42, "upgrade_to": "4.17.21",
                                   "fix_options": [ { "version": "4.17.21", "range": "4.17.x", "scope": "minor", "resolves": 3, "of": 3, "resolves_known_exploited": 1, "known_exploited_total": 1, "recommended": true } ], "fix_options_more": 0, "no_fix_yet": 0,
                                   "references": [ "GHSA-xxxx-xxxx-xxxx" ], "more_references": 2, "action": "Upgrade to version 4.17.21." } ],
    "recommended_actions": [ { "priority": 1, "timeframe": "Immediately", "owner": "...", "action": "...", "why": "..." } ],
    "compliance_overview": { "frameworks_touched": 3, "most_affected": [ { "framework": "...", "findings": 5 } ], "statement": "...", "disclaimer": "..." },
    "scope": { "scan_type": "health", "description": "...", "target": "a code repository", "ecosystems": ["npm"], "components_reviewed": 142 },
    "notes": [ "..." ],
    "glossary": [ { "term": "Vulnerability", "meaning": "..." } ]
  }
}
```

### Layout and printing

The HTML tab is laid out so the first screen can be read on its own and fits one printed page:

1. **Cover** — report title, what was scanned, report ID, date, and tool (`cover`).
2. **Bottom line** — the overall risk rating next to the policy verdict, a one-paragraph summary, the **Top risks**, **Do this first** (each action with its timeframe and a *suggested owner*), and four key figures (`bottom_line`).
3. **Details** — why this rating, all key findings, at-a-glance cards (`glance_cards`), components to fix first, all suggested actions, and compliance exposure.
4. **Appendix** — methodology, "About this report" (scope and notes), and the plain-language glossary. The appendix is collapsed on screen and expanded automatically when printing.

A **Print / save as PDF** button at the top of the tab prints the summary only (on a white background, other tabs hidden), so it can be handed to someone who never opens the interactive report. In the *Components to fix first* table, the identifiers under each component are the advisory references, for tickets and audit trails, and an *Exploited* badge marks components with a known-exploited issue. For multi-system scans, the tab also shows *Configuration issues by area* and *Systems to review first* tables when that data is present.

### Scan subject and labelling

`executive_summary.scope.subject` identifies what was scanned: `name`, `repository`, `branch`, `commit` (first 8 characters), `scanned_at` and `tool`, taken from the report's `git_metadata`, `runtime` and `tool_info`. Credentials embedded in a git remote URL (`https://user:token@host/...`) are stripped. The project name comes from the git remote, or the working-directory name for repository/agent/CI scans; for container-image, Linux-host and developer-platform scans it is left empty rather than showing a temp or home directory. Fields that aren't available are omitted from the header.

`overall_risk.basis` and `recommended_actions_basis` state that the rating scale is this tool's own (not CVSS or a regulatory standard), that the impact text is general guidance per rating level, and that action timeframes are built-in defaults rather than the organization's remediation policy. The HTML tab shows these notes, and labels the actions section "Suggested actions".

### Methodology

`executive_summary.methodology` (and the Methodology section of the HTML tab) describes how that specific report was produced. Steps are included only if the stage ran for that scan: the usage estimate needs reachability results, the exploit-intelligence lookup needs vulnerability lookups (and is labelled *incomplete* when a feed failed), the credential search needs secrets scanning on, license review appears on `health` scans only, and compliance mapping needs a `compliance_summary`. The Policy check step prints the policy values actually in force, including the KEV and EPSS rules. The section also states the risk-rating rules, how components are prioritized, that the action timeframes are built-in defaults rather than your SLAs, and the main limitations.

```json
"methodology": {
  "steps": [ { "step": "Inventory", "detail": "..." } ],
  "rating_rules": [ { "level": "Critical", "rule": "..." } ],
  "prioritization": "...", "timeframes": "...", "limitations": [ "..." ]
}
```

The rating and prioritization text in `methodology` is a prose copy of the logic in `executive_summary.js`; if you change that logic, update the text in `buildMethodology()` too.

**Checks that didn't run or didn't finish.** When vulnerability lookups were skipped, the vulnerability-derived `at_a_glance` figures are `null` (shown as "n/a" in the HTML tab), not `0`, and the methodology lists the lookup as "not run". When the secrets pass was enabled but failed (`secrets.error`), `exposed_credentials` is `null`, the credential-search step is omitted, and a key finding and note say the result is unavailable instead of reporting zero. Components with no determinable version (`stats.inventory_stats.undetermined`) are called out in the inventory step, the limitations, and the notes, since they can't be matched against vulnerability databases. Malicious-component advisories are counted separately in the summary, so "Known weaknesses" can be lower than the Vulnerabilities tab total; a note says so when it applies.

`compliance_overview` is `null` when no findings map to a framework. `components_to_fix_first` lists at most five components, ranked by malicious status, then known-exploited (and not judged unused), then whether they're likely in use, then worst severity, then forecast exploit likelihood, then issue count. The suggested upgrade is the closest upgrade path from the per-package analysis in [Recommended Package Fixes](#recommended-package-fixes) that resolves the most of that component's policy-violating issues (a major version change is called out, and any such issues it leaves open are stated); if that analysis is missing or failed for a package, the older per-issue heuristic is used instead. Each component also lists every upgrade path from that analysis as `fix_options` (closest release line first, at most five, the recommended one always kept, `fix_options_more` for the rest): the version, its range, whether it is a `major` change, how many of the component's policy-violating issues it resolves (`resolves`, out of `of`, the component's policy-violating issue count) and how many of the known-exploited ones among them, plus `no_fix_yet` for policy-violating issues no version fixes. A component with no policy-violating issue of its own has no `fix_options`, and its `upgrade_to` comes from the older per-issue heuristic. When a component also has issues the policy allows, the action says how many are not counted ("The other 1 issue does not break the policy and is not counted here."); `issue_count` and `references` still cover all of the component's issues. The HTML tab shows them under the action as a **Possible fixes** list ("fixes N of M violating") with *Best* and *Major* badges. Either way the suggested upgrade is indicative, not a guarantee.

---

## Recommended Package Fixes

For every package in the inventory, UBEL looks at its **policy-violating** vulnerabilities and the fixed version of every affected range, then suggests which versions to upgrade to. Instead of a single "latest" version, suggestions are grouped **per version range**, so you can pick the least disruptive upgrade that still closes the most issues:

- **One group per minor range above your installed version** — e.g. `4.17.x`, `4.18.x` (same major version, so typically non-breaking)
- **Then one group per higher major range** — e.g. `5.x`, `6.x` (may be breaking)

Groups are listed closest-first: minor ranges, then major ranges, with the highest version first inside a range.

**Policy scope.** Only vulnerabilities that violate the [policy](#policy) (`is_policy_violation: true`, i.e. policy decision `block`) take part. Every number in this section — "fixes N", the vulnerabilities listed under each version, the `unfixed` list — counts blocking findings only, and the versions themselves are picked to clear as many blocking findings as possible. A version that would only fix allowed (non-blocking) vulnerabilities is not suggested, and vulnerabilities the policy allows (below the severity threshold, or exempt as confirmed unreachable under `reachable_only`) are neither counted nor listed here. They are not removed from the report: they still appear in the Vulnerabilities tab and in the package's own vulnerability list. A package with no policy-violating vulnerabilities of its own — including one flagged only because a vulnerable dependency violates policy — gets an empty table.

**How versions are picked.** Inside each range, UBEL picks the version that fixes the most still-open vulnerabilities (ties go to the highest version), then repeats until nothing more can be fixed in that range — so you get the fewest, highest versions that cover the most. A vulnerability can therefore appear in several ranges: each range is an **alternative upgrade path**, not a sequence of steps to apply together.

**Branch-aware matching.** A candidate version is only counted as a fix if it genuinely falls outside every affected range of that vulnerability — not merely because it is numerically higher than some fixed version. This matters for advisories fixed on several release branches (e.g. a fix backported to `4.17.21` while `4.18.0`–`4.18.2` stays affected). When an advisory carries no usable range data, UBEL falls back to "at or after a known fixed version". Git-commit ranges are ignored since they can't be compared to package versions. For NVD-sourced advisories, each branch's lower bound is kept alongside its fix version, so a fix on a lower branch (say `1.2.5` next to `1.3.2`) is recognized as a fix for that branch rather than looking still-affected.

**Unfixed vulnerabilities.** Any policy-violating vulnerability with no fixed version above the one you have installed — or that no candidate version actually clears — is listed separately as `unfixed` rather than silently dropped, so you can see what an upgrade won't solve.

**In the HTML report**

Open the **Inventory** tab and click a package: its detail modal has a **Suggested Fixes** section.

- A table with one row per suggested version — **Range** (label plus *minor range* / *major range*), **Suggested version** (with "fixes N violating" — the number of policy-violating vulnerabilities it resolves), and **Policy-violating vulnerabilities fixed**, each with its severity badge. Click any vulnerability to jump to its detail modal.
- Below it, **Policy-violating vulnerabilities with no fix (N)** — ID, severity, and score for every blocking vulnerability no suggested version resolves.
- Malicious (infection) entries are shown with an `infection` badge. If nothing can be fixed by upgrading, the modal says no upgrade version fixes any policy-violating vulnerability of the package; if the package has no suggestion data, it says that instead.

**Ordering.** Vulnerabilities inside every group are ordered most severe first: malicious (infection), then critical, high, medium, low, unknown; ties are broken by CVSS score, then ID.

**Ecosystem-aware version comparison.** Versions are compared with one ecosystem-agnostic comparator that handles semver, PEP 440, and deb/rpm-style versions — including epochs (`1:2.3`), `v` prefixes, pre-release tags (`1.0.0-rc1` sorts below `1.0.0`), and ignored build metadata (`+build`) — across every supported ecosystem.

**In SBOM and SARIF.** SBOM: each component has a `suggested_fixes` property (JSON string), and each vulnerability the properties `suggested_fix_version` and `suggested_fix_bulk_count` when a suggested version covers it (only policy-violating vulnerabilities are covered, so allowed ones carry neither). SARIF: each result has `suggested_fix_version` and `suggested_fixes` in `properties`, and the run's `properties.inventory_suggested_fixes` lists the plan per package.

Suggestions are computed only when vulnerability lookups ran, so they are absent from `ubel-license` scans (and from any scan run with `scan_vulns: false`).

**JSON**

Each inventory item in the JSON report carries a `suggested_fixes` object (`inventory[].details.suggested_fixes`):

```json
{
  "suggested_fixes": {
    "fixes": [
      {
        "version": "4.17.21",
        "count": 3,
        "range": { "key": "m:4.17", "label": "4.17.x", "scope": "minor" },
        "vulnerabilities": [
          { "id": "GHSA-xxxx-xxxx-xxxx", "severity": "critical", "severity_score": 9.8, "is_infection": false }
        ]
      }
    ],
    "unfixed": [
      { "id": "CVE-0000-0000", "severity": "medium", "severity_score": 5.3, "is_infection": false }
    ]
  }
}
```

| Field | Meaning |
|---|---|
| `fixes[].version` | A suggested version to upgrade to |
| `fixes[].count` | How many of the package's **policy-violating** vulnerabilities that version resolves |
| `fixes[].range` | The range the version belongs to: `scope` is `minor` (same major as installed) or `major` (higher major); `label` is e.g. `4.17.x` or `5.x` |
| `fixes[].vulnerabilities` | The policy-violating vulnerabilities resolved, most severe first |
| `fixes[].release_confidence`, `fixes[].release_confidence_reason` | OS packages only: how sure UBEL is that the version is built for the installed distro release (lowest of the vulnerabilities it covers; `low` if the version is visibly for another release). `unfixed[]` entries carry `release_confidence` too — see [OS Package Release Matching](#os-package-release-matching) |
| `unfixed` | Policy-violating vulnerabilities no suggested version resolves |

If suggestions can't be computed for a package, its `suggested_fixes` carries an `error` message with empty `fixes`/`unfixed`, and the rest of the report is unaffected. Suggestions are computed once per scan by `suggested_fixes.js` (`attachSuggestedFixes`, which the engine calls with only the policy-violating vulnerabilities), right after the policy decision has been applied to every vulnerability (it needs to know which ones violate) and before the executive summary is built, so the summary can use them. A failure on one package never fails the scan.

## OS Package Release Matching

An OS package (`pkg:deb/…`, `pkg:rpm/…`, `pkg:apk/…`) is only affected by advisories issued for the distro release it is installed on — an AlmaLinux 8 package is not vulnerable to an AlmaLinux 9 erratum whose fixed version is `…el9_8`. OSV's PURL lookup returns advisories for every release of a distro, so UBEL checks the release itself and reports how sure it is. This applies to OS packages from platform scans (`scan_os`), Docker image scans (`ubel-docker`, using the image's own `os-release`), and the `ubel-apt` / `ubel-dnf` / `ubel-yum` firewall; application packages are unaffected.

**How it works**

1. **Release detection.** Every OS package is tagged with a `distro` value — the scanned system's `os-release` `ID` and `VERSION_ID`, e.g. `almalinux-8.10`, `debian-12`, `alpine-3.22.2`. It is metadata only: the package's PURL and `id` are unchanged. A system with no `VERSION_ID` (e.g. Debian testing/sid) gets no `distro`.
2. **Lookup.** The value is added to the OSV query as a PURL `distro` qualifier (`pkg:rpm/almalinux/acl@2.4.0-1.el8_10?distro=almalinux-8.10`); results are still reported under the plain PURL. UBEL does not rely on OSV honouring the qualifier.
3. **Response check.** Each advisory names its release in `affected[].package.ecosystem` (e.g. `AlmaLinux:9`). UBEL compares it with the installed release and **drops the advisory only when it names the same distro family for that package but never the installed release**. Anything ambiguous is kept (see the confidence levels below), so a doubtful case adds a finding rather than hiding one. The scan log reports how many were dropped (`Dropped N OS advisories that apply to a different distro release than the one scanned.`). An advisory that covers several releases is kept but trimmed to the matching entries, so its fixed versions and fix recommendations describe only your release.

A release matches when it equals the installed version or is its leading dotted part, so `8` matches `8.10` but not `10` or `18`.

**Distros matched**

| Distro (`os-release` `ID`) | Advisory ecosystem matched | Example |
|---|---|---|
| Debian | `Debian:<major>` | `debian-12` ↔ `Debian:12` |
| Ubuntu | `Ubuntu:<VERSION_ID>` (including the `:LTS` suffix and `Ubuntu:Pro:…`) | `ubuntu-24.04` ↔ `Ubuntu:24.04:LTS` |
| Alpine | `Alpine:v<major.minor>` | `alpine-3.22.2` ↔ `Alpine:v3.22` |
| AlmaLinux | `AlmaLinux:<major>` | `almalinux-8.10` ↔ `AlmaLinux:8` |
| Rocky Linux | `Rocky Linux:<major>` | `rocky-9.3` ↔ `Rocky Linux:9` |

Every other distro — Red Hat / RHEL, CentOS, Fedora, Amazon Linux, Oracle Linux, and derivatives such as Linux Mint, Kali or Raspbian (their own `os-release` `ID` isn't one of the above) — is **not filtered**: all advisories are kept, with `low` confidence. Rocky Linux (`ID=rocky`) is detected as Rocky Linux (`pkg:rpm/rocky-linux/`), not as Red Hat.

**Release confidence**

Each OS-package vulnerability gets a `release_confidence` and a one-line `release_confidence_reason`:

| Level | Meaning |
|---|---|
| `high` | The advisory explicitly names the installed release (e.g. `AlmaLinux:8` for `almalinux-8.10`) |
| `medium` | Same distro family, but the advisory names no release (e.g. a bare `Debian`), so it could not be confirmed |
| `low` | Nothing to verify against: the distro isn't in the table above, its release is unknown, or the advisory has no entry for the family — it may belong to another release |

**Fixes.** A suggested version's confidence is the **lowest** of the vulnerabilities it covers, and is forced to `low` when the version is visibly built for another release than the installed one (installed `2.4.0-1.el8_10`, fix `2.4.0-1.el10_2`; `+deb12u1` vs `+deb11u3`). The same level is attached to every entry of a vulnerability's ranked fix versions (`fix_versions_ranked[]`).

Confidence is **informational** — it never changes the policy decision. Application packages (npm, PyPI, …) carry no confidence fields: the concept only applies to distro releases.

**Where it appears**

- **JSON**: `release_confidence` and `release_confidence_reason` on each OS-package vulnerability, on every `fix_versions_ranked[]` entry and on every `suggested_fixes.fixes[]` entry; `release_confidence` on `suggested_fixes.unfixed[]` entries and in `findings_summary`.
- **HTML report**: a *Release match* badge (reason on hover) in the package's Suggested Fixes table and its unfixed list; a *Release match* line in the vulnerability detail modal and a column in its fix-version table.
- **SBOM (CycloneDX v1.6)**: the vulnerability properties `os.release_confidence` and `os.release_confidence_reason`.

```json
{
  "id": "ALSA-XXXX:NNNN",
  "affected_package_id": "pkg:rpm/almalinux/acl@2.4.0-1.el8_10",
  "release_confidence": "high",
  "release_confidence_reason": "Advisory ecosystem AlmaLinux:8 matches the installed almalinux-8.10.",
  "fix_versions_ranked": [
    { "version": "2.4.0-1.el8_10.1", "release_confidence": "high", "release_confidence_reason": "…" }
  ]
}
```

---

## CI/CD Integration

All CLI commands exit non-zero on policy violations — and when a vulnerability lookup against OSV or NVD can't be completed — making them native to any CI runner. An incomplete lookup is a failed scan, never a clean one.

**Via the packaged GitHub Action** ([`action.yml`](https://github.com/AlaBouali/ubel/blob/main/action.yml), a composite action wrapping `npx @arcane-spark/ubel-node@<version>` behind a `command` allow-list checked against UBEL's own `package.json` bin names):

```yaml
- uses: AlaBouali/ubel@<commit-sha>   # pin to a commit SHA, not a mutable tag
  with:
    command: npm
    version: 0.30.0
    args: check

- uses: AlaBouali/ubel@<commit-sha>
  with:
    command: npm
    version: 0.30.0
    args: install

- uses: AlaBouali/ubel@<commit-sha>
  with:
    command: license                  # inventory + license compliance only

- uses: AlaBouali/ubel@<commit-sha>
  with:
    command: pip
    version: 0.30.0
    args: install                     # scan-gated `pip install`, resolved from ./requirements.txt

- uses: AlaBouali/ubel@<commit-sha>
  with:
    command: composer
    version: 0.30.0
    args: install                     # scan-gated `composer install --no-scripts --no-plugins`, resolved from the existing composer.lock

- uses: AlaBouali/ubel@<commit-sha>    # needs a preceding astral-sh/setup-uv step for `uv` itself
  with:
    command: uv
    version: 0.30.0
    args: install                     # same fallback + generated-file install as the pip example above

- uses: AlaBouali/ubel@<commit-sha>    # needs a preceding conda setup step (e.g. conda-incubator/setup-miniconda) for `conda` itself
  with:
    command: conda
    version: 0.30.0
    args: install                     # scan-gated; resolves from ./environment.yml, installs the exact scanned builds

- uses: AlaBouali/ubel@<commit-sha>    # needs a preceding step that installs Poetry (e.g. snok/install-poetry) and a Python interpreter for it
  with:
    command: poetry
    version: 0.30.0
    args: install                     # scan-gated; scans ./poetry.lock, then poetry install --no-root

- uses: AlaBouali/ubel@<commit-sha>    # needs the Rust toolchain on PATH (e.g. dtolnay/rust-toolchain)
  with:
    command: cargo
    version: 0.30.0
    args: install                     # scan-gated; scans ./Cargo.lock, then cargo fetch --locked

- uses: AlaBouali/ubel@<commit-sha>
  with:
    command: apt                      # dnf/yum work the same way, as their own `command` values
    version: 0.30.0
    args: check curl
```

`command` must be one of: `sast`, `mal`, `chunk`, `cicd`, `agent`, `platform`, `secrets`, `license`, `npm`, `pnpm`, `bun`, `yarn`, `composer`, `docker`, `pip`, `pipx`, `uv`, `conda`, `poetry`, `cargo`, `apt`, `dnf`, `yum`.

**Calling the binaries directly** (self-hosted runners, non-GitHub CI, Dockerfiles):

```yaml
# GitHub Actions
- name: UBEL dependency scan
  run: ubel-npm check

- name: UBEL firewall-gated install
  run: ubel-npm install

- name: UBEL license compliance scan
  run: ubel-license .

- name: UBEL PHP firewall-gated install
  run: ubel-composer install

- name: UBEL Python firewall-gated install
  run: ubel-pip install

- name: UBEL Python firewall-gated install (via uv)
  run: ubel-uv install

- name: UBEL Python firewall-gated install (via conda)
  run: ubel-conda install

- name: UBEL Python firewall-gated install (via poetry)
  run: ubel-poetry install

- name: UBEL apt firewall-gated install
  run: ubel-apt install curl
```

```dockerfile
# Dockerfile
RUN ubel-npm install
RUN ubel-composer install
RUN ubel-apt install curl
```

### Pre-commit hook vs. CI

The pre-commit hook (`ubel-<engine> install-hook`) is a client-side convenience — it's skippable with `git commit --no-verify` and doesn't exist on a fresh clone for a contributor who hasn't run `install-hook`. That's fine for a fast local gate, but treat it as a supplement, not a substitute, for a real CI scan: keep running `ubel-<engine> check` (or `health`) in the pipeline so nothing reaches a shared branch without a scan.

---

## Quick-start examples

```bash
# Scan the current lockfile without installing anything
ubel-npm check

# Gate the actual install behind a policy scan
ubel-npm install

# Scan a single package for vulnerabilities before it touches node_modules
ubel-npm check lodash@4.17.20

# Tighten policy, then re-scan
ubel-npm threshold critical
ubel-npm check

# Block installed high-risk-licensed software on health scans
ubel-npm license-risk high
ubel-npm health

# Scan the installed project dependencies
ubel-npm health

# Install a pre-commit hook that runs a dependency scan on every commit
# (UBEL_HOOK_SCA=auto: only commits that stage a manifest/lockfile)
ubel-npm install-hook

# Same workflows with pnpm and bun
ubel-pnpm install react react-dom
ubel-bun check
ubel-pnpm install-hook

# PHP: dry-run scan, then a scan-gated real install
ubel-composer check monolog/monolog
ubel-composer install monolog/monolog:^3.0
ubel-composer install                     # no args → resolves from the existing composer.lock

# Python: dry-run, then a scan-gated real install
ubel-pip check requests==2.31.0
ubel-pip install requests==2.31.0
ubel-pip install                          # no args → falls back to ./requirements.txt, then ./pyproject.toml
ubel-pip install-hook                     # dependency-scan pre-commit hook

# Same, driven by uv instead of pip — same fallback, same generated-file install
ubel-uv check requests==2.31.0
ubel-uv install requests==2.31.0

# Python via conda: dry-run against a scratch prefix, then an exact-pinned scan-gated install
ubel-conda check numpy=1.26
ubel-conda install numpy=1.26
ubel-conda install                        # no args → ./environment.yml

# Python via Poetry: dry-run in a scratch copy of the project, then install the scanned pyproject.toml + poetry.lock
ubel-poetry check requests@^2.31
ubel-poetry install requests@^2.31
ubel-poetry install                       # no args → scan the existing poetry.lock

# Rust: dry-run in a scratch copy of the project, then write the scanned manifest/lockfile and `cargo fetch --locked`
ubel-cargo check serde@1
ubel-cargo install serde@1
ubel-cargo install                        # no args → scans ./Cargo.lock

# Python CLI tool, installed into an isolated venv + global shim
ubel-pipx install black

# Linux host packages: dry-run, then a scan-gated `sudo apt install`
ubel-apt check curl
ubel-apt install curl
# ubel-dnf / ubel-yum take the same arguments against their own package manager

# Tighten policy for the Linux firewall too, then re-scan
ubel-apt threshold critical
ubel-apt check curl

# One-off overrides — same fields, nothing written to the policy file
ubel-npm check --threshold critical
ubel-npm health --license-risk high
ubel-apt check --threshold=low curl

# Re-scan the SBOM of an earlier scan against today's advisories — no project, lockfile or package manager needed
ubel-npm health
ubel-resbom .ubel/reports/latest.sca.cdx.json --threshold high
```

---

*Ubel — Secure every dependency, before it reaches production.*