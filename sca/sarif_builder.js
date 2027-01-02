// sarif_builder.js — SARIF 2.1.0 generator (fixes SARIF1004)

import { ignoredReason, IGNORED_LICENSE } from "../canonical/marks.js";
import fs from "fs";
import path from "path";
import { isNotAffected, notAffectedJustification } from "./vex.js";
import crypto from "crypto";
import { TOOL_NAME, TOOL_VERSION } from "./info.js";
import { cvssMethodFromVector } from "./cvss_parser.js";

// GitHub code scanning truncates/rejects rule descriptions longer than this.
const GITHUB_DESCRIPTION_MAX = 1024;

// SARIF results should point at a file in the repository, not at an install directory. For each
// purl type: the lock files (they list every resolved package, direct and transitive) and the
// manifests (what a developer edits) a package can be traced back to. Lock files are preferred.
const PROJECT_FILES = {
  npm:      { locks: ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"],
              manifests: ["package.json"] },
  pypi:     { locks: ["poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock"],
              manifests: ["requirements.txt", "requirements-dev.txt", "requirements_dev.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"] },
  conda:    { locks: ["conda-lock.yml"], manifests: ["environment.yml", "environment.yaml"] },
  maven:    { locks: ["gradle.lockfile"], manifests: ["pom.xml", "build.gradle", "build.gradle.kts"] },
  golang:   { locks: [], manifests: ["go.mod", "go.sum"] },
  cargo:    { locks: ["Cargo.lock"], manifests: ["Cargo.toml"] },
  composer: { locks: ["composer.lock"], manifests: ["composer.json"] },
  gem:      { locks: ["Gemfile.lock"], manifests: ["Gemfile"] },
  nuget:    { locks: ["packages.lock.json"], manifests: ["packages.config"], manifestPattern: /\.(cs|fs|vb)proj$/i },
  pub:      { locks: ["pubspec.lock"], manifests: ["pubspec.yaml"] },
  swift:    { locks: ["Package.resolved"], manifests: ["Package.swift"] },
};

// Folders package managers install into: a path inside one belongs to the project that contains
// it (…/node_modules/a/node_modules/b → the folder holding the outer node_modules), never to the
// package's own package.json / composer.json.
const INSTALL_DIR_NAMES = new Set(["node_modules", "site-packages", "dist-packages", "vendor"]);

// CVSS score assumed for a rule whose advisory carries a severity label but no numeric score,
// so GitHub can still bucket it (it reads `security-severity`: >=9 critical, 7-8.9 high,
// 4-6.9 medium, <4 low).
const SECURITY_SEVERITY_BY_LABEL = { critical: 9.5, high: 8.0, medium: 5.5, moderate: 5.5, low: 2.0 };

/** The suppression of a finding on the ignore list. `reason` is undefined when the finding is not on it. */
const ignoreSuppression = (reason) => (reason === undefined ? [] : [{ kind: "external", status: "accepted", justification: `Ignored: ${reason || "no reason given"}` }]);

/**
 * Convert UBEL final JSON into a SARIF 2.1.0 document.
 */
export class SarifBuilder {
  constructor(finalJson) {
    this.data = finalJson || {};

    this.SARIF_VERSION = "2.1.0";

    this.SARIF_SCHEMA =
      "https://json.schemastore.org/sarif-2.1.0.json";

    this._purlLocationIndex = null;

    // The scan's actual projectRoot (engine.js sets runtime.cwd to it —
    // see the "projectRoot replaces all process.cwd() references" contract
    // in UbelEngineInstance). This process's own cwd is NOT reliable here:
    // callers such as the VS Code extension scan a workspace folder that
    // is almost never the extension host's cwd, so every file path and
    // base URI in the report must be resolved against this instead of a
    // bare process.cwd() call.
    this.projectRoot =
      (this.data.runtime && this.data.runtime.cwd) || process.cwd();
  }

  getFirstNWords(obj,words_count) {
    return (obj.description || "")
      .replace(/[^a-zA-Z0-9\s]/g, " ") // remove non-alphanumerics
      .trim()
      .split(/\s+/)
      .slice(0, words_count)
      .join(" ");
  }

  /**
   * Cut `text` to at most `max` characters INCLUDING the ellipsis (unlike _truncate(), which
   * appends a marker after `max`). Never leaves half of a surrogate pair at the cut.
   */
  _clip(text, max) {
    const s = String(text || "");
    if (s.length <= max) return s;
    let cut = s.slice(0, max - 1).trimEnd();
    if (/[\uD800-\uDBFF]$/.test(cut)) cut = cut.slice(0, -1);
    return `${cut}\u2026`;
  }

  /** CVSS version of a vulnerability: the recorded method, else the one its vector states. */
  _cvssMethod(v) {
    return v.cvss_method || cvssMethodFromVector(v.severity_vector) || null;
  }

  /**
   * GitHub's `security-severity`: a CVSS-style 0.0–10.0 score as a string. The advisory's own
   * score when it has one, otherwise a representative score for its severity label. null (omit
   * the property) when neither exists.
   */
  _securitySeverity(v) {
    const score = Number(v.severity_score);
    if (v.severity_score != null && v.severity_score !== "" && isFinite(score) && score >= 0 && score <= 10) {
      return score.toFixed(1);
    }
    if (v.is_infection) return SECURITY_SEVERITY_BY_LABEL.critical.toFixed(1);
    const byLabel = SECURITY_SEVERITY_BY_LABEL[String(v.severity || "").trim().toLowerCase()];
    return byLabel === undefined ? null : byLabel.toFixed(1);
  }

  /** One-line rule title: the advisory summary, else a title, else the description's first sentence. */
  _shortDescription(v, advisoryId) {
    const oneLine = (x) => String(x || "").replace(/\s+/g, " ").trim();
    const explicit = oneLine(v.summary) || oneLine(v.title);
    if (explicit) return explicit;
    const desc = oneLine(v.description);
    if (desc) {
      const m = desc.match(/^(.{20,}?[.!?])(?:\s|$)/);
      return m ? m[1] : desc;
    }
    return advisoryId;
  }

  /** Clamp giant advisory texts (reduced to 10k for safety) */
  _truncate(text, max = 10000) {
    const s = String(text || "");

    if (s.length <= max) {
      return s;
    }

    return `${s.slice(0, max)}\n\n[truncated]`;
  }

  /** Map UBEL severity -> SARIF level */
  _severityToLevel(sev, isInfection = false) {
    if (isInfection) {
      return "error";
    }

    const s = String(sev || "")
      .trim()
      .toLowerCase();

    if (s === "critical" || s === "high") {
      return "error";
    }

    if (s === "medium" || s === "moderate") {
      return "warning";
    }

    if (s === "low") {
      return "note";
    }

    return "none";
  }

  /** Normalize URI/path separators (no trailing slash for normal paths) */
  _normalizeUri(uri) {
    if (!uri) {
      return null;
    }

    return String(uri)
      .replace(/\\/g, "/")
      .replace(/\/+/g, "/")
      .replace(/\/$/, ""); // remove trailing slash for non‑base URIs
  }

  /** Convert filesystem path -> file:// URI (without trailing slash) */
  _toFileUri(p) {
    if (!p) {
      return undefined;
    }

    let normalized =
      this._normalizeUri(
        path.resolve(String(p))
      );

    if (!normalized.startsWith("/")) {
      normalized = `/${normalized}`;
    }

    return `file://${normalized}`;
  }

  /** True when `p` is `root` or lies inside it (path-segment aware, so /proj-x is not inside /proj). */
  _isInside(root, p) {
    const rel = path.relative(root, p);
    return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
  }

  _isFile(p) {
    try { return fs.statSync(p).isFile(); } catch { return false; }
  }

  _isDir(p) {
    try { return fs.statSync(p).isDirectory(); } catch { return false; }
  }

  /** First lock file (or manifest, when `wantLock` is false) of this purl type found directly in `dir`. */
  _projectFileIn(dir, type, wantLock) {
    const spec = PROJECT_FILES[type];
    if (!spec) return null;
    const cacheKey = `${dir}\0${type}\0${wantLock}`;
    if (!this._projectFileCache) this._projectFileCache = new Map();
    if (this._projectFileCache.has(cacheKey)) return this._projectFileCache.get(cacheKey);

    let hit = null;
    for (const name of (wantLock ? spec.locks : spec.manifests)) {
      const f = path.join(dir, name);
      if (this._isFile(f)) { hit = f; break; }
    }
    if (!hit && !wantLock && spec.manifestPattern) {
      try {
        const name = fs.readdirSync(dir).sort().find(e => spec.manifestPattern.test(e));
        if (name) hit = path.join(dir, name);
      } catch { /* unreadable dir */ }
    }
    this._projectFileCache.set(cacheKey, hit);
    return hit;
  }

  /**
   * The lock file or manifest a package (purl) traces back to, starting from one of its recorded
   * paths (an install directory, a project root, or already a file). Walks up from the project
   * that owns the path to the scan root and returns the nearest lock file, else the nearest
   * manifest. null when the path is outside the scan root, the ecosystem has no project files
   * (OS packages, CPEs, …), or none exists.
   */
  _projectFileFor(rawPath, purl) {
    const type = /^pkg:([^/@]+)\//.exec(String(purl || ""))?.[1];
    if (!type || !PROJECT_FILES[type] || rawPath == null || rawPath === "") return null;

    const root = path.resolve(this.projectRoot);
    const abs = path.resolve(root, String(rawPath));
    if (!this._isInside(root, abs)) return null;

    // A path inside an install folder belongs to the project holding that folder.
    const segs = path.relative(root, abs).split(path.sep).filter(Boolean);
    const cut = segs.findIndex(seg => INSTALL_DIR_NAMES.has(seg));
    let start;
    if (cut >= 0) start = path.join(root, ...segs.slice(0, cut));
    else if (this._isFile(abs)) return abs;           // already points at a file
    else start = this._isDir(abs) ? abs : path.dirname(abs);

    for (const wantLock of [true, false]) {
      for (let dir = start; ; dir = path.dirname(dir)) {
        const hit = this._projectFileIn(dir, type, wantLock);
        if (hit) return hit;
        if (dir === root || !this._isInside(root, path.dirname(dir)) || path.dirname(dir) === dir) break;
      }
    }
    return null;
  }

  /** Repo-relative, forward-slash URI for an absolute path inside the scan root. */
  _repoRelativeUri(absPath) {
    const rel = path.relative(path.resolve(this.projectRoot), absPath).split(path.sep).join("/");
    return rel || ".";
  }

  /** SARIF location pointing at line 1 of a repo-relative file. */
  _fileLocation(uri) {
    return {
      physicalLocation: {
        artifactLocation: { uri, uriBaseId: "%SRCROOT%" },
        region: { startLine: 1, startColumn: 1 },
      },
    };
  }

  /**
   * SARIF locations for a package: the manifest / lock file(s) that declare it, one per distinct
   * file however many install paths the package has. Falls back to a lock file or manifest at the
   * scan root, and finally to the root itself ("."), for packages that have none to point at.
   */
  _locationsForPackage(purl, rawPaths) {
    const uris = new Set();
    for (const raw of rawPaths) {
      const file = this._projectFileFor(raw, purl);
      if (file) uris.add(this._repoRelativeUri(file));
    }
    if (!uris.size) {
      const rootFile = this._projectFileFor(this.projectRoot, purl);
      uris.add(rootFile ? this._repoRelativeUri(rootFile) : ".");
    }
    return [...uris].map(uri => this._fileLocation(uri));
  }

  /** Inventory item by purl (built once). */
  _inventoryById() {
    if (!this._invById) {
      this._invById = new Map((this.data.inventory || []).map(i => [i.id, i]));
    }
    return this._invById;
  }

  /**
   * Build:
   * purl -> installed runtime paths
   */
  _buildPurlLocationIndex() {
    const index = new Map();

    const findings =
      this.data.findings_summary || {};

    for (const finding of Object.values(findings)) {
      const runtimePaths = [];

      // installed locations
      if (Array.isArray(finding.paths)) {
        for (const p of finding.paths) {
          if (
            p &&
            typeof p.text === "string"
          ) {
            const normalized =
              this._normalizeUri(p.text);

            if (normalized) {
              runtimePaths.push(
                normalized
              );
            }
          }
        }
      }

      if (!runtimePaths.length) {
        continue;
      }

      // derive purls from dependency chains
      const sequences =
        Array.isArray(
          finding.affected_dependency_sequences
        )
          ? finding.affected_dependency_sequences
          : [];

      for (const seq of sequences) {
        if (!Array.isArray(seq)) {
          continue;
        }

        // A dependency sequence is root -> … -> affected package: the installed paths
        // belong to the last purl only, not to every package on the way to it.
        for (const purl of seq.slice(-1)) {
          if (
            typeof purl !== "string"
          ) {
            continue;
          }

          if (!index.has(purl)) {
            index.set(
              purl,
              new Set()
            );
          }

          const set =
            index.get(purl);

          for (const runtimePath of runtimePaths) {
            set.add(runtimePath);
          }
        }
      }
    }

    return index;
  }

  /**
   * Build SARIF locations: the manifest / lock file(s) of the affected package (see
   * _locationsForPackage), not the install directories it was found in.
   */
  _buildLocations(v) {
    // lazy init
    if (!this._purlLocationIndex) {
      this._purlLocationIndex = this._buildPurlLocationIndex();
    }

    const affectedPurl = String(v.affected_package_id || "").trim();
    const rawPaths = [];
    const pathText = p => (p && typeof p === "object" ? p.text : p);

    // the package's own inventory paths (exact purl), then the findings-based index
    for (const p of (this._inventoryById().get(affectedPurl)?.paths || [])) rawPaths.push(pathText(p));
    for (const loc of (this._purlLocationIndex.get(affectedPurl) || [])) rawPaths.push(loc);
    // explicit paths / file on the vulnerability record
    if (Array.isArray(v.paths)) for (const p of v.paths) rawPaths.push(pathText(p));
    if (v.file) rawPaths.push(v.file);

    return this._locationsForPackage(affectedPurl, rawPaths.filter(p => typeof p === "string"));
  }

  /**
   * KEV / EPSS fields for one vulnerability (see enrichWithThreatIntel in
   * engine.js). null means "feed unavailable / not checked" and is kept
   * distinct from false / 0 so consumers don't read unknown as safe.
   */
  _threatIntel(v) {
    const num = x => (typeof x === "number" && isFinite(x) ? x : null);
    return {
      is_kev:          typeof v.is_kev === "boolean" ? v.is_kev : null,
      kev_added:       v.kev_added || null,
      kev_deadline:    v.kev_deadline || null,
      epss_score:      num(v.epss_score),
      epss_percentile: num(v.epss_percentile),
    };
  }

  /**
   * SARIF result.rank (0-100, higher = more urgent). A CISA KEV entry is
   * already exploited in the wild, so it ranks 100; otherwise the EPSS
   * probability (0-1) scaled to 0-100. Returns null (rank omitted, SARIF
   * default -1) when there is no exploit signal at all.
   */
  _rank(v) {
    const ti = this._threatIntel(v);
    if (ti.is_kev === true) return 100;
    if (ti.epss_score !== null) return Math.round(Math.min(Math.max(ti.epss_score, 0), 1) * 1000) / 10;
    return null;
  }

  /** Build help URI */
  _helpUri(v) {
    return v.url;
  }

  /**
   * Collect every unique CWE integer across all vulnerabilities.
   * Used by buildTaxonomies() and buildRules().
   */
  _collectAllCwes() {
    const all = new Set();
    for (const v of this.data.vulnerabilities || []) {
      for (const c of (Array.isArray(v.cwes) ? v.cwes : [])) {
        if (Number.isInteger(c)) all.add(c);
      }
    }
    return all;
  }

  /**
   * Build the CWE taxonomy toolComponent for runs[0].taxonomies.
   * Each unique CWE integer becomes a taxon with an id, name, and
   * a helpUri pointing to the MITRE CWE page.
   * Returns null when no CWEs are present (omit the field entirely).
   */
  buildTaxonomies() {
    const cwes = this._collectAllCwes();
    if (!cwes.size) return null;

    const taxa = [...cwes].sort((a, b) => a - b).map(n => ({
      id:      `CWE-${n}`,
      name:    `CWE-${n}`,
      helpUri: `https://cwe.mitre.org/data/definitions/${n}.html`,
    }));

    return [{
      name:           "CWE",
      version:        "4.16",
      releaseDateUtc: "2024-03-25",
      informationUri: "https://cwe.mitre.org",
      downloadUri:    "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
      isComprehensive: false,
      taxa,
    }];
  }

  /** Deduplicate SARIF rules */
  buildRules() {
    if (this._rules) return this._rules;

    // Pre-build a taxon index: cweInt -> taxon array index (within the taxa array)
    const allCwes     = [...this._collectAllCwes()].sort((a, b) => a - b);
    const taxonIndex  = new Map(allCwes.map((c, i) => [c, i]));

    const rulesMap = new Map();

    for (const v of this.data.vulnerabilities || []) {
      const ruleId = this._ruleId(v);

      if (rulesMap.has(ruleId)) {
        continue;
      }

      const advisoryId =
        String(v.id || "UBEL-UNKNOWN");

      const summary = this._shortDescription(v, advisoryId);

      const description = String(
        v.description ||
        v.summary ||
        "No description provided."
      );

      const fixes = Array.isArray(v.fixes)
        ? v.fixes
        : [];

      const remediation =
        v.remediation ||
        (
          fixes.length
            ? fixes.join("\n")
            : "No remediation guidance available."
        );

      // Build relationships[] pointing into the CWE taxonomy toolComponent.
      // Each relationship says: "this rule is caused by CWE-NNN".
      const ruleCwes = Array.isArray(v.cwes) ? v.cwes.filter(Number.isInteger) : [];
      const relationships = ruleCwes.map(c => ({
        target: {
          id:            `CWE-${c}`,
          index:         taxonIndex.get(c) ?? 0,
          toolComponent: { name: "CWE", index: 0 },
        },
        kinds: ["relevant"],
      }));

      const rule = {
        id: ruleId,

        name: advisoryId,

        shortDescription: {
          text: this._clip(summary, 300),
        },

        // GitHub rejects rule descriptions over 1024 characters, so fullDescription is clipped to
        // that. Anything cut off is not lost: it is appended to `help` below.
        fullDescription: {
          text: this._clip(description, GITHUB_DESCRIPTION_MAX),
        },

        help: {
          text: this._clip(
            description.length > GITHUB_DESCRIPTION_MAX
              ? `${remediation}\n\n${description}`
              : remediation,
            4000
          ),
        },

        defaultConfiguration: {
          level: this._severityToLevel(v.severity, !!v.is_infection),
        },

        helpUri: this._helpUri(v),

        properties: {
          advisory_id:
            advisoryId,

          severity:
            v.severity || "unknown",

          cvss_score:
            v.severity_score ?? null,

          cvss_vector:
            v.severity_vector || null,

          cvss_method:
            this._cvssMethod(v),

          cwes:
            ruleCwes,

          affected_package_id:
            v.affected_package_id || null,

          package:
            v.affected_dependency || null,

          package_version:
            v.affected_dependency_version || null,

          is_infection:
            !!v.is_infection,

          // Exploit intelligence: CISA KEV + FIRST EPSS (null = unknown).
          ...this._threatIntel(v),
        },
      };

      // Searchable tags (shown by GitHub code scanning and the SARIF viewer). "security" marks the
      // rule as a security alert; external/cwe/cwe-N is GitHub's convention for linking a CWE.
      {
        const tags = ["security"];
        for (const c of ruleCwes) tags.push(`external/cwe/cwe-${c}`);
        if (v.is_kev === true) tags.push("kev", "known-exploited");
        if (typeof v.epss_score === "number") tags.push("epss");
        rule.properties.tags = tags;
      }

      // GitHub's severity bucket (Critical/High/Medium/Low) comes from this property.
      {
        const securitySeverity = this._securitySeverity(v);
        if (securitySeverity !== null) rule.properties["security-severity"] = securitySeverity;
      }

      if (relationships.length) {
        rule.relationships = relationships;
      }

      // Attach reachability summary to the rule so scanners surface it
      // at the rule level (e.g. GitHub Advanced Security "reachability" tag).
      if (v.reachability) {
        rule.properties.reachability_level      = v.reachability.level || null;
        rule.properties.reachability_confidence = v.reachability.confidence || null;
        rule.properties.reachability_reachable  = v.reachability.reachable;
        rule.properties.reachability_tags       = v.reachability.tags || [];
      }

      // Attach compliance framework mapping (see compliance_mappings.js).
      if (v.compliance) {
        rule.properties.compliance_categories = v.compliance.categories || [];
        rule.properties.compliance_frameworks = v.compliance.frameworks || [];
      }

      // Indicators of Compromise — populated on OSV malicious-package
      // entries (e.g. MAL-*) only; omitted entirely otherwise.
      if (v.iocs) {
        rule.properties.iocs = v.iocs;
      }

      rulesMap.set(ruleId, rule);
    }

    this._rules = [...rulesMap.values()];
    return this._rules;
  }

  /** Build SARIF results */
  buildResults() {
    const results = [];

    const rules = this.buildRules();

    const ruleIndexMap = new Map();

    rules.forEach((r, idx) => {
      ruleIndexMap.set(r.id, idx);
    });

    for (const v of this.data.vulnerabilities || []) {
      const ruleId = this._ruleId(v);

      const isInfection =
        !!v.is_infection;

      // Confidently-unreachable findings are reported as suppressed (below) rather than
      // dropped to level "none" — see vex.js: never for infections or CISA KEV entries.
      const isUnreachable = isNotAffected(v);

      // "<advisory> in <package>@<version>: <summary>" — the raw advisory text alone
      // never says which package the result is about.
      const pkgLabel = v.package
        ? `${v.package}${v.package_version ? "@" + v.package_version : ""}`
        : String(v.affected_package_id || "").replace(/^pkg:[^/]+\//, "");
      const message =
        `${v.id || "Security issue"}${pkgLabel ? " in " + pkgLabel : ""}: ` +
        (v.summary || v.title || v.description || "Security issue detected.");

      const ti = this._threatIntel(v);
      const rank = this._rank(v);

      const result = {
        ruleId,

        ruleIndex:
          ruleIndexMap.get(ruleId),

        level: ti.is_kev === true && !isInfection
          ? "error"
          : this._severityToLevel(v.severity, isInfection),

        message: {
          text: this._truncate(
            message,
            2000
          ),
        },

        locations:
          this._buildLocations(v),

        ...(() => {
          const suppressions = [
            ...(isUnreachable ? [{
              kind: "external",
              status: "accepted",
              justification:
                `${notAffectedJustification(v)}: ${(v.reachability && v.reachability.rationale) || "not reachable"}`,
            }] : []),
            ...ignoreSuppression(ignoredReason(v)),
          ];
          return suppressions.length ? { suppressions } : {};
        })(),

        partialFingerprints: {
          vulnerabilityId:
            String(v.id || ""),

          affectedPurl:
            String(
              v.affected_package_id || ""
            ),

          primaryLocationLineHash:
            `${v.affected_package_id || ""}:${
              v.id || ""
            }`,
        },

        fingerprints: {
          // Deterministic, content-addressed ID: SHA-256( affected_package_id + ":" + vuln_id ).
          // Formatted as a UUID-shaped hex string with version nibble "8" (distinct from the
          // SHA-1 UUIDv5 used for rule IDs) so SARIF consumers deduplicate stably across re-runs.
          primary:
            this._sha256VulnId(
              `${v.affected_package_id || ""}:${
                v.id || ""
              }`
            ),
        },

        properties: {
          advisory_id:
            v.id || null,

          severity:
            v.severity || "unknown",

          score:
            v.severity_score ?? null,

          vector:
            v.severity_vector || null,

          cvss_method:
            this._cvssMethod(v),

          package:
            v.affected_dependency || null,

          package_version:
            v.affected_dependency_version || null,

          affected_package_id:
            v.affected_package_id || null,

          fixed_versions:
            Array.isArray(v.fixes)
              ? v.fixes
              : [],

          cwes:
            Array.isArray(v.cwes)
              ? v.cwes
              : [],

          published:
            v.published || null,

          modified:
            v.modified || null,

          exploitability:
            isInfection
              ? "active-infection"
              : "vulnerable",

          reachability: v.reachability
            ? {
                reachable:   v.reachability.reachable,
                level:       v.reachability.level,
                confidence:  v.reachability.confidence,
                rationale:   v.reachability.rationale,
                tags:        v.reachability.tags || [],
                signals:     v.reachability.signals || {},
              }
            : null,

          iocs: v.iocs || null,

          compliance: v.compliance || null,

          // Package-level upgrade plan and the version that fixes this
          // vulnerability (null when none does). See suggested_fixes.js.
          suggested_fix_version:
            this._suggestedFixFor(v)?.version ?? null,

          suggested_fixes:
            this._inventoryById().get(v.affected_package_id)?.suggested_fixes ?? null,

          // Exploit intelligence: CISA KEV + FIRST EPSS (null = unknown).
          ...ti,
          exploit_rank: rank,
        },
      };

      if (rank !== null) result.rank = rank;
      results.push(result);
    }

    return results;
  }

  /** Build tool metadata */
  buildTool() {
    const toolInfo =
      this.data.tool_info || {};

    const driver = {
      fullName: `${TOOL_NAME} v${TOOL_VERSION}`,

      name:
        toolInfo.name ||
        TOOL_NAME,

      version:
        toolInfo.version ||
        TOOL_VERSION,

      semanticVersion:
        toolInfo.version ||
        TOOL_VERSION,

      informationUri:
        "https://github.com/Arcane-Spark/UBEL",

      rules:
        this.buildRules(),
    };

    // Reference the CWE taxonomy toolComponent only when there are CWEs.
    if (this._collectAllCwes().size) {
      driver.supportedTaxonomies = [{ name: "CWE", index: 0 }];
    }

    return { driver };
  }

  /** Build invocation metadata */
  buildInvocations() {
    const runtime =
      this.data.runtime || {};

    const git =
      this.data.git_metadata || {};

    const stats =
      this.data.stats || {};

    const decision =
      this.data.decision || {};

    return [
      {
        executionSuccessful: true,

        properties: {
          runtime_environment:
            runtime.environment || "",

          runtime_version:
            runtime.version || "",

          platform:
            runtime.platform || "",

          architecture:
            runtime.arch || "",

          cwd:
            runtime.cwd || "",

          git_branch:
            git.branch || "",

          git_commit:
            git.latest_commit || "",

          git_url:
            git.url || "",

          inventory_size:
            stats.inventory_size || 0,

          total_vulnerabilities:
            stats.total_vulnerabilities || 0,

          total_infections:
            stats.total_infections || 0,

          license_osi_approved:
            (stats.license_stats || {}).osi_approved || 0,

          license_not_osi_approved:
            (stats.license_stats || {}).not_osi_approved || 0,

          license_unknown:
            (stats.license_stats || {}).unknown || 0,

          policy_allowed:
            decision.allowed !== undefined
              ? decision.allowed
              : null,

          policy_reason:
            decision.reason || "",
        },
      },
    ];
  }

  /** Convert advisory IDs into SARIF-friendly names */
  _toPascalCaseRuleName(input) {
    return String(input || "UnknownRule")
      .replace(/[^a-zA-Z0-9]+/g, " ")
      .split(" ")
      .filter(Boolean)
      .map(
        part =>
          part.charAt(0).toUpperCase() +
          part.slice(1).toLowerCase()
      )
      .join("");
  }

  /**
   * Build SARIF version control provenance
   * (prefer remote git URL over local file URI)
   */
  buildVersionControlProvenance() {
    const git =
      this.data.git_metadata || {};

    const repoUri =
      this._stripUrlCredentials(git.url) ||
      this._toFileUri(this.projectRoot);

    // Only what git actually reported: SARIF treats revisionId / branch as optional, and a
    // placeholder ("unknown", or an id derived from the URL) would be read as a real revision.
    const details = { repositoryUri: repoUri };

    if (git.latest_commit) {
      details.revisionId = git.latest_commit;
    }

    if (git.branch) {
      details.branch = git.branch;
    }

    details.mappedTo = { uriBaseId: "%SRCROOT%" };

    return [details];
  }

  /** Remove "user:token@" from a remote URL so credentials never reach a shared report. */
  _stripUrlCredentials(url) {
    if (!url || typeof url !== "string") {
      return "";
    }

    return url.trim().replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@\s]*@/i, "$1");
  }

  /**
   * Deterministic, content-addressed vuln ID.
   *
   * SHA-256( affected_package_id + ":" + vuln_id ) formatted as a
   * UUID-shaped hex string with version nibble "8" (distinct from the
   * SHA-1 UUIDv5 used for rule IDs) so SARIF consumers (GitHub, GitLab,
   * VS Code SARIF Viewer) deduplicate stably across re-runs.
   */
  _sha256VulnId(compositeKey) {
    const hash = crypto
      .createHash("sha256")
      .update(String(compositeKey))
      .digest("hex");

    return [
      hash.slice(0, 8),
      hash.slice(8, 12),
      `8${hash.slice(13, 16)}`,
      `${(
        (
          parseInt(
            hash.slice(16, 17),
            16
          ) & 0x3
        ) | 0x8
      ).toString(16)}${hash.slice(
        17,
        20
      )}`,
      hash.slice(20, 32),
    ].join("-");
  }

  /** Stable SARIF rule id: the advisory id itself (GHSA-…, CVE-…, RUSTSEC-…), readable in code-scanning UIs. */
  _ruleId(v) {
    return String(v?.id || v?.ghsa || v?.cve || "UBEL-UNKNOWN");
  }

  /** Build optional artifacts section (improves some consumers) */
  buildArtifacts(results = this.buildResults()) {
    const artifactUris = new Set();

    for (const result of results) {
      for (const loc of result.locations || []) {
        const uri = loc.physicalLocation?.artifactLocation?.uri;
        if (uri && uri !== ".") {
          artifactUris.add(uri);
        }
      }
    }

    return Array.from(artifactUris).map((uri) => ({
      location: {
        uri,
        uriBaseId: "%SRCROOT%",
      },
    }));
  }

  /**
   * Build the SARIF rules[] for secrets-in-source findings, deduplicated
   * by rule id (e.g. "aws-access-key-id"). Unlike vulnerability rules,
   * these ids are already stable human-readable slugs from the ruleset
   * itself, so no hashing is needed.
   */
  buildSecretsRules() {
    const secrets = this.data.secrets || {};
    const rulesMap = new Map();
    for (const f of secrets.findings || []) {
      if (rulesMap.has(f.id)) continue;
      rulesMap.set(f.id, {
        id: f.id,
        name: this._toPascalCaseRuleName(f.title),
        shortDescription: { text: f.title },
        fullDescription: { text: `${f.title} (${f.category || "Generic"}) detected in source.` },
        properties: {
          category: f.category || null,
          severity: f.severity || "unknown",
          compliance_categories: f.compliance?.categories || [],
          compliance_frameworks: f.compliance?.frameworks || [],
        },
        defaultConfiguration: {
          level: this._severityToLevel(f.severity),
        },
      });
    }
    return [...rulesMap.values()];
  }

  /** Build SARIF results[] for secrets-in-source findings. */
  buildSecretsResults() {
    const secrets = this.data.secrets || {};
    const rules = this.buildSecretsRules();
    const ruleIndexMap = new Map(rules.map((r, idx) => [r.id, idx]));

    return (secrets.findings || []).map(f => ({
      ruleId: f.id,
      ...(ignoredReason(f) === undefined ? {} : { suppressions: ignoreSuppression(ignoredReason(f)) }),
      ruleIndex: ruleIndexMap.get(f.id),
      level: this._severityToLevel(f.severity),
      message: {
        text: f.match_preview
          ? `${f.title} detected in ${f.file_path}:${f.line} (${f.match_preview})`
          : `${f.title} detected in ${f.file_path}:${f.line}`,
      },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: this._normalizeUri(f.file_path), uriBaseId: "%SRCROOT%" },
          region: {
            startLine:   f.line,
            startColumn: f.column_start || 1,
            endColumn:   f.column_end || undefined,
            snippet:     f.match_preview ? { text: f.match_preview } : undefined,
          },
        },
      }],
      partialFingerprints: {
        secretRuleId: f.id,
        primaryLocationLineHash: `${f.file_path}:${f.line}:${f.column_start || 0}:${f.id}`,
      },
      fingerprints: {
        primary: this._sha256VulnId(`secret:${f.file_path}:${f.line}:${f.column_start || 0}:${f.id}`),
      },
      properties: {
        category: f.category || null,
        severity: f.severity || "unknown",
        compliance: f.compliance || null,
      },
    }));
  }

  /**
   * Build a second SARIF run for secrets-in-source findings, kept
   * separate from the dependency-vulnerability run above (its own tool
   * driver + rule/result namespace) rather than mixed into it — SARIF
   * 2.1.0 natively supports multiple runs per log for exactly this case.
   * Returns null when secrets scanning was disabled or found nothing,
   * so `runs` stays a single-entry array in the common case.
   */
  buildSecretsRun() {
    const secrets = this.data.secrets;
    if (!secrets || secrets.enabled === false || !secrets.count) return null;

    // Pass projectRoot raw: pre-normalizing "/" (a docker scan's rebased root)
    // yields "", which _toFileUri treats as "no path" and returns undefined.
    let baseUri = this._toFileUri(this.projectRoot);
    if (!baseUri.endsWith("/")) baseUri += "/";

    return {
      tool: {
        driver: {
          name: "ubel-secrets-scanner",
          fullName: `${TOOL_NAME} Secrets Scanner`,
          informationUri: "https://github.com/Arcane-Spark/UBEL",
          rules: this.buildSecretsRules(),
        },
      },
      automationDetails: { id: "ubel-secrets" },
      originalUriBaseIds: { "%SRCROOT%": { uri: baseUri } },
      results: this.buildSecretsResults(),
      properties: {
        ...this._assetProps(),
        secrets_count: secrets.count,
        secrets_stats: secrets.stats || {},
      },
    };
  }

  /**
   * Whether a package's license classification (see license_checker.js)
   * warrants a SARIF finding. Low/medium-risk, OSI-approved licenses are
   * treated as compliant by default and produce no result — this run is
   * meant to surface what needs review, not to restate the whole inventory
   * (mirrors how the main run only reports vulnerabilities, not every
   * package). Anything high risk, or not confirmed OSI-approved (i.e.
   * `osi_approved` is `false` — a real but non-OSI/proprietary license — or
   * `null` — missing/unparseable license text), is flagged.
   */
  _isLicenseFlagged(info) {
    if (!info) return false;
    if (info.risk === "high") return true;
    if (info.osi_approved !== true) return true;
    return false;
  }

  /** Stable SARIF rule id for a license classification bucket. */
  _licenseRuleId(info) {
    const key = info.spdx || info.category || "unknown";
    return `license-${String(key).replace(/[^A-Za-z0-9.+-]+/g, "-")}`;
  }

  /**
   * Build SARIF locations for a license finding from an inventory item's
   * install paths, resolved to the manifest / lock file that declares it.
   * Separate from _buildLocations(v) above, which is keyed off findings_summary
   * (vulnerability-only) data — license findings need every flagged package's
   * own paths, not just vulnerable/infected ones.
   */
  _buildLicenseLocations(item) {
    const rawPaths = [];
    for (const p of (Array.isArray(item.paths) ? item.paths : [])) {
      rawPaths.push(p && typeof p === "object" ? p.text : p);
    }
    if (item.path) rawPaths.push(typeof item.path === "object" ? item.path.text : item.path);
    return this._locationsForPackage(String(item.id || ""), rawPaths.filter(p => typeof p === "string"));
  }

  /** Suggested fix entry ({version, count}) covering vulnerability `v`, if any. */
  _suggestedFixFor(v) {
    const sf = this._inventoryById().get(v.affected_package_id)?.suggested_fixes;
    if (!sf || !Array.isArray(sf.fixes)) return null;
    const hit = sf.fixes.find(f => (f.vulnerabilities || []).some(x => x.id === v.id));
    return hit ? { version: hit.version, count: hit.count } : null;
  }

  /**
   * Per-package suggested fixes for the run's `properties` bag (SARIF has no
   * inventory section). Only packages with something to report are included.
   */
  buildInventorySuggestedFixes() {
    return (this.data.inventory || [])
      .filter(i => i.suggested_fixes &&
        ((i.suggested_fixes.fixes || []).length || (i.suggested_fixes.unfixed || []).length))
      .map(i => ({
        id: i.id,
        name: i.name || null,
        version: i.version || null,
        suggested_fixes: i.suggested_fixes,
      }));
  }

  /**
   * Build the SARIF rules[] for license-compliance findings, one rule per
   * distinct flagged license classification (e.g. "license-GPL-3.0-only",
   * "license-none", "license-UNLICENSED"), deduplicated across packages
   * that share the same license.
   */
  buildLicenseRules() {
    const rulesMap = new Map();
    for (const item of this.data.inventory || []) {
      const info = item.license_info;
      if (!this._isLicenseFlagged(info)) continue;

      const ruleId = this._licenseRuleId(info);
      if (rulesMap.has(ruleId)) continue;

      const label = info.spdx || (info.category === "none" ? "No license declared" : info.category);
      const level = info.risk === "high" ? "error" : info.risk === "medium" ? "warning" : "note";

      rulesMap.set(ruleId, {
        id: ruleId,
        name: this._toPascalCaseRuleName(label),
        shortDescription: { text: `${label} (${info.category})` },
        fullDescription: { text: this._truncate(info.reason || "License requires manual compliance review.", 2000) },
        properties: {
          spdx: info.spdx,
          category: info.category,
          risk: info.risk,
          osi_approved: info.osi_approved,
        },
        defaultConfiguration: { level },
      });
    }
    return [...rulesMap.values()];
  }

  /** Build SARIF results[] for license-compliance findings. */
  buildLicenseResults() {
    const rules = this.buildLicenseRules();
    const ruleIndexMap = new Map(rules.map((r, idx) => [r.id, idx]));
    const results = [];

    for (const item of this.data.inventory || []) {
      const info = item.license_info;
      if (!this._isLicenseFlagged(info)) continue;

      const ruleId = this._licenseRuleId(info);
      const level = info.risk === "high" ? "error" : info.risk === "medium" ? "warning" : "note";
      const label = info.spdx || (info.category === "none" ? "no declared license" : info.category);

      results.push({
        ruleId,
        ...(IGNORED_LICENSE.has(item) ? { suppressions: ignoreSuppression(IGNORED_LICENSE.get(item)) } : {}),
        ruleIndex: ruleIndexMap.get(ruleId),
        level,
        message: {
          text: this._truncate(
            `${item.name || item.id}${item.version ? "@" + item.version : ""} — ${label}: ${info.reason || "requires manual compliance review"}`,
            2000
          ),
        },
        locations: this._buildLicenseLocations(item),
        partialFingerprints: {
          affectedPurl: String(item.id || ""),
          primaryLocationLineHash: `${item.id || ""}:${ruleId}`,
        },
        fingerprints: {
          primary: this._sha256VulnId(`license:${item.id || ""}:${ruleId}`),
        },
        properties: {
          package: item.name || null,
          package_version: item.version || null,
          affected_package_id: item.id || null,
          license_raw: item.license ?? null,
          license_spdx: info.spdx,
          license_identifiers: info.identifiers || [],
          license_category: info.category,
          license_risk: info.risk,
          osi_approved: info.osi_approved,
        },
      });
    }

    return results;
  }

  /**
   * Build a third SARIF run for license-compliance findings, kept separate
   * from both the vulnerability run and the secrets run above (its own
   * tool driver + rule/result namespace), following the same
   * multi-run pattern used for buildSecretsRun(). Returns null when no
   * package's license was flagged, so `runs` only grows when there's
   * something to report.
   */
  buildLicenseRun() {
    const results = this.buildLicenseResults();
    if (!results.length) return null;

    // Pass projectRoot raw: pre-normalizing "/" (a docker scan's rebased root)
    // yields "", which _toFileUri treats as "no path" and returns undefined.
    let baseUri = this._toFileUri(this.projectRoot);
    if (!baseUri.endsWith("/")) baseUri += "/";

    return {
      tool: {
        driver: {
          name: "ubel-license-compliance",
          fullName: `${TOOL_NAME} License Compliance`,
          informationUri: "https://github.com/Arcane-Spark/UBEL",
          rules: this.buildLicenseRules(),
        },
      },
      automationDetails: { id: "ubel-license" },
      originalUriBaseIds: { "%SRCROOT%": { uri: baseUri } },
      results,
      properties: {
        ...this._assetProps(),
        license_stats: (this.data.stats || {}).license_stats || {},
      },
    };
  }

  /** Asset identity of this scan, for each run's `properties` bag. */
  _assetProps() {
    const si = this.data.scan_info || {};
    return {
      report_id:  si.report_id  ?? null,
      asset_id:   si.asset_id   ?? null,
      asset_name: si.asset_name ?? null,
      asset_type: si.asset_type ?? null,
      machine_id:   si.machine_id   ?? null,
    };
  }

  /** Generate full SARIF document */
  generate() {
    // SARIF requires base URI to end with a slash.
    // projectRoot is passed raw: pre-normalizing "/" (a docker scan's rebased
    // root) yields "", which _toFileUri treats as "no path" and returns undefined.
    let baseUri = this._toFileUri(this.projectRoot);
    if (!baseUri.endsWith("/")) {
      baseUri += "/";
    }

    const taxonomies = this.buildTaxonomies();
    const results = this.buildResults();

    const run = {
      tool:
        this.buildTool(),

      automationDetails: {
        id: "ubel",
      },

      originalUriBaseIds: {
        "%SRCROOT%": {
          uri: baseUri,
        },
      },

      versionControlProvenance:
        this.buildVersionControlProvenance(),

      invocations:
        this.buildInvocations(),

      results,

      artifacts:
        this.buildArtifacts(results),

      properties: {
        ...this._assetProps(),

        generated_at:
          this.data.generated_at ||
          new Date()
            .toISOString()
            .replace(
              /\.\d+Z$/,
              "Z"
            ),

        scan_type:
          this.data.scan_info
            ?.type || "health",

        scan_scope:
          this.data.scan_info
            ?.scan_scope ||
          "repository",

        ecosystems:
          this.data.scan_info
            ?.ecosystems || [],

        inventory_suggested_fixes:
          this.buildInventorySuggestedFixes(),

        // Feed status of the KEV / EPSS enrichment for this scan.
        threat_intel:
          this.data.threat_intel || null,
      },
    };

    // Only include taxonomies when there are CWEs to report.
    if (taxonomies) {
      run.taxonomies = taxonomies;
    }

    const runs = [run];
    const secretsRun = this.buildSecretsRun();
    if (secretsRun) runs.push(secretsRun);
    const licenseRun = this.data.scan_info?.include_license_issues ? this.buildLicenseRun() : null;
    if (licenseRun) runs.push(licenseRun);

    return {
      $schema:
        this.SARIF_SCHEMA,

      version:
        this.SARIF_VERSION,

      runs,
    };
  }
}