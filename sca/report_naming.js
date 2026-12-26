// ─────────────────────────────────────────────────────────────────────────────
// Shared report-file naming for every UBEL scanner (SCA, firewall, licenses,
// secrets, SAST/malware, EASM url/domain/host/easm, cloud).
//
// One rule everywhere: a scan-type tag sits between the file name and its
// real extension —
//
//     <file_name>.<tag>.<extension>
//
// The tag identifies WHAT produced the file, so reports from different
// scanners never collide on disk and can be told apart without opening them:
//
//     sca                 .sca              (health scan of an asset: folder/host)
//     agent               .agent_sca        (ubel-agent)
//     editor extensions   .<editor>_sca     (vscode_sca, cursor_sca, vscodium_sca — the scan
//                                            of an editor's extensions directory)
//     docker health       .docker_sca       (ubel-docker health)
//     os health           .os_sca           (host OS scan on Windows / Linux; no SARIF)
//     firewall / os fw    .<engine>_firewall (check / install — npm_firewall, pip_firewall,
//                                             apt_firewall, …; docker check / install →
//                                             .docker_firewall)
//     licenses            .licenses
//     secrets             .secrets
//     sast                .sast             (malware scanner: .malware)
//     easm / domain / url / host   .easm  .domain  .url  .host
//     cloud               .cloud
//     vm / k8s            .vm  .k8s         (ubel-vm host / virtual-machine hardening, ubel-k8s Kubernetes)
//     runtime             .runtime          (ubel-runtime: the applications running on a machine)
//     ad / eid            .ad  .eid         (ubel-ad Active Directory domain, ubel-eid Microsoft Entra ID tenant)
//     repo                .repo             (ubel-repo: GitHub Actions workflows, git posture and GitHub settings of the repository; asset type codebase)
//
// Compound extensions keep their own suffix after the tag:
//     latest.sca.json   latest.sca.html   latest.sca.cdx.json   latest.sca.sarif.json
//
// History: every timestamped zip, from every scanner and every asset, is
// kept in one place — $HOME/.ubel/history/<asset_id>/ — no mode folder, the tag in the
// file name says what produced it. <mode> (used by latest_reports/ and asset_type) is
//
//     sca  firewall  os  licenses  secrets  sast  malware  repo  cloud  vm  k8s  runtime  ad  eid  easm  host  domain  url
//
// ("firewall" = check/install for npm/pnpm/bun/yarn/composer/pip/pipx/uv/conda/
// cargo; "os" = check/install for apt/dnf/yum). The "latest" copies stay
// per-asset under <asset folder>/.ubel/reports/.
//
// The newest zip of each tag is also kept, apart from the history, in
// $HOME/.ubel/latest_reports/<asset_id>/latest.<tag>.zip — one folder per asset,
// no mode folder, apart from the history. It is
// refreshed after every scan, so it always holds the most recent scan of that
// tag for the asset, and history/ holds nothing but timestamped zips.
//
// Every report file — latest.<tag>.*, the history zip, the latest_reports copy —
// is written with atomicWriteFile() below: temp file in the same folder, then an
// atomic rename, so a reader never sees a half-written report.
//
// Asset identity: every .ubel/ folder a scan writes into holds a
// ubel_asset.json ({ "asset_id": "<32 hex>", "asset_name": "<readable>",
// "created_at": "<iso>" }), created when a CLI starts (every ubel-* CLI creates it if it
// doesn't exist; `ubel-* init` does so explicitly and prints it) — see provisionAsset(). A new asset is named by what was
// scanned and its id is that name's UUID (see "Identity of new assets" below); an older id never changes. Zips are filed under the asset's
// id — history/<asset_id>/ — so assets sharing one history folder stay
// apart, and the id, name and type are written into each report's own metadata
// (and into the SBOM / SARIF output) so a zip that is moved or renamed still says
// where it came from. Every scanner gets one — SCA, SAST/malware, secrets,
// licenses, docker, cloud, EASM. The one exception is the OS firewall
// (apt/dnf/yum): it has no folder, so its asset id is the machine id in
// $HOME/.ubel/ubel_machine.json (see "Machine identity" below).
//
// Machine identity: every report of every scanner also carries machine_id
// — the id of the machine that produced it, read from $HOME/.ubel/ubel_machine.json
// ({ "machine_id": "<32 hex>", "created_at": "<iso>" }),
// created on first use. It is separate from the asset id: the asset says WHAT was
// scanned, the machine says WHERE the scan ran. File names never contain it.
//
// Run-time override: every CLI accepts `--asset-id <id>`. For that run it replaces
// the id from ubel_asset.json (nothing on disk is created or changed), so the
// report, SBOM, SARIF and the history zip all carry the id you passed.
//
// Asset type: the history mode the scan files under (see above) — sca, firewall,
// os, licenses, secrets, sast, malware, repo, cloud, vm, k8s, runtime, ad, eid, easm, host, domain, url.
//
// Where the tag is used:
//   • "latest" copies   .ubel/reports/latest.<tag>.<ext>
//   • timestamped zip   $HOME/.ubel/history/<asset_id>/<timestamp>.<tag>.zip
//   • latest zip        $HOME/.ubel/latest_reports/<asset_id>/latest.<tag>.zip
//   • entries in a zip  report.<tag>.<ext>  (always "report", never the
//                       timestamp or "latest")
// ─────────────────────────────────────────────────────────────────────────────

import fs from "fs";
import os from "os";
import path from "path";
import { isIP } from "net";
import { randomUUID, createHash } from "crypto";

const pad = (n) => String(n).padStart(2, "0");

/**
 * UTC timestamp used as the zip file name: YYYY_MM_DD__HH_MM_SS.
 * @param {Date} [now]
 */
export function reportTimestamp(now = new Date()) {
  return `${now.getUTCFullYear()}_${pad(now.getUTCMonth() + 1)}_${pad(now.getUTCDate())}`
       + `__${pad(now.getUTCHours())}_${pad(now.getUTCMinutes())}_${pad(now.getUTCSeconds())}`;
}

/**
 * Make a tag safe to embed in a file name: hyphens become underscores and
 * anything outside [A-Za-z0-9_] is dropped, so a tag can never introduce a
 * path separator or an extra ".".
 * @param {string} tag
 */
export function sanitizeReportTag(tag) {
  const clean = String(tag ?? "").replace(/-/g, "_").replace(/[^A-Za-z0-9_]/g, "");
  if (!clean) throw new Error("report tag must not be empty");
  return clean;
}

/**
 * <stem>.<tag>.<ext> — `ext` may be compound ("sarif.json", "cdx.json").
 * @param {string} stem  "latest", "report", or a timestamp
 * @param {string} tag   e.g. "sca", "npm_firewall", "cloud"
 * @param {string} ext   extension without the leading dot
 */
export function reportFileName(stem, tag, ext) {
  return `${stem}.${sanitizeReportTag(tag)}.${String(ext).replace(/^\./, "")}`;
}

/** Editors whose extensions directory can be scanned (the `kind` the VS Code extension detects). */
export const EDITOR_KINDS = Object.freeze(["vscode", "cursor", "vscodium"]);

/**
 * Report tag of an editor-extensions scan: "<editor>_sca". An unknown / missing editor
 * falls back to "vscode", like the engine's editor_kind default (so a tag can never
 * collide with os_sca / agent_sca / docker_sca).
 * @param {string} [editorKind]  "vscode" | "cursor" | "vscodium"
 */
export function editorScaTag(editorKind) {
  const kind = String(editorKind ?? "").toLowerCase();
  return `${EDITOR_KINDS.includes(kind) ? kind : "vscode"}_sca`;
}

/** Report tag of an agent scan (ubel-agent), whatever the host OS. */
export const AGENT_SCA_TAG = "agent_sca";

/** True for the report tags of editor-extension scans (vscode_sca, cursor_sca, vscodium_sca, …). */
export function isEditorScaTag(tag) {
  return typeof tag === "string" && EDITOR_KINDS.some((k) => tag === `${k}_sca`);
}

/** Suffix of the report tag of a `ubel-resbom` run: "<tag of the source SBOM's scan>_resbom". */
export const RESBOM_TAG_SUFFIX = "_resbom";

/** The tag of the scan a report tag derives from: "sca_resbom" → "sca"; any other tag is returned unchanged. */
export function baseScaTag(tag) {
  const t = String(tag ?? "");
  return t.endsWith(RESBOM_TAG_SUFFIX) ? t.slice(0, -RESBOM_TAG_SUFFIX.length) : t;
}

/**
 * Report tag of a `ubel-resbom` run over an SBOM produced by a scan tagged `sourceTag`
 * (sca → sca_resbom, npm_firewall → npm_firewall_resbom). Re-running over a resbom SBOM keeps
 * the tag as it is instead of growing it to "…_resbom_resbom".
 */
export function resbomReportTag(sourceTag) {
  return sanitizeReportTag(`${baseScaTag(sourceTag)}${RESBOM_TAG_SUFFIX}`);
}

/**
 * Does a scan with this report tag get a CycloneDX SBOM? Every SCA scan except ubel-license
 * ("licenses") and ubel-secrets ("secrets"). A `_resbom` tag follows the scan it derives from.
 */
export function scaWritesSbom(tag) {
  const base = baseScaTag(tag);
  return base !== "licenses" && base !== "secrets";
}

/**
 * Does a scan with this report tag get a SARIF report? The SCA health scan only: "sca",
 * "docker_sca" (ubel-docker health), "agent_sca", and the editor-extension scans
 * ("vscode_sca", "cursor_sca", "vscodium_sca"). Not the host OS scan ("os_sca"), the firewall
 * check / install runs, licenses or secrets. A `_resbom` tag follows the scan it derives from.
 */
export function scaWritesSarif(tag) {
  const base = baseScaTag(tag);
  return base === "sca" || base === "docker_sca" || base === AGENT_SCA_TAG || isEditorScaTag(base);
}

/**
 * Tag for a run of the SCA engine (sca/engine.js).
 *
 *   scan_scope "license"          → licenses
 *   scan_scope "secrets"          → secrets
 *   scan_scope "agent"            → agent_sca
 *   scan_scope "editor_extension" → <editor>_sca (vscode_sca, cursor_sca, vscodium_sca)
 *   scan_scope "container-image"  → docker_firewall (docker check / install)
 *                                   docker_sca      (docker health)
 *   check / install (firewall)    → <engine>_firewall   (npm_firewall, pip_firewall, apt_firewall, …)
 *   health with scan_os, host is Windows or Linux → os_sca   (no SARIF)
 *   anything else (health)        → sca
 *
 * A docker scan always runs the health pipeline (checkMode "health"); the CLI
 * mode it was invoked with arrives as `dockerMode`.
 *
 * @param {{checkMode: string, engine: string, scanScope?: string, dockerMode?: string}} p
 */
export function scaReportTag({ checkMode, engine, scanScope, dockerMode, scanOs, editorKind, platform = process.platform }) {
  if (scanScope === "license") return "licenses";
  if (scanScope === "secrets") return "secrets";
  // Agent scan (ubel-agent) → agent_sca, on every platform.
  if (scanScope === "agent") return AGENT_SCA_TAG;
  // Scan of an editor's extensions directory → <editor>_sca (vscode_sca, cursor_sca, vscodium_sca).
  if (scanScope === "editor_extension") return editorScaTag(editorKind);
  if (scanScope === "container-image") {
    return dockerMode === "check" || dockerMode === "install" ? "docker_firewall" : "docker_sca";
  }
  if (checkMode === "check" || checkMode === "install") {
    return sanitizeReportTag(`${engine || "unknown"}_firewall`);
  }
  // Host OS health scan (scan_os) on Windows or Linux → its own tag, and no SARIF (see engine.js).
  if (scanOs && (platform === "win32" || platform === "linux")) return "os_sca";
  return "sca";
}

/**
 * Mode folder under $HOME/.ubel/history for a run of the SCA engine.
 *
 *   scan_scope "license"                    → licenses
 *   scan_scope "secrets"                    → secrets
 *   check / install on apt/dnf/yum (linux)  → os
 *   check / install on every other engine   → firewall
 *   anything else (health)                  → sca
 *
 * @param {{checkMode: string, systemType: string, scanScope?: string}} p
 */
export function scaHistoryMode({ checkMode, systemType, scanScope }) {
  if (scanScope === "license") return "licenses";
  if (scanScope === "secrets") return "secrets";
  if (checkMode === "check" || checkMode === "install") {
    return systemType === "linux" ? "os" : "firewall";
  }
  return "sca";
}

/** $HOME/.ubel/history — one folder for every scanner's zips. */
export function historyRoot() {
  return path.join(os.homedir(), ".ubel", "history");
}

// ── Asset identity (ubel_asset.json) ─────────────────────────────────────

/** Name of the per-asset identity file inside a .ubel/ folder. */
export const ASSET_FILE_NAME = "ubel_asset.json";

/** Name of the machine identity file, $HOME/.ubel/ubel_machine.json. */
export const MACHINE_FILE_NAME = "ubel_machine.json";

// How an identity file is laid out on disk. Everything in memory uses asset_id / asset_name
// (readAsset, ensureAsset, setAssetId, …); the machine file stores the same values under
// machine_id, and the helpers below translate in both directions.
const ASSET_SPEC   = Object.freeze({ file: ASSET_FILE_NAME,   idKey: "asset_id",   nameKey: "asset_name" });
const MACHINE_SPEC = Object.freeze({ file: MACHINE_FILE_NAME, idKey: "machine_id", nameKey: null });

/** The identity spec of the machine tag — pass it to ensureAsset / readAsset / setAssetId. */
export const MACHINE_IDENTITY = MACHINE_SPEC;

const UUID_PART = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

const HEX32 = "[0-9a-f]{32}";

/**
 * An asset id is a UUID v4 without hyphens (32 hex characters). The hyphenated forms
 * written by older versions (<uuid> and <uuid>-<uuid>) are still accepted, so existing
 * ubel_asset.json files keep their id.
 */
const ASSET_ID_PART = `${HEX32}|${UUID_PART}(?:-${UUID_PART})?`;
const ASSET_ID_RE = new RegExp(`^(?:${ASSET_ID_PART})$`, "i");

/** Example id shown in help and error messages. */
export const ASSET_ID_EXAMPLE = "3f6c2a9e1b7d4c589a426e0d8b5f7a13";

/** A fresh asset id: a UUID v4 without hyphens (Python: uuid.uuid4().hex). */
export function generateAssetId() {
  return randomUUID().replace(/-/g, "");
}

/** $HOME/.ubel — holds the machine tag (and the OS firewall's reports). */
export function machineUbelDir() {
  return path.join(os.homedir(), ".ubel");
}

const EDITOR_DOT_DIRS = { ".vscode": "vscode", ".cursor": "cursor", ".vscode-oss": "vscodium" };

/**
 * URL of the `origin` remote of the git checkout that contains `dir`, read straight from the repository's config file
 * (no `git` process is started, so this works where git is not installed and keeps the scanners free of subprocesses).
 * Handles a plain .git directory and the `gitdir:` pointer file used by worktrees and submodules. null when not found.
 */
function readGitOriginUrl(dir) {
  for (let d = path.resolve(dir), guard = 0; guard < 64; guard++) {
    const dotGit = path.join(d, ".git");
    let st = null;
    try { st = fs.statSync(dotGit); } catch { st = null; }
    if (st) {
      let gitDir = dotGit;
      if (st.isFile()) {
        const m = fs.readFileSync(dotGit, "utf-8").match(/^gitdir:\s*(.+)$/m);
        if (!m) return null;
        gitDir = path.resolve(d, m[1].trim());
      }
      const configs = [path.join(gitDir, "config")];
      try { configs.push(path.join(path.resolve(gitDir, fs.readFileSync(path.join(gitDir, "commondir"), "utf-8").trim()), "config")); } catch { /* not a linked worktree */ }
      for (const cfg of configs) {
        let text;
        try { text = fs.readFileSync(cfg, "utf-8"); } catch { continue; }
        let inOrigin = false;
        for (const line of text.split(/\r?\n/)) {
          const sec = line.match(/^\s*\[(.+?)\]\s*$/);
          if (sec) { inOrigin = /^remote\s+"origin"$/i.test(sec[1]); continue; }
          const kv = inOrigin && line.match(/^\s*url\s*=\s*(.+?)\s*$/i);
          if (kv) return kv[1];
        }
      }
      return null;
    }
    const parent = path.dirname(d);
    if (parent === d) return null;
    d = parent;
  }
  return null;
}

/**
 * Readable name for an asset, used only when ubel_asset.json is first
 * written (or backfilled): the repository name from `origin` when the folder
 * is a git checkout (credentials in the URL are never read — only the last path
 * segment), else the folder's own name. The machine tag is named after the host.
 */
function deriveAssetName(ubelDir) {
  if (path.resolve(ubelDir) === path.resolve(machineUbelDir())) return os.hostname();
  const dir = path.dirname(path.resolve(ubelDir));
  // An editor's extensions directory (~/.vscode/extensions, ~/.cursor/extensions,
  // ~/.vscode-oss/extensions) is named after the editor, not "extensions".
  if (path.basename(dir) === "extensions") {
    const editor = EDITOR_DOT_DIRS[path.basename(path.dirname(dir))];
    if (editor) return `${editor}_extensions`;
  }
  try {
    const url = readGitOriginUrl(dir);
    const repo = url ? url.replace(/[\\/]+$/, "").split(/[\\/:]/).pop().replace(/\.git$/i, "") : "";
    if (repo) return repo.slice(0, 200);
  } catch { /* not a git checkout, or no origin */ }
  return path.basename(dir) || os.hostname();
}

// ── Identity of new assets ──────────────────────────────────────────────────
// A new asset is named after what was scanned, and its id is the UUID (v5) of that name. An asset file from before (any
// id that is not the UUID of its name, including one set by hand) is kept exactly as it is.

const UUID_NAMESPACE_URL = "6ba7b8119dad11d180b400c04fd430c8";

/** UUID v5 of `name`, without hyphens. */
export function assetIdFromName(name) {
  const h = createHash("sha1").update(Buffer.from(UUID_NAMESPACE_URL, "hex")).update(String(name), "utf8").digest().subarray(0, 16);
  h[6] = (h[6] & 0x0f) | 0x50;
  h[8] = (h[8] & 0x3f) | 0x80;
  return h.toString("hex");
}

// The branch of a detached CI checkout, as GitLab CI or GitHub Actions names it. A tag build has no branch.
function ciBranch(env = process.env) {
  return env.CI_COMMIT_BRANCH
    || env.CI_MERGE_REQUEST_SOURCE_BRANCH_NAME
    || (!env.CI_COMMIT_TAG && env.CI_COMMIT_REF_NAME)
    || env.GITHUB_HEAD_REF                                        // pull requests
    || (env.GITHUB_REF_TYPE !== "tag" && env.GITHUB_REF_NAME)     // pushes
    || null;
}

function readGitBranch(dir) {
  for (let d = path.resolve(dir), guard = 0; guard < 64; guard++) {
    const dotGit = path.join(d, ".git");
    try {
      let gitDir = dotGit;
      if (fs.statSync(dotGit).isFile()) gitDir = path.resolve(d, fs.readFileSync(dotGit, "utf-8").match(/^gitdir:\s*(.+)$/m)[1].trim());
      const head = fs.readFileSync(path.join(gitDir, "HEAD"), "utf-8").match(/^ref:\s*refs\/heads\/(.+?)\s*$/m);
      return head ? head[1] : ciBranch();
    } catch { /* no usable .git here */ }
    const parent = path.dirname(d);
    if (parent === d) break;
    d = parent;
  }
  return null;
}

/** `<git origin url>#<branch>` of a folder, else the folder's name. Credentials in the url are dropped. */
export function folderAssetName(dir) {
  const full = path.resolve(dir);
  if (path.basename(full) === "extensions") {
    const editor = EDITOR_DOT_DIRS[path.basename(path.dirname(full))];
    if (editor) return `${editor}_extensions`;
  }
  try {
    const url = (readGitOriginUrl(full) || "").replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/]*@/i, "$1").replace(/\/+$/, "").replace(/\.git$/i, "");
    if (url) {
      const branch = readGitBranch(full);
      return branch ? `${url}#${branch}` : url;
    }
  } catch { /* not a git checkout, or no origin */ }
  return path.basename(full) || os.hostname();
}

const SECOND_LEVEL = new Set(["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "gouv", "mil", "nat"]);

// The root domain (or the IP / CIDR) of one EASM target: a domain, url, host or host:port.
function rootTarget(target) {
  let h = String(target).trim().toLowerCase();
  if (isIP(h) || /^[0-9a-f.:]+\/\d+$/.test(h)) return h;
  try { h = new URL(h.includes("://") ? h : `http://${h}`).hostname; } catch { /* keep as given */ }
  h = h.replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (isIP(h)) return h;
  const parts = h.split(".");
  // two-level suffixes such as co.uk, com.tn or or.jp
  const n = parts.length > 2 && parts.at(-1).length === 2 && SECOND_LEVEL.has(parts.at(-2)) ? 3 : 2;
  return parts.slice(-n).join(".");
}

/** The asset name of a list of targets: their root domains / IPs, sorted. null when there is none. */
export const targetsSubject = (targets) => [...new Set((targets || []).map(rootTarget).filter(Boolean))].sort().join(", ") || null;

const isDerivedAsset = (a) => typeof a.asset_name === "string" && a.asset_id === assetIdFromName(a.asset_name);

/** True when the folder has an asset that was not named by the rules above: it is kept. */
function hasOldAsset(ubelDir) {
  const a = readAssetFile(path.join(ubelDir, ASSET_FILE_NAME));
  return !!a && !isDerivedAsset(a);
}

function readAssetFile(file, spec = ASSET_SPEC) {
  try {
    const j = JSON.parse(fs.readFileSync(file, "utf-8"));
    const id = j && typeof j === "object" ? j[spec.idKey] : undefined;
    if (typeof id !== "string" || !ASSET_ID_RE.test(id)) return null;
    if (spec === ASSET_SPEC) return { ...j, asset_id: id.toLowerCase() };
    // machine file: machine_id → asset_id (in memory only)
    const { [spec.idKey]: _id, [spec.nameKey]: name, ...rest } = j;
    return { ...rest, asset_id: id.toLowerCase(), ...(typeof name === "string" ? { asset_name: name } : {}) };
  } catch {
    return null; // missing, unreadable, or not valid JSON
  }
}

/** Object as stored on disk: asset_id becomes machine_id for the machine file. */
function toFileShape(obj, spec) {
  if (spec === ASSET_SPEC) return obj;
  // The machine file holds an id only — no name.
  const { asset_id, asset_name, created_at, ...rest } = obj;
  return { [spec.idKey]: asset_id, created_at, ...rest };
}

const serialize = (obj, spec) => JSON.stringify(toFileShape(obj, spec), null, 2) + "\n";

/**
 * Write `content` to `filePath` so that a reader (another process, a CI step, a
 * dashboard watching latest.<tag>.html) only ever sees the complete old file or
 * the complete new one — never a half-written file:
 *
 *   1. write everything to a temp file in the SAME folder (same filesystem, so
 *      the rename below is atomic),
 *   2. rename it over `filePath` in one step.
 *
 * The temp name carries the pid and a random suffix, so two scans writing the
 * same target at once never share (and corrupt) one temp file — the last rename
 * wins, and each outcome is still a complete file. If the write or the rename
 * fails, the temp file is removed, `filePath` is left exactly as it was, and
 * the error is rethrown (a report that could not be saved must not look saved).
 *
 * Used for every report UBEL writes: latest.<tag>.* files, history zips, and
 * the latest_reports/ copy.
 *
 * @param {string} filePath
 * @param {string|Buffer|Uint8Array} content
 */
export function atomicWriteFile(filePath, content) {
  const tmp = `${filePath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, content);
    fs.renameSync(tmp, filePath);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* temp file never created, or already gone */ }
    throw e;
  }
}

const writeAtomic = atomicWriteFile;

/**
 * Return { asset_id, asset_name } from <ubelDir>/ubel_asset.json,
 * creating the folder and the file (fresh UUID + derived name) if they don't
 * exist yet.
 *
 *   • An existing valid id is never changed.
 *   • An existing asset_name (including one edited by hand) is never changed;
 *     a file that has an id but no name gets one added.
 *   • A file that holds no valid UUID (corrupt, hand-edited wrongly) is replaced.
 *
 * Safe against two scans starting in the same folder at once: the file is
 * created exclusively, and the loser of the race reads the winner's id.
 *
 * Never throws — a scan must not fail because this file can't be written
 * (read-only folder, …). On failure it warns on stderr and returns null; the
 * history zip then lands directly in history/ without an asset folder.
 *
 * @param {string} ubelDir  the .ubel folder (not the folder root)
 * @param {typeof ASSET_SPEC} [spec]  ASSET_SPEC (ubel_asset.json, default) or MACHINE_IDENTITY (ubel_machine.json)
 * @returns {{asset_id: string, asset_name: string}|null}
 */
export function ensureAsset(ubelDir, spec = ASSET_SPEC) {
  const file = path.join(ubelDir, spec.file);
  const pick = (j) => ({ asset_id: j.asset_id, asset_name: j.asset_name });
  try {
    let existing = readAssetFile(file, spec);
    if (existing) {
      if (spec === MACHINE_SPEC) return pick(existing); // machine file: id only, no name to backfill
      // a new-style asset follows its folder: another branch is another asset
      if (isDerivedAsset(existing)) {
        const name = folderAssetName(path.dirname(path.resolve(ubelDir)));
        if (name === existing.asset_name) return pick(existing);
        existing = { ...existing, asset_id: assetIdFromName(name), asset_name: name };
        writeAtomic(file, serialize(existing, spec));
        return pick(existing);
      }
      if (typeof existing.asset_name === "string" && existing.asset_name.trim()) return pick(existing);
      existing.asset_name = deriveAssetName(ubelDir); // backfill: id untouched
      writeAtomic(file, serialize(existing, spec));
      return pick(existing);
    }

    fs.mkdirSync(ubelDir, { recursive: true });
    const name  = spec === MACHINE_SPEC ? os.hostname() : folderAssetName(path.dirname(path.resolve(ubelDir)));
    const fresh = {
      asset_id:   spec === MACHINE_SPEC ? generateAssetId() : assetIdFromName(name),
      asset_name: name,
      created_at:   new Date().toISOString(),
    };
    // First machine file on a machine that already has a machine tag in the old place
    // ($HOME/.ubel/ubel_asset.json, used by earlier versions): carry its id over, so the
    // OS scan history filed under os/<id>/ stays with the same machine.
    if (spec === MACHINE_SPEC) {
      // A name-based file there is just a scan of $HOME, not a machine tag: two machines would share its id.
      const legacy = readAssetFile(path.join(ubelDir, ASSET_FILE_NAME));
      if (legacy && !isDerivedAsset(legacy)) {
        fresh.asset_id = legacy.asset_id;
        if (legacy.created_at) fresh.created_at = legacy.created_at;
      }
    }
    const body = serialize(fresh, spec);

    try {
      fs.writeFileSync(file, body, { flag: "wx" });
      return pick(fresh);
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
    }

    // Lost a race, or the file exists but held no valid id.
    const winner = readAssetFile(file, spec);
    if (winner && typeof winner.asset_name === "string" && winner.asset_name.trim()) return pick(winner);
    if (winner) return ensureAsset(ubelDir, spec); // id present, name still missing → backfill path
    writeAtomic(file, body);
    return pick(fresh);
  } catch (e) {
    console.warn(`[ubel] could not write ${file}: ${e.message}` + (spec === MACHINE_SPEC
      ? " — reports will not carry a machine id"
      : " — history zip will not be filed under an asset id"));
    return null;
  }
}

/** True when `id` is a well-formed asset id (32 hex; legacy hyphenated forms also accepted). */
export function isValidAssetId(id) {
  return typeof id === "string" && ASSET_ID_RE.test(id.trim());
}

/**
 * Make sure <ubelDir>/ubel_asset.json exists — the "create one if not exists" step every
 * ubel-* CLI runs at startup, and what `init` runs and reports. ensureAsset() does the
 * work (existing id never changed); this adds whether the file was just created and
 * honours --asset-id.
 *
 *   • --asset-id given (setRuntimeAssetId) → nothing is created or changed on disk;
 *     returns { asset_id: <that id>, runtime: true, created: false }.
 *   • otherwise → { asset_id, asset_name, created, runtime: false }, `created` true only
 *     when this call minted the id.
 *   • null when the file could not be written (read-only folder, …) — ensureAsset()
 *     already warned; the caller carries on, like a scan always has.
 *
 * @param {string} ubelDir  the .ubel folder (not the folder root)
 * @param {{machineTag?: boolean}} [opts]  machineTag: use the machine id file ($HOME/.ubel/ubel_machine.json)
 * @returns {{asset_id: string, asset_name: string|null, created: boolean, runtime: boolean, file: string}|null}
 */
export function provisionAsset(ubelDir, { machineTag = false } = {}) {
  // machineTag: the asset IS this machine (ubel-apt / ubel-dnf / ubel-yum) — its id lives in
  // $HOME/.ubel/ubel_machine.json instead of <ubelDir>/ubel_asset.json.
  const spec = machineTag ? MACHINE_SPEC : ASSET_SPEC;
  const dir  = machineTag ? machineUbelDir() : ubelDir;
  const file = path.join(dir, spec.file);
  if (runtimeAssetId) {
    return { asset_id: runtimeAssetId, asset_name: null, created: false, runtime: true, file };
  }
  const existed = readAssetFile(file, spec) !== null;
  const asset = ensureAsset(dir, spec);
  return asset ? { ...asset, created: !existed, runtime: false, file } : null;
}

/**
 * One-line, stderr-only notice for a freshly created asset id, so a CLI whose stdout
 * is machine-read (JSON) is never polluted. Silent when the id already existed, was
 * given with --asset-id, or could not be written.
 *
 * @param {ReturnType<typeof provisionAsset>} asset
 * @param {string} ubelDir
 */
export function announceNewAsset(asset, ubelDir) {
  if (!asset || !asset.created) return;
  const file = asset.file || path.join(ubelDir, ASSET_FILE_NAME);
  const what = path.basename(file) === MACHINE_FILE_NAME ? "machine id" : "asset id";
  console.error(`[+] New ${what} created: ${asset.asset_id}${what === "asset id" ? `  (${asset.asset_name})` : ""}  → ${file}`);
}

/**
 * provisionAsset() + announceNewAsset() for a scan folder: creates
 * <workingDir>/.ubel/ubel_asset.json if it doesn't exist (the cwd when `workingDir` is
 * omitted). The one call the non-SCA CLIs (ubel-sast / -mal / -chunk, ubel-cloud, the EASM
 * binaries) make at startup, with the same working directory they later report into.
 *
 * @param {string} [workingDir]
 * @returns {ReturnType<typeof provisionAsset>}
 */
export function provisionAssetAt(workingDir) {
  const ubelDir = path.join(path.resolve(workingDir || process.cwd()), ".ubel");
  const asset   = provisionAsset(ubelDir);
  announceNewAsset(asset, ubelDir);
  return asset;
}

/**
 * Read-only lookup of <ubelDir>/ubel_asset.json. Unlike ensureAsset() this
 * never creates or repairs anything — it is what `set-asset-id` and the history
 * lookups use, where minting an id as a side effect would be wrong.
 *
 * @param {string} ubelDir  the .ubel folder (not the folder root)
 * @returns {{asset_id: string, asset_name?: string, created_at?: string}|null}
 *          null when the file is missing, unreadable, or holds no valid UUID
 */
export function readAsset(ubelDir, spec = ASSET_SPEC) {
  return readAssetFile(path.join(ubelDir, spec.file), spec);
}

/**
 * Tags of the zips in $HOME/.ubel/history/<asset_id>/ — i.e. what earlier scans on this
 * machine filed for an asset id. Used to tell the user whether an id they are linking a
 * folder to is one UBEL has seen here. (Zips filed by earlier versions under
 * history/<mode>/<asset_id>/ are counted too.)
 *
 * @param {string} assetId
 * @returns {{mode: string, zips: number}[]}  `mode` is the zip's file tag (sca, cursor_sca, npm_firewall, …)
 */
export function historyForAsset(assetId) {
  const id = String(assetId).toLowerCase();
  const counts = new Map();
  const count = (dir) => {
    let files = [];
    try { files = fs.readdirSync(dir); } catch { return; }
    for (const f of files) {
      if (!f.endsWith(".zip")) continue;
      const tag = f.split(".")[1] || "zip";           // <timestamp>.<tag>.zip
      counts.set(tag, (counts.get(tag) || 0) + 1);
    }
  };
  count(path.join(historyRoot(), id));
  let legacy = [];
  try { legacy = fs.readdirSync(historyRoot(), { withFileTypes: true }); } catch { /* no history yet */ }
  for (const m of legacy) if (m.isDirectory() && m.name !== id) count(path.join(historyRoot(), m.name, id));
  return [...counts].map(([mode, zips]) => ({ mode, zips }));
}

/**
 * Point <ubelDir>/ubel_asset.json at an existing asset id — the way to
 * reconnect a folder to an asset it was previously scanned as (a fresh clone,
 * a deleted .ubel/, a second checkout of the same repo), so new scans file
 * their history zips next to the old ones instead of starting a new asset.
 *
 *   • Only the id is replaced. created_at, asset_name and any other field
 *     already in the file are kept; `name`, when given, replaces asset_name.
 *   • A missing, corrupt, or id-less file is (re)created with the id, `name`
 *     (else a derived name) and a fresh created_at.
 *   • Unlike ensureAsset() this THROWS on failure: the user asked for the
 *     change explicitly, so a silent no-op would be wrong.
 *
 * @param {string} ubelDir
 * @param {string} assetId  32 hex (case-insensitive; stored lowercase)
 * @param {{name?: string}} [opts]
 * @returns {{asset_id: string, asset_name: string, previous_id: string|null, changed: boolean}}
 */
export function setAssetId(ubelDir, assetId, opts = {}, spec = ASSET_SPEC) {
  if (!isValidAssetId(assetId)) {
    throw new Error(`not a valid asset id (expected 32 hex characters, like ${ASSET_ID_EXAMPLE}): ${assetId}`);
  }
  const id = assetId.trim().toLowerCase();
  const file = path.join(ubelDir, spec.file);
  const existing = readAssetFile(file, spec);
  const name = typeof opts.name === "string" && opts.name.trim()
    ? opts.name.trim().slice(0, 200)
    : (typeof existing?.asset_name === "string" && existing.asset_name.trim()
        ? existing.asset_name
        : deriveAssetName(ubelDir));

  const next = {
    ...(existing || {}),
    asset_id:   id,
    asset_name: name,
    created_at:   existing?.created_at || new Date().toISOString(),
  };
  fs.mkdirSync(ubelDir, { recursive: true });
  writeAtomic(file, serialize(next, spec));
  return {
    asset_id:  id,
    asset_name: name,
    previous_id: existing ? existing.asset_id : null,
    changed:     !existing || existing.asset_id !== id,
  };
}

// ── Run-time asset id (--asset-id) ───────────────────────────────────────────

let runtimeAssetId = null;

/**
 * Use `id` as the asset id for every scan in this process, instead of the one in
 * ubel_asset.json. Set by the `--asset-id <id>` flag (see asset_cli.js). Nothing
 * on disk is created or changed. Pass null to clear it.
 *
 * @param {string|null} id  32 hex; THROWS when it is not a valid asset id
 */
export function setRuntimeAssetId(id) {
  if (id == null) { runtimeAssetId = null; return; }
  if (!isValidAssetId(id)) {
    throw new Error(`not a valid asset id (expected 32 hex characters, like ${ASSET_ID_EXAMPLE}): ${id}`);
  }
  runtimeAssetId = id.trim().toLowerCase();
}

/** The id set by --asset-id for this run, or null. */
export function getRuntimeAssetId() {
  return runtimeAssetId;
}

// ── Report id ───────────────────────────────────────────────────────────────
// Every report (JSON, HTML, SBOM, SARIF — they share it) carries one id:
//
//   UBEL-<tag>-<asset_id>-<report_uuid>
//
//   <tag>          the report's file tag (sca, npm_firewall, licenses, secrets, sast,
//                  malware, repo, cloud, vm, k8s, runtime, ad, eid, url, domain, host, easm) — see reportFileName()
//   <asset_id>     the scan's asset id, embedded whole (32 hex, no hyphens); 32 zeros
//                  when the scan has no asset id
//   <report_uuid>  a fresh random UUID v4 without hyphens (32 hex), unique to this report
//
// Generated once per scan, where the asset is resolved, and then carried through.

export const REPORT_ID_PREFIX = "UBEL";
export const NIL_ASSET_ID = "0".repeat(32);

/**
 * A fresh report id: UBEL-<tag>-<asset_id>-<report_uuid>, the asset id embedded whole.
 * @param {string} tag      the report's file tag (hyphens become "_", like in file names)
 * @param {string|null} assetId  the scan's asset id, or null when the scan has no asset
 */
export function generateReportId(tag, assetId) {
  const key = openKey(tag, assetId);
  const open = openIds.get(key);
  const id = open?.reserved ? open.id : newReportId(tag, assetId);
  openIds.set(key, { id, reserved: false });
  return id;
}

// The id of the report being written, per tag and asset: the console integration can need it before the scanner makes it.
const openIds = new Map();   // `${tag}.${asset}` → { id, reserved }
const assetPart = (assetId) => (assetId ? String(assetId).trim().toLowerCase() : NIL_ASSET_ID);
const openKey = (tag, assetId) => `${sanitizeReportTag(tag)}.${assetPart(assetId)}`;
const newReportId = (tag, assetId) => `${REPORT_ID_PREFIX}-${sanitizeReportTag(tag)}-${assetPart(assetId)}-${randomUUID().replace(/-/g, "")}`;

/** The id of the report of `tag` and `assetId` being written; reserves one for generateReportId() when there is none yet. */
export function openReportId(tag, assetId) {
  const key = openKey(tag, assetId);
  if (!openIds.has(key)) openIds.set(key, { id: newReportId(tag, assetId), reserved: true });
  return openIds.get(key).id;
}

/** Forgets the id of a report that is done, so the next scan gets a new one. */
export function closeReportId(reportId) {
  for (const [key, open] of openIds) if (open.id === reportId) openIds.delete(key);
}

const REPORT_ID_PARTS_RE = new RegExp(
  `^${REPORT_ID_PREFIX}-([A-Za-z0-9_]+)-(${ASSET_ID_PART})-(${HEX32})$`, "i");

/** True when `id` is a well-formed report id. */
export function isValidReportId(id) {
  return typeof id === "string" && REPORT_ID_PARTS_RE.test(id);
}

/**
 * Split a report id into its parts, or null when it is not one.
 * @returns {{tag: string, asset_id: string, uuid: string}|null}
 */
export function parseReportId(id) {
  if (typeof id !== "string") return null;
  const m = id.match(REPORT_ID_PARTS_RE);
  if (!m) return null;
  return { tag: m[1], asset_id: m[2].toLowerCase(), uuid: m[3].toLowerCase() };
}

/** The only values `asset_type` can take. */
export const ASSET_TYPES = Object.freeze(["codebase", "cloud", "easm", "machine", "agent", "editor", "docker", "mobile", "vm", "k8s", "runtime", "ad", "eid"]);

// scan_scope values that are about a machine rather than a repository.
const MACHINE_SCOPES = new Set(["developer_platform", "cli_tool", "linux_machine"]);

// scan_os on these scopes adds the OS packages to a scan of something else: a project, or an image.
const NOT_OS_SCOPES = new Set(["container-image", "agent", "cicd"]);

/** True for a health scan of this machine's OS packages: a new asset is then the machine. */
export function isOsScan({ checkMode, scanOs, scanScope }) {
  return checkMode === "health" && !!scanOs && !NOT_OS_SCOPES.has(scanScope);
}

/** True for the SCA scans whose new asset is the machine: platform, editor extensions, OS packages. */
export function isMachineScaScan(scan) {
  return scan.scanScope === "developer_platform" || scan.scanScope === "editor_extension" || isOsScan(scan);
}

/**
 * Asset type of a scan — one of ASSET_TYPES:
 *
 *   scan_scope "agent"                                  → agent
 *   scan_scope "editor_extension"                       → editor
 *   scan_scope "container-image" (ubel-docker)          → docker
 *   scan_scope developer_platform / cli_tool /
 *              linux_machine, or mode "os"              → machine
 *   mode cloud                                          → cloud
 *   mode vm (ubel-vm)                                   → vm
 *   mode k8s (ubel-k8s)                                 → k8s
 *   mode runtime (ubel-runtime)                         → runtime
 *   mode ad (ubel-ad)                                   → ad
 *   mode eid (ubel-eid)                                 → eid
 *   mode mobile (ubel-mobile)                           → mobile
 *   mode easm (and the EASM modes host / domain / url)  → easm
 *   everything else: modes sca, firewall, sast, malware, repo (ubel-repo)
 *   (and licenses, secrets, scope cicd)                 → codebase
 *
 * The scope wins over the mode, so `ubel-agent` (history mode "sca") is an agent
 * and `ubel-platform` is a machine.
 *
 * @param {string} mode         history mode (see historyZipPath)
 * @param {string} [scanScope]  scan_scope of an SCA run, when there is one
 * @returns {"codebase"|"cloud"|"easm"|"machine"|"agent"|"editor"|"docker"|"mobile"|"vm"|"k8s"|"runtime"|"ad"|"eid"}
 */
export function assetTypeFor(mode, scanScope) {
  if (scanScope === "agent") return "agent";
  if (scanScope === "editor_extension") return "editor";
  if (scanScope === "container-image") return "docker";
  if (MACHINE_SCOPES.has(scanScope)) return "machine";
  switch (sanitizeReportTag(mode)) {
    case "os":                                      return "machine";
    case "cloud":                                   return "cloud";
    case "vm":                                      return "vm";
    case "k8s":                                     return "k8s";
    case "runtime":                                 return "runtime";
    case "ad":                                      return "ad";
    case "eid":                                     return "eid";
    case "mobile":                                  return "mobile";
    case "easm": case "host": case "domain": case "url": return "easm";
    default:                                        return "codebase";
  }
}

/**
 * Machine identity — the id of the machine a scan runs on, read from
 * $HOME/.ubel/ubel_machine.json and created on first use (an id in the pre-ubel_machine.json
 * machine tag, $HOME/.ubel/ubel_asset.json, is carried over once). Every report of every
 * scanner carries it as machine_id, whatever was scanned.
 *
 * Never throws: when the file can't be written (read-only $HOME, …) ensureAsset() warns
 * and both values are null.
 *
 * @returns {{machine_id: string|null}}
 */
export function machineFor() {
  const m = ensureAsset(machineUbelDir(), MACHINE_SPEC);
  return { machine_id: m?.asset_id ?? null };
}

/**
 * Asset identity for a scan that writes history under `mode`.
 *
 *   mode "os" (apt/dnf/yum)   → the machine itself, $HOME/.ubel/ubel_machine.json
 *   everything else           → <ubelDir>/ubel_asset.json
 *
 * When --asset-id was given (setRuntimeAssetId) that id is used instead of the
 * stored one and the file is left untouched; the name is the stored one when it
 * belongs to the same id, else derived.
 *
 * asset_id / asset_name are null when the identity file could not be written
 * (see ensureAsset); asset_type is always set. machine_id (see
 * machineFor) are always the machine's, even when --asset-id replaced the asset id.
 *
 * @param {string} mode        history mode (see historyZipPath)
 * @param {string} ubelDir     the .ubel folder this scan writes its reports into
 * @param {string} [scanScope] scan_scope of an SCA run; decides agent / machine (see assetTypeFor)
 * @param {{machineTag?: boolean}} [opts]  machineTag: the asset is the machine even though `mode`
 *        isn't "os" (ubel-apt / -dnf / -yum health scans)
 * @returns {{asset_id: string|null, asset_name: string|null, asset_type: string, machine_id: string|null}}
 */
export function assetFor(mode, ubelDir, scanScope, { machineTag = false, machineIfNew = false, subject = null } = {}) {
  const asset_type = assetTypeFor(mode, scanScope);
  // machineIfNew (OS scans, ubel-vm without --root), editor-extension scans and subject (EASM target, app id, binary
  // name) apply to new assets only: a folder with an asset from before keeps it.
  const newIsMachine = machineIfNew || scanScope === "editor_extension";
  const old = (newIsMachine || !!subject) && hasOldAsset(ubelDir);
  const isMachine  = mode === "os" || machineTag || mode === "runtime" || scanScope === "developer_platform" || (newIsMachine && !old);
  const spec = isMachine ? MACHINE_SPEC : ASSET_SPEC;
  const dir  = isMachine ? machineUbelDir() : ubelDir;
  const machine = machineFor();

  if (runtimeAssetId) {
    const stored = readAssetFile(path.join(dir, spec.file), spec);
    const asset_name = subject && !old ? subject : stored && stored.asset_id === runtimeAssetId
      && typeof stored.asset_name === "string" && stored.asset_name.trim()
      ? stored.asset_name
      : deriveAssetName(dir);
    return { asset_id: runtimeAssetId, asset_name, asset_type, ...machine };
  }

  if (subject && !old && !isMachine) return { asset_id: assetIdFromName(subject), asset_name: subject, asset_type, ...machine };

  // The machine file was just ensured by machineFor(); don't write it twice.
  const asset = isMachine
    ? (machine.machine_id ? { asset_id: machine.machine_id, asset_name: os.hostname() } : null)
    : ensureAsset(dir);
  return { asset_id: asset?.asset_id ?? null, asset_name: asset?.asset_name ?? null, asset_type, ...machine };
}

/**
 * Path for a new history zip:
 *   $HOME/.ubel/history/<asset_id>/<timestamp>.<tag>.zip
 * (history/<timestamp>.<tag>.zip when no asset id is available).
 * There is no mode folder: the tag in the file name already says what produced the zip.
 * Creates the folders. If two runs of the same asset land in the same second
 * the later one gets "<timestamp>_2.<tag>.zip" rather than overwriting the first.
 *
 * @param {string} timestamp   from reportTimestamp()
 * @param {string} tag         file-name tag, e.g. "sca", "apt_firewall", "url"
 * @param {string|null} [assetId]  asset_id from assetFor(); omitted/null = no asset folder
 * @returns {string}
 */
export function historyZipPath(timestamp, tag, assetId = null) {
  if (assetId != null && !ASSET_ID_RE.test(assetId)) {
    throw new Error(`invalid asset id: ${assetId}`);
  }
  let dir = historyRoot();
  if (assetId) dir = path.join(dir, assetId);
  fs.mkdirSync(dir, { recursive: true });
  let candidate = path.join(dir, reportFileName(timestamp, tag, "zip"));
  for (let n = 2; fs.existsSync(candidate); n++) {
    candidate = path.join(dir, reportFileName(`${timestamp}_${n}`, tag, "zip"));
  }
  return candidate;
}

/** $HOME/.ubel/latest_reports — the newest zip of every tag, per asset. */
export function latestReportsRoot() {
  return path.join(os.homedir(), ".ubel", "latest_reports");
}

/**
 * Keep the newest scan of a tag in latest_reports/, apart from the history:
 *
 *   history/<asset_id>/<timestamp>.<tag>.zip          (just written)
 *   latest_reports/<asset_id>/latest.<tag>.zip        (this copy)
 *
 * No mode folder, like history/. <asset_id> is taken from where the history zip was
 * filed (a zip filed without an asset id lands in latest_reports/ itself). The copy
 * goes to a temp file first and is renamed over the old one, so a reader never sees a
 * half-written latest zip and a failed copy leaves the previous latest in place. Best
 * effort: a scan must not fail because this convenience copy couldn't be written, so
 * errors are warned about, not thrown.
 *
 * Call it after the timestamped zip has been written.
 *
 * @param {string} zipPath  path returned by historyZipPath(), already written
 * @param {string} tag      same tag the zip was named with
 * @returns {string|null}   path of latest.<tag>.zip, or null if it couldn't be written
 */
export function updateLatestReportZip(zipPath, tag) {
  let latest = null;
  let tmp = null;
  try {
    const rel = path.relative(historyRoot(), path.dirname(path.resolve(zipPath)));
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`${zipPath} is not inside ${historyRoot()}`);
    }
    const dir = path.join(latestReportsRoot(), rel);
    fs.mkdirSync(dir, { recursive: true });
    latest = path.join(dir, reportFileName("latest", tag, "zip"));
    // Same temp-then-rename swap as atomicWriteFile(), with a copy as the first step.
    tmp = `${latest}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
    fs.copyFileSync(zipPath, tmp);
    fs.renameSync(tmp, latest);
    return latest;
  } catch (e) {
    if (tmp) { try { fs.unlinkSync(tmp); } catch { /* nothing to clean up */ } }
    console.warn(`[ubel] could not update latest report zip (${latest ?? "latest_reports"}): ${e.message}`);
    return null;
  }
}