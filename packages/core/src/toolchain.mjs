import crypto from "node:crypto";
import { isObject } from "./intelligence.mjs";

const SHA256 = /^[a-f0-9]{64}$/;
const SHA512 = /^[a-f0-9]{128}$/;
const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.-]+)?$/;
const ADMISSION = new Set(["pending_review", "blocked_license_review", "blocked_license_and_model_review", "pending_redistribution_review", "admitted", "rejected"]);
const KEYS = new Set(["package", "version", "source", "source_commit", "source_head_at_capture", "license", "tarball", "wheel", "sha256", "sha512", "npm_integrity", "requires_python", "distribution", "payload_lock", "python_runtime", "python_runtime_sha256", "wheelhouse_manifest_sha256", "admission"]);

function httpsUrl(value) {
  try { return new URL(value).protocol === "https:"; } catch { return false; }
}

/** @param {unknown} value */
function record(value) {
  return isObject(value) ? /** @type {Record<string, unknown>} */ (value) : null;
}

/** @param {unknown} value */
function text(value) {
  return typeof value === "string" ? value : "";
}

function exactKeys(value) {
  return Object.keys(value).every((key) => KEYS.has(key));
}

/** @param {unknown} value */
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isObject(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

/**
 * Validate the repository's evidence lock. This validates evidence shape, not
 * that a remote publisher is trustworthy; callers must still verify archives.
 * @param {unknown} value
 */
export function validateToolchainLock(value) {
  const lock = record(value);
  if (!lock || lock.schema_version !== 1 || !/^\d{4}-\d{2}-\d{2}$/.test(text(lock.captured_at)) ||
    !/^[a-z0-9]+-[a-z0-9_]+$/.test(text(lock.platform)) || lock.status !== "admission_pending" || !record(lock.components) || !Object.keys(record(lock.components)).length) {
    throw new Error("Invalid toolchain lock envelope.");
  }
  const components = record(lock.components);
  if (!components) throw new Error("Invalid toolchain components.");
  for (const [name, candidate] of Object.entries(components)) {
    const component = record(candidate);
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(name) || !component || !exactKeys(component) || !ADMISSION.has(text(component.admission))) throw new Error("Invalid toolchain component identity or admission state.");
    if (component.distribution === "unresolved") {
      if (component.admission !== "pending_redistribution_review" || !VERSION.test(text(component.version)) || Object.keys(component).some((key) => !["version", "distribution", "admission"].includes(key))) throw new Error("Invalid unresolved distribution record.");
      continue;
    }
    if (component.distribution === "macos-arm64-payload-candidate") {
      if (component.admission !== "pending_redistribution_review" || !VERSION.test(text(component.version)) ||
        text(component.payload_lock) !== "engines/semgrep-macos-arm64.lock.json" || !/^cpython-3\.12\.14\+\d{8}-aarch64-apple-darwin-install_only$/.test(text(component.python_runtime)) ||
        !SHA256.test(text(component.python_runtime_sha256)) || !SHA256.test(text(component.wheelhouse_manifest_sha256)) ||
        Object.keys(component).some((key) => !["version", "distribution", "payload_lock", "python_runtime", "python_runtime_sha256", "wheelhouse_manifest_sha256", "admission"].includes(key))) throw new Error("Invalid macOS payload candidate record.");
      continue;
    }
    if (!text(component.package) || !VERSION.test(text(component.version)) || !httpsUrl(text(component.source)) || !text(component.license) ||
      !((httpsUrl(text(component.tarball)) && SHA512.test(text(component.sha512)) && text(component.npm_integrity).startsWith("sha512-")) ||
        (httpsUrl(text(component.wheel)) && SHA256.test(text(component.sha256))))) {
      throw new Error("Toolchain component lacks exact archive provenance.");
    }
    for (const field of ["source_commit", "source_head_at_capture"]) if (component[field] !== undefined && !/^[a-f0-9]{40}$/.test(text(component[field]))) throw new Error("Invalid toolchain source revision.");
  }
  return structuredClone(lock);
}

/** @param {unknown} value */
export function toolchainDigest(value) {
  const lock = validateToolchainLock(value);
  const canonical = canonicalJson(lock);
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

/** @param {unknown} lock @param {string} component */
export function admittedToolchainComponent(lock, component) {
  const valid = validateToolchainLock(lock);
  const components = record(valid.components);
  if (!components) throw new Error("Invalid toolchain components.");
  const componentRecord = record(components[component]);
  if (!componentRecord || componentRecord.admission !== "admitted") throw new Error("Toolchain component is not admitted for execution.");
  return structuredClone(componentRecord);
}
