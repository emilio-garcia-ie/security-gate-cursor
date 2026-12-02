import crypto from "node:crypto";
import { isObject } from "./intelligence.mjs";

const SHA256 = /^[a-f0-9]{64}$/;
const WHEEL = /^[A-Za-z0-9][A-Za-z0-9_.+-]*\.whl$/;

/** @param {unknown} value */
function record(value) { return isObject(value) ? /** @type {Record<string, unknown>} */ (value) : null; }

/** @param {Record<string, unknown> | null} value @param {string[]} keys */
function exactKeys(value, keys) { return !!value && Object.keys(value).every((key) => keys.includes(key)) && Object.keys(value).length === keys.length; }

/** Validate the immutable input lock; it does not admit redistribution or execution. */
/** @param {unknown} value */
export function validateSemgrepMacosArm64Lock(value) {
  const lock = record(value);
  if (!lock || !exactKeys(lock, ["schema_version", "platform", "status", "python", "semgrep", "wheelhouse", "relocation_proof"]) || lock.schema_version !== 1 || lock.platform !== "darwin-arm64" || lock.status !== "qualified_not_shippable") throw new Error("Invalid Semgrep payload lock envelope.");
  const python = record(lock.python);
  const semgrep = record(lock.semgrep);
  const wheelhouse = record(lock.wheelhouse);
  const proof = record(lock.relocation_proof);
  if (!python || !exactKeys(python, ["distribution", "version", "release", "source", "sha256", "license_review"]) || python.distribution !== "python-build-standalone" ||
    python.version !== "3.12.14" || python.release !== "20260901" || typeof python.source !== "string" || !python.source.startsWith("https://") || !SHA256.test(String(python.sha256)) || python.license_review !== "pending") throw new Error("Invalid embedded Python record.");
  if (!semgrep || !exactKeys(semgrep, ["version", "wheel", "sha256", "license_expression"]) || semgrep.version !== "1.176.1" || !WHEEL.test(String(semgrep.wheel)) || !SHA256.test(String(semgrep.sha256)) || semgrep.license_expression !== "LGPL-2.1-or-later") throw new Error("Invalid Semgrep wheel record.");
  if (!wheelhouse || !exactKeys(wheelhouse, ["python_tag", "count", "canonical_manifest_sha256", "wheels"]) || wheelhouse.python_tag !== "cp312" || !Number.isSafeInteger(wheelhouse.count) || !Array.isArray(wheelhouse.wheels) || wheelhouse.count !== wheelhouse.wheels.length || wheelhouse.count < 1 || wheelhouse.count > 500 || !SHA256.test(String(wheelhouse.canonical_manifest_sha256))) throw new Error("Invalid wheelhouse record.");
  const files = new Set();
  for (const wheel of wheelhouse.wheels) {
    const item = record(wheel);
    if (!item || !exactKeys(item, ["file", "sha256"]) || !WHEEL.test(String(item.file)) || !SHA256.test(String(item.sha256)) || files.has(item.file)) throw new Error("Invalid wheelhouse entry.");
    files.add(item.file);
  }
  const canonical = JSON.stringify(wheelhouse.wheels);
  if (crypto.createHash("sha256").update(canonical).digest("hex") !== wheelhouse.canonical_manifest_sha256) throw new Error("Wheelhouse manifest hash mismatch.");
  if (!proof || !exactKeys(proof, ["date", "command", "result", "limitations"]) || !/^\d{4}-\d{2}-\d{2}$/.test(String(proof.date)) || typeof proof.command !== "string" || typeof proof.result !== "string" || !Array.isArray(proof.limitations) || !proof.limitations.every((entry) => typeof entry === "string")) throw new Error("Invalid relocation proof record.");
  return structuredClone(lock);
}
