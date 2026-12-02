import crypto from "node:crypto";
import { isObject } from "./intelligence.mjs";

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const SHA256 = /^[a-f0-9]{64}$/;
const OPERATIONS = Object.freeze({
  deepsec_scan: ["external_ai"],
  shannon_pentest: ["dynamic", "external_ai"],
  crucible_evaluate: ["external_ai"],
  llamafirewall_trace: ["external_ai"],
  lab_start: ["lab"],
  lab_stop: ["lab"]
});
const SPKI_P256_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");

function text(value, maximum = 4096) {
  return typeof value === "string" && value.length > 0 && value.length <= maximum && !/[\u0000-\u001f]/.test(value) ? value : null;
}

/** @param {unknown} value */
function record(value) {
  return isObject(value) ? /** @type {Record<string, unknown>} */ (value) : null;
}

function list(value, maximum) {
  return Array.isArray(value) && value.length <= maximum && value.every((entry) => text(entry, 500) !== null) && new Set(value).size === value.length ? value : null;
}

/** Produce a deterministic JSON representation for equality checks across IPC boundaries. */
/** @param {unknown} value */
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isObject(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

/** @param {unknown} value */
export function validateMacosApprovalRequest(value) {
  const request = record(value);
  if (!request || Object.keys(request).some((key) => !["operation", "artifact_digest", "workspace", "policy_digest", "toolchain_digest", "nonce", "expires_at", "capabilities", "network_destinations", "target", "provider", "model", "limits", "source_manifest"].includes(key))) throw new Error("Invalid approval request schema.");
  const operation = text(request.operation, 80);
  const artifact = text(request.artifact_digest, 64);
  const workspace = text(request.workspace);
  const policy = text(request.policy_digest, 64);
  const toolchain = text(request.toolchain_digest, 64);
  const nonce = text(request.nonce, 64);
  const expires = text(request.expires_at, 40);
  const capabilities = list(request.capabilities, 8);
  const destinations = list(request.network_destinations, 20);
  if (!operation || !Object.hasOwn(OPERATIONS, operation) || !artifact || !workspace || !policy || !toolchain || !nonce || !expires || !capabilities || !destinations || !SHA256.test(artifact) || !SHA256.test(policy) || !SHA256.test(toolchain) || !UUID.test(nonce) || !Number.isFinite(Date.parse(expires)) || new Date(expires).toISOString() !== expires ||
    JSON.stringify([...capabilities].sort()) !== JSON.stringify([...OPERATIONS[operation]].sort()) || !record(request.limits) || !Array.isArray(request.source_manifest) || request.source_manifest.length > 200) throw new Error("Invalid approval request binding.");
  for (const source of request.source_manifest) {
    const entry = record(source);
    if (!entry || Object.keys(entry).some((key) => !["path", "sha256"].includes(key)) || !text(entry.path, 500) || !SHA256.test(text(entry.sha256, 64) ?? "")) throw new Error("Invalid approval source manifest.");
  }
  for (const optional of ["target", "provider", "model"]) if (request[optional] !== null && request[optional] !== undefined && !text(request[optional], 500)) throw new Error("Invalid approval disclosure.");
  return structuredClone(request);
}

function publicKeyFromX963(base64) {
  const point = Buffer.from(base64, "base64");
  if (point.length !== 65 || point[0] !== 4) throw new Error("Approval helper supplied an invalid P-256 public key.");
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, point]), format: "der", type: "spki" });
}

/** Verify an OS-helper response. Dispatchers must atomically consume its nonce. */
/**
 * @param {{ approval: unknown, expected: unknown, pinnedPublicKeySha256: string, now?: () => number }} options
 */
export function verifyMacosApproval({ approval, expected, pinnedPublicKeySha256, now = Date.now }) {
  const binding = validateMacosApprovalRequest(expected);
  const response = record(approval);
  if (!response || Object.keys(response).some((key) => !["payload", "signature", "public_key", "public_key_sha256"].includes(key)) || !text(response.payload, 100000) || !text(response.signature, 10000) || !text(response.public_key, 10000) || !SHA256.test(text(response.public_key_sha256, 64) ?? "") || !SHA256.test(pinnedPublicKeySha256 ?? "")) throw new Error("Invalid approval helper response.");
  const publicKeySha256 = text(response.public_key_sha256, 64);
  const publicKey = text(response.public_key, 10000);
  const encodedPayload = text(response.payload, 100000);
  const encodedSignature = text(response.signature, 10000);
  if (publicKeySha256 !== pinnedPublicKeySha256) throw new Error("Approval helper identity does not match the installed artifact.");
  const point = Buffer.from(publicKey, "base64");
  if (crypto.createHash("sha256").update(point).digest("hex") !== publicKeySha256) throw new Error("Approval helper public key hash mismatch.");
  const payload = Buffer.from(encodedPayload, "base64");
  if (!payload.length || payload.length > 65_536) throw new Error("Approval payload is invalid.");
  let signed;
  try { signed = validateMacosApprovalRequest(JSON.parse(payload.toString("utf8"))); } catch { throw new Error("Approval payload is not a valid request."); }
  // JSON object-member ordering is not part of the request contract. The helper
  // signs sorted JSON, while an API caller can construct the same object in any
  // insertion order. Compare canonical values, not JavaScript insertion order.
  if (canonicalJson(signed) !== canonicalJson(binding)) throw new Error("Approval payload does not match the requested operation.");
  const expiry = Date.parse(signed.expires_at);
  if (!Number.isFinite(now()) || expiry <= now() || expiry - now() > 900_000) throw new Error("Approval has expired or exceeds the allowed lifetime.");
  let signature;
  try { signature = Buffer.from(encodedSignature, "base64"); } catch { throw new Error("Approval signature is invalid."); }
  // SecKey's ECDSA X9.63 algorithm emits the fixed-width r || s form. Node's
  // ECDSA verifier defaults to DER, so opt in to its matching IEEE-P1363 form.
  if (signature.length !== 64 || !crypto.verify("sha256", payload, { key: publicKeyFromX963(publicKey), dsaEncoding: "ieee-p1363" }, signature)) throw new Error("Approval signature did not verify.");
  return { request: signed, public_key_sha256: publicKeySha256, approval_sha256: crypto.createHash("sha256").update(payload).digest("hex") };
}
