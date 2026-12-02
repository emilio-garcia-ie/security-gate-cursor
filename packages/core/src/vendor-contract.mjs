import { isObject } from "./intelligence.mjs";

const SHA256 = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const OCI_IMAGE = /^[a-z0-9][a-z0-9./_-]*@sha256:[a-f0-9]{64}$/;
const OPERATIONS = Object.freeze({
  deepsec_scan: { component: "deepsec", capabilities: ["external_ai"], target: false, provider: true },
  shannon_pentest: { component: "shannon", capabilities: ["dynamic", "external_ai"], target: true, provider: true },
  crucible_evaluate: { component: "crucible", capabilities: ["external_ai"], target: true, provider: true },
  llamafirewall_trace: { component: "llamafirewall", capabilities: ["external_ai"], target: false, provider: true }
});
const COMPONENTS = new Set(Object.values(OPERATIONS).map((profile) => profile.component));

/** @param {unknown} value */
function record(value) {
  return isObject(value) ? /** @type {Record<string, unknown>} */ (value) : null;
}

/** @param {unknown} value @param {number} [maximum] */
function text(value, maximum = 4096) {
  return typeof value === "string" && value.length > 0 && value.length <= maximum && !/[\u0000-\u001f]/.test(value) ? value : null;
}

/** @param {unknown} value */
function sha256(value) {
  const result = text(value, 64);
  return result && SHA256.test(result) ? result : null;
}

/** @param {unknown} value */
function loopbackHttpUrl(value) {
  const raw = text(value, 500);
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return ["http:", "https:"].includes(url.protocol) && ["127.0.0.1", "[::1]"].includes(url.hostname) && !url.username && !url.password && !url.search && !url.hash ? url.href : null;
  } catch { return null; }
}

/** @param {unknown} value @param {number} maximum */
function exactStringList(value, maximum) {
  return Array.isArray(value) && value.length <= maximum && value.every((item) => text(item, 500) !== null) && new Set(value).size === value.length ? /** @type {string[]} */ (value) : null;
}

/** @param {unknown} value @param {number} minimum @param {number} maximum */
function boundedInteger(value, minimum, maximum) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

/**
 * Validate a reviewed immutable OCI worker reference. The schema intentionally
 * has no command, environment, volume, or host-network field: those values are
 * determined by the admitted adapter rather than a workspace configuration.
 * @param {unknown} value
 */
export function validateWorkerArtifact(value) {
  const artifact = record(value);
  if (!artifact || Object.keys(artifact).some((key) => !["component", "image", "platform", "artifact_digest", "read_only_root", "no_new_privileges", "drop_all_capabilities"].includes(key))) throw new Error("Invalid worker artifact schema.");
  const component = text(artifact.component, 64);
  const image = text(artifact.image, 500);
  const platform = text(artifact.platform, 32);
  const digest = sha256(artifact.artifact_digest);
  if (!component || !COMPONENTS.has(component) || !image || !OCI_IMAGE.test(image) || platform !== "linux/arm64" || !digest || artifact.read_only_root !== true || artifact.no_new_privileges !== true || artifact.drop_all_capabilities !== true) throw new Error("Worker artifact must be immutable and least-privilege.");
  return structuredClone(artifact);
}

/**
 * Validate the complete intent that an adapter may submit to the future worker
 * supervisor. It is not an authorization token and it cannot execute a command.
 * @param {unknown} value
 */
export function validateVendorRunRequest(value) {
  const request = record(value);
  const allowed = ["schema_version", "request_id", "operation", "artifact_digest", "toolchain_digest", "workspace", "source_manifest", "capabilities", "worker", "target_gateway", "provider_gateway", "network_destinations", "limits"];
  if (!request || Object.keys(request).some((key) => !allowed.includes(key)) || request.schema_version !== 1) throw new Error("Invalid vendor run request schema.");
  const operation = text(request.operation, 64);
  const profile = operation && Object.hasOwn(OPERATIONS, operation) ? OPERATIONS[operation] : null;
  const requestId = text(request.request_id, 64);
  const workspace = text(request.workspace);
  const capabilities = exactStringList(request.capabilities, 4);
  const destinations = exactStringList(request.network_destinations, 20);
  const expectedDestinations = profile ? ["model-gateway", ...(profile.target ? ["target-forwarder"] : [])].sort() : [];
  if (!profile || !requestId || !UUID.test(requestId) || !sha256(request.artifact_digest) || !sha256(request.toolchain_digest) || !workspace || !capabilities || !destinations || JSON.stringify([...capabilities].sort()) !== JSON.stringify([...profile.capabilities].sort()) || JSON.stringify([...destinations].sort()) !== JSON.stringify(expectedDestinations)) throw new Error("Vendor run request has invalid identity, capabilities, or network disclosure.");
  const sourceManifest = Array.isArray(request.source_manifest) && request.source_manifest.length > 0 && request.source_manifest.length <= 200 ? request.source_manifest : null;
  if (!sourceManifest) throw new Error("Vendor run request requires a bounded source manifest.");
  const sourcePaths = new Set();
  for (const source of sourceManifest) {
    const entry = record(source);
    const path = entry && text(entry.path, 500);
    if (!entry || Object.keys(entry).some((key) => !["path", "sha256"].includes(key)) || !path || !sha256(entry.sha256) || sourcePaths.has(path)) throw new Error("Vendor source manifest is invalid.");
    sourcePaths.add(path);
  }
  const worker = validateWorkerArtifact(request.worker);
  if (worker.component !== profile.component) throw new Error("Worker component does not match the requested operation.");
  const target = request.target_gateway === null ? null : loopbackHttpUrl(request.target_gateway);
  const provider = request.provider_gateway === null ? null : loopbackHttpUrl(request.provider_gateway);
  if ((profile.target && !target) || (!profile.target && request.target_gateway !== null) || (profile.provider && !provider) || (!profile.provider && request.provider_gateway !== null)) throw new Error("Vendor gateway binding does not match the operation.");
  const limits = record(request.limits);
  if (!limits || Object.keys(limits).some((key) => !["deadline_seconds", "max_requests", "max_output_bytes"].includes(key)) || !boundedInteger(limits.deadline_seconds, 1, 7200) || !boundedInteger(limits.max_requests, 1, 10000) || !boundedInteger(limits.max_output_bytes, 1024, 1_000_000)) throw new Error("Vendor execution limits are invalid.");
  return structuredClone(request);
}

export const VENDOR_OPERATION_PROFILES = Object.freeze(structuredClone(OPERATIONS));
