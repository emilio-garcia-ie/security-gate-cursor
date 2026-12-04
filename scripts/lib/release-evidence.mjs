import path from "node:path";
import crypto from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { runCommand } from "../../packages/core/src/execution.mjs";
import { canonicalRoot } from "../../packages/core/src/paths.mjs";
import { readConfinedFile, writeJsonAtomically } from "../../packages/core/src/storage.mjs";
import { readArtifact } from "../../packages/cli/src/artifact.mjs";

const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const exactVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const safePath = (value) => typeof value === "string" && !path.posix.isAbsolute(value) && !/[\\\x00-\x1f\x7f:]/.test(value) && (value === "" || value.split("/").every((part) => part && part !== "." && part !== ".."));
const stable = (value) => Array.isArray(value) ? value.map(stable) : object(value) ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, stable(value[key])])) : value;
const jsonBytes = (value) => Buffer.from(JSON.stringify(value, null, 2) + "\n");
const PATH_PROPERTY = "cdx:npm:package:path";
const lockedName = (lock, location, entry) => entry.name ?? (location ? location.slice(location.lastIndexOf("node_modules/") + 13) : lock.name);
const pathProperties = (component) => Array.isArray(component?.properties) ? component.properties.filter((item) => item?.name === PATH_PROPERTY) : [];

/**
 * npm 10 tags every component with its lockfile location and repeats components that are installed at several
 * locations; npm 11 omits the location and lists each package identity once. When no component carries a location,
 * attach one copy per exact locked identity so both shapes go through the same per-location identity, provenance and
 * duplicate checks. Mixed output is left untouched and rejected by those checks.
 */
function expandLocations(lock, expected, bom) {
  const components = [bom.metadata.component, ...bom.components];
  if (components.some((component) => !object(component) || pathProperties(component).length)) return;
  const byIdentity = new Map();
  for (const [location, entry] of expected) {
    const name = lockedName(lock, location, entry), identity = `${name}@${entry.version}`;
    const group = byIdentity.get(identity) ?? [];
    if (group.length && (group[0][1].resolved !== entry.resolved || group[0][1].integrity !== entry.integrity)) throw new Error("Locked packages sharing one identity differ in provenance; SBOM mapping is ambiguous.");
    group.push([location, entry]); byIdentity.set(identity, group);
  }
  const located = (component, location) => ({ ...structuredClone(component), properties: [...(component.properties ?? []), { name: PATH_PROPERTY, value: location }] });
  const locationsOf = (component) => {
    const group = typeof component["bom-ref"] === "string" ? byIdentity.get(component["bom-ref"]) : undefined;
    if (!group) throw new Error("Duplicate or unrecognized SBOM component.");
    return group.map(([location]) => location);
  };
  const root = locationsOf(bom.metadata.component);
  if (!root.includes("")) throw new Error("Incomplete SBOM component coverage.");
  bom.metadata.component = located(bom.metadata.component, "");
  const expanded = root.filter((location) => location !== "").map((location) => located(bom.metadata.component, location));
  for (const component of bom.components) expanded.push(...locationsOf(component).map((location) => located(component, location)));
  bom.components = expanded;
}

/** Repository policy checks, not a general CycloneDX schema validator or an installed-tree audit. */
export function normalizeSbom(lock, input) {
  if (!object(lock) || lock.lockfileVersion !== 3 || !object(lock.packages) || !object(lock.packages[""]) || !exactVersion.test(lock.version ?? "")) throw new Error("A versioned npm v3 lockfile is required.");
  if (!object(input) || input.bomFormat !== "CycloneDX" || input.specVersion !== "1.5" || input.version !== 1 || !object(input.metadata?.component) || !Array.isArray(input.components) || !Array.isArray(input.dependencies)) throw new Error("Unsupported or malformed npm CycloneDX output.");
  const entries = Object.entries(lock.packages);
  if (entries.length > 20000 || input.components.length > 20000) throw new Error("SBOM exceeds package limit.");
  for (const [location, entry] of entries) {
    if (!safePath(location) || !object(entry)) throw new Error("Unsafe lockfile location.");
    if (entry.link && (!safePath(entry.resolved) || !Object.hasOwn(lock.packages, entry.resolved) || lock.packages[entry.resolved].link)) throw new Error("Unsupported workspace link.");
  }
  const expected = new Map(entries.filter(([, entry]) => !entry.link));
  const bom = structuredClone(input), seen = new Set(), refs = new Set(), byRef = new Map();
  expandLocations(lock, expected, bom);
  const components = [bom.metadata.component, ...bom.components];
  for (const component of components) {
    const locations = Array.isArray(component.properties) ? component.properties.filter((item) => item?.name === PATH_PROPERTY) : undefined;
    if (!Array.isArray(locations) || locations.length !== 1 || !safePath(locations[0].value)) throw new Error("SBOM requires one bounded lockfile location per component.");
    const location = locations[0].value, entry = expected.get(location);
    if (!entry || seen.has(location)) throw new Error("Duplicate or unrecognized SBOM component.");
    const name = lockedName(lock, location, entry);
    const version = entry.version;
    if (typeof name !== "string" || !/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(name) || !exactVersion.test(version ?? "") || component.version !== version || component["bom-ref"] !== `${name}@${version}` ||
      component.purl !== `pkg:npm/${name.startsWith("@") ? "%40" + name.slice(1) : name}@${version}`) throw new Error("SBOM identity differs from exact locked identity.");
    if (location.includes("node_modules/")) {
      const url = new URL(entry.resolved);
      if (url.protocol !== "https:" || url.hostname !== "registry.npmjs.org" || url.username || url.password || url.search || url.hash) throw new Error("Release dependencies require credential-free npm registry provenance.");
      const sri = /^(sha512|sha256)-([A-Za-z0-9+/]+={0,2})$/.exec(entry.integrity ?? "");
      if (!sri) throw new Error("Locked package lacks supported integrity.");
      const digest = Buffer.from(sri[2], "base64");
      if (digest.length !== (sri[1] === "sha512" ? 64 : 32) || !component.hashes?.some((item) => item.alg === (sri[1] === "sha512" ? "SHA-512" : "SHA-256") && item.content === digest.toString("hex"))) throw new Error("SBOM integrity differs from lockfile.");
    }
    // npm uses folder names for workspaces/root; the locked identity is authoritative.
    component.name = name;
    const withoutLocations = (value) => ({ ...value, properties: value.properties.filter((item) => item.name !== PATH_PROPERTY) });
    const previous = byRef.get(component["bom-ref"]);
    if (previous) {
      if (!isDeepStrictEqual(withoutLocations(previous), withoutLocations(component))) throw new Error("Conflicting SBOM metadata for a duplicate identity.");
      previous.properties.push(locations[0]);
    } else byRef.set(component["bom-ref"], component);
    seen.add(location); refs.add(component["bom-ref"]);
  }
  if (seen.size !== expected.size || bom.metadata.component.properties.find((item) => item.name === PATH_PROPERTY).value !== "") throw new Error("Incomplete SBOM component coverage.");
  bom.components = [...byRef.values()].filter((component) => component !== bom.metadata.component);
  const dependencyRefs = new Map();
  for (const edge of bom.dependencies) {
    if (!refs.has(edge.ref) || !Array.isArray(edge.dependsOn) || new Set(edge.dependsOn).size !== edge.dependsOn.length || edge.dependsOn.some((ref) => !refs.has(ref))) throw new Error("Malformed or dangling SBOM graph.");
    edge.dependsOn.sort();
    if (dependencyRefs.has(edge.ref) && !isDeepStrictEqual(dependencyRefs.get(edge.ref), edge)) throw new Error("Conflicting duplicate SBOM graph records are ambiguous.");
    dependencyRefs.set(edge.ref, edge);
  }
  if (dependencyRefs.size !== refs.size) throw new Error("SBOM graph omits component records.");
  delete bom.serialNumber; delete bom.metadata.timestamp;
  bom.dependencies = [...dependencyRefs.values()];
  for (const component of [bom.metadata.component, ...bom.components]) component.properties.sort((a, b) => JSON.stringify(a) < JSON.stringify(b) ? -1 : 1);
  bom.components.sort((a, b) => a["bom-ref"] < b["bom-ref"] ? -1 : 1);
  bom.dependencies.sort((a, b) => a.ref < b.ref ? -1 : 1);
  return stable(bom);
}

export async function collectSbom(directory, { runner = runCommand } = {}) {
  const root = await canonicalRoot(directory);
  const before = await readConfinedFile(root, "package-lock.json");
  const lock = JSON.parse(before.toString("utf8"));
  const result = await runner({ command: "npm", args: ["sbom", "--sbom-format=cyclonedx", "--package-lock-only", "--offline", "--ignore-scripts", "--include=dev", "--include=optional", "--include=peer"],
    cwd: root, timeoutMs: 60000, maxOutputBytes: 8_000_000 });
  if (!result.ok) throw new Error("Offline npm SBOM command failed; no release evidence was accepted.");
  const sbom = normalizeSbom(lock, JSON.parse(result.stdoutBuffer.toString("utf8")));
  if (!(await readConfinedFile(root, "package-lock.json")).equals(before)) throw new Error("Lockfile changed during SBOM generation.");
  return { sbom, lock, lockfile_sha256: sha256(before), sbom_sha256: sha256(jsonBytes(sbom)) };
}

export async function collectReleaseEvidence(directory, { runner = runCommand } = {}) {
  const root = await canonicalRoot(directory);
  const artifact = await readArtifact(path.join(root, "dist/cursor"));
  const collected = await collectSbom(root, { runner });
  const manifests = {};
  for (const [location, entry] of Object.entries(collected.lock.packages).filter(([location, entry]) => !location.includes("node_modules/") && !entry.link)) {
    const file = location ? `${location}/package.json` : "package.json";
    const bytes = await readConfinedFile(root, file); const pkg = JSON.parse(bytes.toString("utf8"));
    if (pkg.version !== artifact.manifest.version || pkg.version !== entry.version || pkg.name !== entry.name) throw new Error("Manifest version or identity differs from release inputs.");
    for (const key of ["dependencies", "devDependencies", "optionalDependencies"]) {
      if (!isDeepStrictEqual(pkg[key] ?? {}, entry[key] ?? {}) || Object.values(pkg[key] ?? {}).some((version) => !exactVersion.test(version))) throw new Error("Direct release dependencies must be exact and lockfile-consistent.");
    }
    manifests[file] = sha256(bytes);
  }
  const revision = await runner({ command: "git", args: ["rev-parse", "--verify", "HEAD"], cwd: root, timeoutMs: 10000 });
  const status = await runner({ command: "git", args: ["status", "--porcelain=v1", "-z", "--untracked-files=all"], cwd: root, timeoutMs: 10000 });
  const commit = revision.stdout?.trim();
  if (!revision.ok || !status.ok || !/^[a-f0-9]{40,64}$/.test(commit ?? "")) throw new Error("Source revision could not be verified.");
  if ((await readArtifact(path.join(root, "dist/cursor"))).digest !== artifact.digest || sha256(await readConfinedFile(root, "package-lock.json")) !== collected.lockfile_sha256) throw new Error("Release inputs changed while collecting evidence.");
  for (const [file, digest] of Object.entries(manifests)) if (sha256(await readConfinedFile(root, file)) !== digest) throw new Error("Release manifests changed while collecting evidence.");
  const evidence = {
    schema_version: 1, state: "evidence_collected", release_approved: false,
    artifact: { sha256: artifact.digest, version: artifact.manifest.version },
    lockfile_sha256: collected.lockfile_sha256, sbom_sha256: collected.sbom_sha256, manifests,
    source: { revision: commit, dirty: (status.stdoutBuffer?.length ?? status.stdout.length) > 0 },
    node_version: process.version, npm_tools: collected.sbom.metadata.tools ?? [],
    scope: "Full npm lockfile, including development, optional/platform packages and workspace components; not an exact bundled-code inventory.",
    limitations: ["No advisory query, signature/authenticity verification, real-engine or host test was performed.",
      "Artifact and lock checksums were observed together; this does not prove the artifact was built from this source revision.",
      "A dirty worktree is recorded, not committed or approved. Final release requires independent source, test, advisory and owner gates.",
      "SBOM checks cover package identities, integrity and graph references, not every dependency edge or full CycloneDX schema conformance."]
  };
  const sbomFile = `dist/release/sbom-${collected.sbom_sha256}.cdx.json`;
  const evidenceDigest = sha256(jsonBytes(evidence));
  const evidenceFile = `dist/release/evidence-${evidenceDigest}.json`;
  for (const [file, value] of [[sbomFile, collected.sbom], [evidenceFile, evidence]]) {
    const existing = await readConfinedFile(root, file, { optional: true, maxBytes: 16_000_000 });
    if (existing && !existing.equals(jsonBytes(value))) throw new Error("Existing release evidence differs; refusing replacement.");
    if (!existing) await writeJsonAtomically(path.join(root, file), value, { workspaceRoot: root });
  }
  return { ...evidence, files: { sbom: sbomFile, evidence: evidenceFile } };
}
