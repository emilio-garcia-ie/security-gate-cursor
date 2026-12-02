#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runCommand } from "../packages/core/src/execution.mjs";
import { createPayloadManifest, verifyPayloadManifest } from "../packages/core/src/payload-manifest.mjs";
import { validateSemgrepMacosArm64Lock } from "../packages/core/src/engine-payload.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
/** @typedef {{ file: string, sha256: string }} Wheel */
/** @typedef {{ python: { sha256: string }, wheelhouse: { wheels: Wheel[] } }} SemgrepBuildLock */
const lock = /** @type {SemgrepBuildLock} */ (validateSemgrepMacosArm64Lock(JSON.parse(await fsp.readFile(path.join(root, "engines/semgrep-macos-arm64.lock.json"), "utf8"))));

function option(name) {
  const index = process.argv.indexOf(name);
  if (index < 0 || index + 1 >= process.argv.length || process.argv[index + 1].startsWith("--")) throw new Error(`Missing ${name}.`);
  return process.argv[index + 1];
}
function noUnknownOptions() {
  const allowed = new Set(["--python-archive", "--wheelhouse", "--output"]);
  for (let index = 2; index < process.argv.length; index += 2) if (!allowed.has(process.argv[index])) throw new Error("Unknown bundled-engine option.");
  if ((process.argv.length - 2) % 2) throw new Error("Bundled-engine options require values.");
}
async function hash(file) {
  return new Promise((resolve, reject) => {
    const digest = crypto.createHash("sha256"), stream = fs.createReadStream(file, { highWaterMark: 1_048_576 });
    stream.on("data", (chunk) => digest.update(chunk)); stream.once("error", reject); stream.once("end", () => resolve(digest.digest("hex")));
  });
}
function safeTarPath(value) {
  return /^python(?:\/(?!\.\.?$)[A-Za-z0-9_.+-]+)*\/?$/.test(value) && !value.includes("//") && !value.includes("\\");
}
function withinPayload(relative, target) {
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(relative), target));
  return resolved === "python" || resolved.startsWith("python/");
}
async function tar(args, cwd) {
  const result = await runCommand({ command: "/usr/bin/tar", args, cwd, timeoutMs: 120_000, maxOutputBytes: 8_000_000 });
  if (!result.ok) throw new Error("Archive inspection or extraction failed.");
  return result.stdoutBuffer.toString("utf8");
}
async function inspectArchive(archive) {
  const cwd = path.dirname(archive);
  const names = (await tar(["-tzf", archive], cwd)).trim().split("\n").filter(Boolean);
  if (!names.length || names.length > 20_000 || names.some((name) => !safeTarPath(name))) throw new Error("Python archive contains an unsafe or excessive path.");
  const detail = (await tar(["-tvzf", archive], cwd)).trim().split("\n").filter(Boolean);
  if (detail.length !== names.length) throw new Error("Python archive listing is inconsistent.");
  const detailedNames = new Set();
  for (const line of detail) {
    const type = line[0];
    if (!new Set(["-", "d", "l"]).has(type)) throw new Error("Python archive contains an unsupported special entry.");
    const marker = line.indexOf(" python/");
    if (marker < 0) throw new Error("Python archive verbose listing is not confined.");
    const tail = line.slice(marker + 1);
    const [name, target, ...extra] = tail.split(" -> ");
    if (extra.length || !safeTarPath(name)) throw new Error("Python archive contains an unsafe entry.");
    if (type === "l" && (typeof target !== "string" || !target || path.posix.isAbsolute(target) || !withinPayload(name, target))) throw new Error("Python archive contains an escaping symbolic link.");
    if (type !== "l" && target !== undefined) throw new Error("Python archive contains an unexpected link target.");
    detailedNames.add(name);
  }
  if (detailedNames.size !== names.length || names.some((name) => !detailedNames.has(name))) throw new Error("Python archive listing paths disagree.");
}
async function verifyWheelhouse(directory) {
  const expected = new Map(lock.wheelhouse.wheels.map((wheel) => [wheel.file, wheel.sha256]));
  const entries = await fsp.readdir(directory, { withFileTypes: true });
  if (entries.length !== expected.size || entries.some((entry) => !entry.isFile() || !expected.has(entry.name))) throw new Error("Wheelhouse does not exactly match the reviewed lock.");
  for (const [file, digest] of expected) if (await hash(path.join(directory, file)) !== digest) throw new Error(`Wheelhouse hash mismatch: ${file}`);
}
function requirements(directory) { return lock.wheelhouse.wheels.map((wheel) => `${pathToFileURL(path.join(directory, wheel.file)).href} --hash=sha256:${wheel.sha256}`).join("\n") + "\n"; }

noUnknownOptions();
const archive = path.resolve(option("--python-archive"));
const wheelhouse = path.resolve(option("--wheelhouse"));
const output = path.resolve(option("--output"));
if (output === path.parse(output).root || await fsp.lstat(output).then(() => true, (error) => error.code === "ENOENT" ? false : Promise.reject(error))) throw new Error("Output must be a new, non-root engine-bundle directory.");
if ((await hash(archive)) !== lock.python.sha256) throw new Error("Python archive hash does not match the reviewed lock.");
await inspectArchive(archive); await verifyWheelhouse(wheelhouse);
const parent = await fsp.realpath(path.dirname(output));
const staging = await fsp.mkdtemp(path.join(parent, ".security-gate-engine-"));
let published = false;
try {
  await fsp.chmod(staging, 0o700);
  await tar(["-xzf", archive, "-C", staging], parent);
  const runtime = path.join(staging, "python"), bundle = path.join(staging, "bundle"), payload = path.join(bundle, "payload");
  const runtimeStat = await fsp.lstat(runtime);
  if (!runtimeStat.isDirectory() || runtimeStat.isSymbolicLink()) throw new Error("Python archive did not create the expected runtime root.");
  await fsp.mkdir(bundle, { mode: 0o700 });
  await fsp.cp(runtime, payload, { recursive: true, dereference: false, verbatimSymlinks: true, errorOnExist: true });
  const python = path.join(payload, "bin/python3.12");
  const home = path.join(staging, "home"); await fsp.mkdir(home, { mode: 0o700 });
  const requirementsFile = path.join(staging, "requirements.lock"); await fsp.writeFile(requirementsFile, requirements(wheelhouse), { mode: 0o600 });
  const install = await runCommand({ command: python, args: ["-m", "pip", "install", "--no-index", "--no-deps", "--no-compile", "--require-hashes", "--find-links", wheelhouse, "-r", requirementsFile], cwd: staging,
    env: { HOME: home, PIP_NO_CACHE_DIR: "1", PYTHONDONTWRITEBYTECODE: "1" }, timeoutMs: 300_000, maxOutputBytes: 4_000_000 });
  if (!install.ok) throw new Error(`Offline Semgrep wheel installation failed: ${install.stderr.trim().slice(0, 2000) || "no diagnostic output"}`);
  const launcher = path.join(payload, "bin/security-gate-semgrep");
  await fsp.writeFile(launcher, "#!/bin/sh\nset -eu\nengine_root=$(CDPATH= cd -- \"$(dirname -- \"$0\")/..\" && pwd -P)\ncert=\"$engine_root/lib/python3.12/site-packages/certifi/cacert.pem\"\n[ -r \"$cert\" ] || { echo \"Security Gate bundled certificate bundle is missing.\" >&2; exit 126; }\nexport SSL_CERT_FILE=\"$cert\"\nexport PYTHONDONTWRITEBYTECODE=1\nexec \"$engine_root/bin/python3.12\" \"$engine_root/lib/python3.12/site-packages/semgrep/console_scripts/pysemgrep.py\" \"$@\"\n", { mode: 0o755 });
  const manifest = await createPayloadManifest({ root: payload });
  await fsp.writeFile(path.join(bundle, "payload-manifest.json"), JSON.stringify(manifest, null, 2) + "\n", { mode: 0o600 });
  await verifyPayloadManifest({ root: payload, manifest });
  await fsp.rename(bundle, output); published = true;
  process.stdout.write(JSON.stringify({ output, manifest_sha256: manifest.manifest_sha256, entries: manifest.entries.length, total_bytes: manifest.total_bytes }, null, 2) + "\n");
} finally {
  if (!published) await fsp.rm(staging, { recursive: true, force: true });
  else await fsp.rm(staging, { recursive: true, force: true });
}
