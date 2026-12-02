import { mkdir, stat } from "node:fs/promises";
import path from "node:path";
import { runCommand } from "../packages/core/src/execution.mjs";

const root = process.cwd();
const source = path.join(root, "native/macos/approval-helper/main.swift");
const output = path.join(root, "dist/native/security-gate-approval");
await stat(source);
await mkdir(path.dirname(output), { recursive: true });
const execution = await runCommand({ command: "swiftc", args: [source, "-framework", "Security", "-framework", "LocalAuthentication", "-framework", "CryptoKit", "-o", output], cwd: root, timeoutMs: 120000, maxOutputBytes: 200000 });
if (!execution.ok) throw new Error(execution.stderr || "Could not compile the macOS approval helper.");
console.log(`Compiled unsigned development helper: ${output}`);
