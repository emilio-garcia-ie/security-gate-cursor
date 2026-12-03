#!/usr/bin/env node
import { checkWorkspace, recheckWorkspace, readRun } from "@security-gate/core/workflow";
import { renderReport } from "@security-gate/core";
import { auditDependenciesForCheck, combinedExitCode } from "@security-gate/core/dependency-audit";
import { checkMaliciousPackagesForCheck } from "@security-gate/core/malicious-packages";
import { checkAgentSecurityForCheck } from "@security-gate/core/agent-security";
import { issueAuthorizationReceipt, labComposeBinding, LAB_NETWORK_DESTINATIONS } from "@security-gate/core/authorization";
import { createInterface } from "node:readline/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { probePackagedMcp } from "../src/doctor.mjs";
import { readArtifact } from "../src/artifact.mjs";
import { installCursor, upgradeCursor, repairCursor, uninstallCursor, recoverCursor } from "../src/lifecycle.mjs";
import { installHook, uninstallHook, hookStatus, gateExitCode, gateSummary, gateIndexProblem } from "../src/git-hook.mjs";

function usage() {
  return "Usage: security-gate <setup|upgrade|repair|uninstall|recover|doctor|check|recheck|report|authorize|hook> [--json]\nCheck/recheck: [--dependencies [--allow-network] [--guarddog]] also checks declared dependencies for advisories and malicious packages; it contacts outside services only with --allow-network. [--agents] also checks the workspace's AI-agent setup (MCP configuration, agent instruction files, agent permissions); it reads local files only unless --dependencies --allow-network is also given.\nSetup/upgrade/repair: --host cursor [--artifact PATH] [--install-root EXISTING_DIRECTORY] [--dry-run]\nUninstall: --host cursor [--install-root EXISTING_DIRECTORY] [--dry-run]\nRecover: --host cursor --transaction PATH [--install-root EXISTING_DIRECTORY] [--dry-run]\nDoctor: [--artifact PATH]. Check: [--scope changes|staged|workspace] [--workspace PATH] [--gate]. Recheck/report: --run RUN_ID [--workspace PATH] [--format md|json|html].\nCheck --gate: commit-gate exit codes for the code check only (0 allowed, 1 findings, 2 check incomplete) with a short summary on stderr; not valid with --dependencies or --agents.\nHook: hook install|uninstall|status [--workspace PATH] [--json] manages a git pre-commit hook that runs `check --scope staged --gate`. `git commit --no-verify` bypasses it.";
}

function options(argv) {
  const parsed = {};
  for (let index = 0; index < argv.length; index += 1) {
    if (!argv[index].startsWith("--")) throw new Error("Unexpected positional argument.");
    const key = argv[index].slice(2);
    if (Object.hasOwn(parsed, key)) throw new Error(`Duplicate option --${key}.`);
    if (["json", "dry-run", "dependencies", "allow-network", "guarddog", "gate", "agents"].includes(key)) { parsed[key] = true; continue; }
    if (!["scope", "run", "format", "workspace", "kind", "operation", "target", "files", "provider", "network", "ttl", "disposable-target", "host", "artifact", "install-root", "transaction"].includes(key)) throw new Error(`Unknown option --${key}.`);
    const value = argv[index + 1];
    if (!value || value.startsWith("--")) throw new Error(`Missing value for --${key}.`);
    parsed[key] = value;
    index += 1;
  }
  return parsed;
}

const [command, ...rest] = process.argv.slice(2);
// `hook` is the only command with a positional action: hook install|uninstall|status.
const hookAction = command === "hook" && rest[0] && !rest[0].startsWith("--") ? rest[0] : undefined;
const argv = hookAction ? rest.slice(1) : rest;

try {
  const args = options(argv);
  const commandOptions = {
    doctor: ["json", "artifact"], setup: ["json", "artifact", "host", "install-root", "dry-run"],
    upgrade: ["json", "artifact", "host", "install-root", "dry-run"], repair: ["json", "artifact", "host", "install-root", "dry-run"],
    uninstall: ["json", "host", "install-root", "dry-run"], recover: ["json", "host", "install-root", "dry-run", "transaction"],
    check: ["json", "workspace", "scope", "dependencies", "allow-network", "guarddog", "gate", "agents"], recheck: ["json", "workspace", "run", "dependencies", "allow-network", "guarddog", "agents"], report: ["json", "workspace", "run", "format"],
    authorize: ["json", "workspace", "kind", "operation", "target", "files", "provider", "network", "ttl", "disposable-target"],
    hook: ["json", "workspace"]
  };
  for (const key of Object.keys(args)) if (!commandOptions[command]?.includes(key)) throw new Error(`Option --${key} is not valid for ${command}.`);
  const workspaceRoot = args.workspace ?? process.cwd();
  if ((args["allow-network"] || args.guarddog) && !args.dependencies) throw new Error("--allow-network and --guarddog apply only with --dependencies.");
  if (args.gate && (args.dependencies || args.agents)) throw new Error("--gate runs the local code check only and cannot be combined with --dependencies or --agents.");
  // Optional and separate: the audit never changes the code check's own state or verdict.
  const withDependencyAudit = async (result) => {
    if (args.agents) result.agent_security = await checkAgentSecurityForCheck({ workspaceRoot, networkAllowed: args.dependencies === true && args["allow-network"] === true });
    if (!args.dependencies) return;
    result.dependency_audit = await auditDependenciesForCheck({ workspaceRoot, networkAllowed: args["allow-network"] === true });
    result.malicious_packages = await checkMaliciousPackagesForCheck({ workspaceRoot, networkAllowed: args["allow-network"] === true, guarddog: args.guarddog === true });
  };
  const defaultArtifact = typeof SECURITY_GATE_BUNDLED !== "undefined" && SECURITY_GATE_BUNDLED
    ? fileURLToPath(new URL("../../", import.meta.url)) : fileURLToPath(new URL("../../../dist/cursor/", import.meta.url));
  const bundledExecutable = async () => {
    if (!(typeof SECURITY_GATE_BUNDLED !== "undefined" && SECURITY_GATE_BUNDLED)) return undefined;
    const artifact = await readArtifact(path.resolve(defaultArtifact), { installed: true });
    return artifact.engine ? path.join(artifact.engine.root, artifact.engine.manifest.executable) : undefined;
  };
  if (command === "doctor") {
    const artifact = await readArtifact(path.resolve(args.artifact ?? defaultArtifact), { installed: true });
    const output = await probePackagedMcp({ entrypoint: path.join(artifact.root, "dist/mcp/index.mjs"), rulesetSha256: artifact.manifest.files["dist/rules/default.yml"].sha256 });
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    process.exitCode = output.state === "ready" ? 0 : 2;
  } else if (["setup", "upgrade", "repair", "uninstall", "recover"].includes(command)) {
    if (args.host !== "cursor") throw new Error(`${command} requires --host cursor. Other hosts are not supported.`);
    if (command === "recover" && !args.transaction) throw new Error("Recovery requires --transaction PATH from the interrupted operation's evidence.");
    const perform = { setup: installCursor, upgrade: upgradeCursor, repair: repairCursor, uninstall: uninstallCursor, recover: recoverCursor }[command];
    const output = await perform({ artifactRoot: path.resolve(args.artifact ?? defaultArtifact),
      installRoot: path.resolve(args["install-root"] ?? path.join(os.homedir(), ".cursor/plugins/local")), dryRun: args["dry-run"] === true,
      ...(args.transaction ? { transactionDir: path.resolve(args.transaction) } : {}) });
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    process.exitCode = ["ready", "dry_run", "uninstalled", "recovered"].includes(output.state) ? 0 : 2;
  } else if (command === "check") {
    const scope = args.scope ?? "changes";
    // A commit made from a temporary index would be checked against the wrong content: fail closed.
    const indexProblem = args.gate && scope === "staged" ? await gateIndexProblem({ workspaceRoot }) : null;
    if (indexProblem) {
      process.stdout.write(`${JSON.stringify({ state: "blocked", verdict: "unknown", error: indexProblem }, null, 2)}\n`);
      process.stderr.write(`${indexProblem}\n`);
      process.exitCode = 2;
    } else {
      const result = /** @type {any} */ (await checkWorkspace({ workspaceRoot, scope, executable: await bundledExecutable() }));
      await withDependencyAudit(result);
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      if (args.gate) process.stderr.write(gateSummary(result));
      process.exitCode = args.gate ? gateExitCode(result) : combinedExitCode(result, result.dependency_audit, result.malicious_packages, result.agent_security);
    }
  } else if (command === "recheck") {
    if (!args.run) throw new Error("recheck requires --run RUN_ID.");
    const result = /** @type {any} */ (await recheckWorkspace({ workspaceRoot, runId: args.run, executable: await bundledExecutable() }));
    await withDependencyAudit(result);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    process.exitCode = combinedExitCode(result, result.dependency_audit, result.malicious_packages, result.agent_security);
  } else if (command === "report") {
    if (!args.run) throw new Error("report requires --run RUN_ID.");
    const format = args.format ?? "md";
    process.stdout.write(renderReport(await readRun(workspaceRoot, args.run), format));
  } else if (command === "hook") {
    if (!["install", "uninstall", "status"].includes(hookAction)) throw new Error("hook requires an action: install, uninstall or status.");
    const output = hookAction === "install" ? await installHook({ workspaceRoot, cliEntry: fileURLToPath(import.meta.url) })
      : hookAction === "uninstall" ? await uninstallHook({ workspaceRoot }) : await hookStatus({ workspaceRoot });
    if (args.json) process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    else (output.state === "refused" ? process.stderr : process.stdout).write(`Security Gate: ${output.message}\n`);
    process.exitCode = output.state === "refused" ? 2 : 0;
  } else if (command === "authorize") {
    const operation = args.operation ?? ({ dynamic: "shannon_pentest", "external-ai": "deepsec_scan", lab: "lab_start" }[args.kind]);
    if (!operation) throw new Error("authorize requires --operation or --kind dynamic|external-ai|lab.");
    const split = (value) => value ? value.split(",").filter(Boolean) : [];
    // For a pentest the only consented destination is the loopback target itself.
    if (operation === "shannon_pentest" && !args.network && args.target) {
      try { args.network = new URL(args.target).hostname.replace(/^\[|\]$/g, ""); } catch { /* Rejected with a clear message below. */ }
    }
    if (operation === "lab_start") {
      if (args.target || args.network || args.files || args.provider) throw new Error("Lab authorization takes no --target, --network, --files or --provider; it binds the shipped Compose definition.");
      try { args.target = await labComposeBinding(fileURLToPath(new URL("../../../", import.meta.url))); }
      catch { throw new Error("The lab Compose definition is not available in this install. The lab runs only from a source checkout."); }
      args.network = LAB_NETWORK_DESTINATIONS.join(",");
    }
    const { receipt, receiptPath } = await issueAuthorizationReceipt({
      workspaceRoot, operation, target: args.target ?? null, fileManifest: split(args.files), provider: args.provider ?? null,
      networkDestinations: split(args.network), ttlMs: args.ttl ? Number(args.ttl) * 1000 : undefined,
      disposableTarget: args["disposable-target"] === "true",
      confirm: async (disclosure) => {
        process.stdout.write(JSON.stringify(disclosure, null, 2) + "\n");
        const terminal = createInterface({ input: process.stdin, output: process.stdout });
        try { return await terminal.question("Type AUTHORIZE to confirm this exact action: ") === "AUTHORIZE"; }
        finally { terminal.close(); }
      }
    });
    process.stdout.write(`${JSON.stringify({ receipt_id: receipt.receipt_id, operation: receipt.operation, expires_at: receipt.expires_at, receipt_path: receiptPath }, null, 2)}\n`);
  } else {
    throw new Error(usage());
  }
} catch (error) {
  if (argv.includes("--json")) process.stdout.write(`${JSON.stringify({ state: "failed", verdict: "unknown", error: error.message, usage: usage() }, null, 2)}\n`);
  else process.stderr.write(`Security Gate: ${error.message}\n${usage()}\n`);
  process.exitCode = 2;
}
