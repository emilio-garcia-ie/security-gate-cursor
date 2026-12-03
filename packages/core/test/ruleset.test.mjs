import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import { DEFAULT_RULESET, rulesetApplicability, runSemgrepCommand } from "../src/semgrep.mjs";
import { createPrivateTempDir, removePrivateTempDir } from "../src/paths.mjs";
import { runCommand } from "../src/execution.mjs";
import { RULESET_CASES } from "./fixtures/ruleset-cases.mjs";

const text = await fs.readFile(DEFAULT_RULESET, "utf8");
const ruleIds = [...text.matchAll(/^\s*-\s+id:\s*(\S+)\s*$/gm)].map((match) => match[1]);

test("every bundled rule is named, described and has a vulnerable and a safe case", () => {
  assert.ok(ruleIds.length >= 45);
  assert.equal(new Set(ruleIds).size, ruleIds.length);
  for (const id of ruleIds) assert.match(id, /^security-gate-[a-z0-9-]+$/);
  assert.equal((text.match(/^\s{4}severity:\s*(ERROR|WARNING)\s*$/gm) ?? []).length, ruleIds.length);
  assert.equal((text.match(/^\s{4}message:\s*\S.{30,}$/gm) ?? []).length, ruleIds.length);
  assert.deepEqual([...new Set(RULESET_CASES.map((item) => item.rule))].sort(), [...ruleIds].sort());
  for (const item of RULESET_CASES) assert.ok((["js", "ts", "py", "go", "php", "java"].includes(item.file) || /^[\w.-]+(\/[\w.-]+)*$/.test(item.path ?? "")) && item.vulnerable && item.safe);
});

test("the ruleset names its languages so non-code files can be told apart from scan failures", () => {
  const applicability = rulesetApplicability(text);
  // Secret rules read every text file, so no selected file can be "not applicable" with this ruleset.
  assert.equal(applicability.all, true);
  assert.deepEqual([...applicability.extensions].sort(), [".cjs", ".dockerfile", ".go", ".java", ".js", ".jsx", ".mjs", ".php", ".py", ".pyi", ".ts", ".tsx", ".yaml", ".yml"]);
  assert.deepEqual([...applicability.names], ["Dockerfile"]);
  assert.doesNotMatch(text, /https?:\/\/semgrep\.dev|r\/[a-z]+\./);
});

/** Without Semgrep this test is skipped, and `npm test` refuses skipped tests. CI installs the pinned engine. */
async function semgrepAvailable() {
  try { return (await runSemgrepCommand({ command: "semgrep", args: ["scan", "--version", "--disable-version-check"], cwd: process.cwd(), timeoutMs: 10_000, maxOutputBytes: 4096 })).ok; }
  catch { return false; }
}

test("real Semgrep reports each vulnerable case with its rule and nothing in any safe case", { skip: !(await semgrepAvailable()) && "Semgrep is not installed" }, async () => {
  const root = await createPrivateTempDir();
  try {
    const files = [];
    for (const [index, item] of RULESET_CASES.entries()) for (const kind of ["vulnerable", "safe"]) {
      // A case with a path keeps its exact file name (Dockerfile, .env, a workflow) in its own folder.
      const name = item.path ? `${kind}-${String(index).padStart(2, "0")}/${item.path}` : `${kind}-${String(index).padStart(2, "0")}.${item.file}`;
      await fs.mkdir(path.dirname(path.join(root, name)), { recursive: true });
      await fs.writeFile(path.join(root, name), item[kind]);
      files.push({ name, kind, rule: item.rule });
    }
    const execution = await runSemgrepCommand({ command: "semgrep", cwd: root, timeoutMs: 110_000, maxOutputBytes: 8_000_000,
      args: ["scan", "--config", DEFAULT_RULESET, "--json", "--quiet", "--metrics=off", "--disable-version-check", "--", ...files.map((file) => file.name)] }, { runner: runCommand });
    const report = JSON.parse(execution.stdout);
    assert.deepEqual(report.errors, []);
    assert.equal(report.paths.scanned.length, files.length);
    const hits = new Map();
    for (const result of report.results) hits.set(result.path, [...(hits.get(result.path) ?? []), result.check_id.split(".").pop()]);
    const problems = [];
    for (const file of files) {
      const found = hits.get(file.name) ?? [];
      if (file.kind === "vulnerable" && !found.includes(file.rule)) problems.push(`${file.rule} missed its vulnerable case ${file.name}; found: ${found.join(", ") || "nothing"}`);
      if (file.kind === "safe" && found.length) problems.push(`safe case ${file.name} for ${file.rule} was flagged by: ${found.join(", ")}`);
    }
    assert.deepEqual(problems, []);
  } finally { await removePrivateTempDir(root); }
});
