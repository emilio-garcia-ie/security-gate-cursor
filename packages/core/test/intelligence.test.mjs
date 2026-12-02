import assert from "node:assert/strict";
import test from "node:test";
import { extractOsvCves, parseNpmPackageLock, queryOsvNpm } from "../src/intelligence.mjs";

test("npm lock parsing uses installed exact versions, including transitive packages", () => {
  const parsed = parseNpmPackageLock({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { alpha: "^9.9.9" } },
      "node_modules/alpha": { version: "1.2.3", resolved: "https://registry.example/alpha.tgz" },
      "node_modules/alpha/node_modules/beta": { version: "4.5.6" },
      "node_modules/local": { version: "0.0.0", resolved: "file:../local" }
    }
  });
  assert.equal(parsed.state, "partial");
  assert.deepEqual(parsed.packages.map(({ name, version, direct }) => ({ name, version, direct })), [
    { name: "alpha", version: "1.2.3", direct: true },
    { name: "beta", version: "4.5.6", direct: false }
  ]);
});

test("OSV network access is explicit and requests exact names and versions only", async () => {
  let called = false;
  const blocked = await queryOsvNpm({ packages: [{ name: "alpha", version: "1.2.3" }], fetchImpl: async () => { called = true; } });
  assert.equal(blocked.state, "blocked");
  assert.equal(called, false);
  let payload;
  const completed = await queryOsvNpm({
    packages: [{ name: "alpha", version: "1.2.3" }],
    networkAllowed: true,
    fetchImpl: async (_url, options) => {
      payload = JSON.parse(options.body);
      return { ok: true, json: async () => ({ results: [{ vulns: [] }] }) };
    }
  });
  assert.equal(completed.state, "completed");
  assert.deepEqual(payload, { queries: [{ package: { ecosystem: "npm", name: "alpha" }, version: "1.2.3" }] });
});

test("malformed OSV output is partial rather than clean", async () => {
  const result = await queryOsvNpm({
    packages: [{ name: "alpha", version: "1.2.3" }], networkAllowed: true,
    fetchImpl: async () => ({ ok: true, json: async () => ({ results: [] }) })
  });
  assert.equal(result.state, "partial");
  assert.equal(result.coverage.errors, 1);
});

test("OSV related identifiers never establish CVE identity", () => {
  assert.deepEqual(extractOsvCves([{ id: "GHSA-123", aliases: ["CVE-2024-1000"], related: ["CVE-2024-9999"] }]), ["CVE-2024-1000"]);
});
