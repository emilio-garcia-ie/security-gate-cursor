import assert from "node:assert/strict";
import test from "node:test";
import { parseNpmPackageLock, queryOsvNpm, extractOsvCves } from "../src/intelligence.mjs";

const dependency = { name: "alpha", version: "1.2.3" };
const timestamp = "2026-09-06T00:00:00Z";
const response = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });

test("OSV rejects malformed entries, error payloads and malformed vulnerability lists", async () => {
  for (const entry of [null, [], "", { error: "unavailable" }, { vulns: null }, { vulns: {} }, { vulns: [null] }, { vulns: [{ id: "" }] }]) {
    const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async () => response({ results: [entry] }) });
    assert.equal(result.state, "partial", JSON.stringify(entry));
    assert.equal(result.coverage.errors, 1);
  }
});

test("OSV accepts the documented empty-object no-findings response", async () => {
  const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async () => response({ results: [{}] }) });
  assert.equal(result.state, "completed");
  assert.deepEqual(result.rows[0].vulns, []);
});

test("OSV fetches full records for alias identity and follows per-package pages", async () => {
  const calls = [];
  const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async (url, options) => {
    calls.push({ url, options });
    if (url.includes("/vulns/")) return response({ id: url.split("/").at(-1), modified: timestamp, aliases: ["CVE-2024-1000"], related: ["CVE-2024-9999"] });
    const query = JSON.parse(options.body).queries[0];
    return response({ results: [query.page_token ? { vulns: [{ id: "GHSA-second", modified: timestamp }] } : { vulns: [{ id: "GHSA-first", modified: timestamp }], next_page_token: "page-two" }] });
  } });
  assert.equal(result.state, "completed");
  assert.equal(result.rows[0].vulns.length, 2);
  assert.deepEqual(extractOsvCves(result.rows[0].vulns), ["CVE-2024-1000"]);
  assert.equal(calls.length, 4);
});

test("OSV retains known IDs when record hydration fails and reports incomplete evidence", async () => {
  const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async (url) => url.includes("/vulns/") ? new Response("unavailable", { status: 503 }) : response({ results: [{ vulns: [{ id: "GHSA-first", modified: timestamp }] }] }) });
  assert.equal(result.state, "partial");
  assert.equal(result.rows[0].vulns[0].id, "GHSA-first");
  assert.equal(result.rows[0].reachability, "not_assessed");
});

test("OSV timeout covers body reading after headers and bounds an ignoring fetch implementation", async () => {
  for (const fetchImpl of [async () => new Promise(() => {}), async () => new Response(new ReadableStream({ start() {} }))]) {
    const start = performance.now();
    const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, timeoutMs: 30, fetchImpl });
    assert.equal(result.state, "partial");
    assert.ok(performance.now() - start < 1000);
  }
});

test("OSV empty scope and non-boolean consent never send requests", async () => {
  for (const packages of [[], [dependency]]) {
    const result = await queryOsvNpm({ packages, networkAllowed: "true", fetchImpl: async () => { assert.fail("no network"); } });
    assert.notEqual(result.state, "completed");
  }
});

test("OSV input limits and exact versions are validated before network access", async () => {
  for (const extra of [{ batchSize: 0 }, { batchSize: -1 }, { batchSize: 10000 }, { timeoutMs: 0 }, { packages: [{ name: "alpha", version: "^1.2.3" }] }]) {
    await assert.rejects(() => queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async () => { assert.fail("must reject before request"); }, ...extra }));
  }
});

test("lockfiles reject ranges and distinguish nested versions from direct dependencies", () => {
  for (const lockfileVersion of [2, 3]) {
    const result = parseNpmPackageLock({ lockfileVersion, packages: {
      "": { dependencies: { alpha: "^1.0.0" } },
      "node_modules/alpha": { version: "1.2.3" },
      "node_modules/other/node_modules/alpha": { version: "2.3.4" },
      "node_modules/bad": { version: "^3.0.0" }
    } });
    assert.equal(result.state, "partial");
    assert.equal(result.packages.length, 2);
    assert.equal(result.packages.find((item) => item.version === "2.3.4").direct, false);
  }
});

test("OSV detects pagination loops and preserves earlier findings", async () => {
  const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, fetchImpl: async (url) => url.includes("/vulns/") ? response({ id: "GHSA-fixture", modified: timestamp }) : response({ results: [{ vulns: [{ id: "GHSA-fixture", modified: timestamp }], next_page_token: "repeated" }] }) });
  assert.equal(result.state, "partial");
  assert.equal(result.rows[0].vulns.length, 1);
  assert.equal(result.requests, 3);
});

test("OSV body overflow and aborted requests fail without a clean result", async () => {
  const result = await queryOsvNpm({ packages: [dependency], networkAllowed: true, maxResponseBytes: 20, fetchImpl: async () => response({ results: [{}], padding: "x".repeat(200) }) });
  assert.equal(result.state, "partial");
  const controller = new AbortController(); controller.abort();
  let calls = 0;
  const cancelled = await queryOsvNpm({ packages: [dependency], networkAllowed: true, signal: controller.signal, fetchImpl: async () => { calls++; return response({ results: [{}] }); } });
  assert.equal(cancelled.state, "cancelled");
  assert.equal(calls, 0);
});

test("npm aliases, optional and dev flags use lock identity while workspace links remain explicit", () => {
  const result = parseNpmPackageLock({ lockfileVersion: 3, packages: {
    "": { dependencies: { alias: "npm:@scope/actual@^1", local: "file:packages/local" } },
    "node_modules/alias": { name: "@scope/actual", version: "1.2.3", optional: true, dev: true },
    "node_modules/local": { link: true, resolved: "packages/local" },
    "packages/local": { version: "0.1.0", dependencies: { transitive: "^2" } },
    "node_modules/transitive": { version: "2.0.1" }
  } });
  assert.equal(result.state, "partial");
  assert.equal(result.skipped.length, 2);
  assert.deepEqual(result.packages[0], { name: "@scope/actual", version: "1.2.3", direct: true, path: "node_modules/alias", dev: true, optional: true });
  assert.equal(result.packages[1].direct, true);
});
