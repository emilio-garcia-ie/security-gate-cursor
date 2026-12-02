import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeCve,
  extractCvesFromOsvVuln,
  relatedIdentifiersFromOsvVuln,
  collectCvesFromOsvVulnsList,
  kevCveSetFromCatalog,
  buildKevOsvIntersections,
  actFirstMarkdownLines
} from "../lib/kev-osv-join.mjs";

test("normalizeCve accepts standard ids", () => {
  assert.equal(normalizeCve("CVE-2023-44487"), "CVE-2023-44487");
  assert.equal(normalizeCve("  cve-2021-12345  "), "CVE-2021-12345");
  assert.equal(normalizeCve("GHSA-xxxx"), null);
});

test("extractCvesFromOsvVuln uses only OSV identity fields", () => {
  assert.deepEqual(
    extractCvesFromOsvVuln({
      id: "GHSA-abc",
      aliases: ["CVE-2024-1000", "CVE-2024-1000"]
    }),
    ["CVE-2024-1000"]
  );
  assert.deepEqual(
    extractCvesFromOsvVuln({
      id: "CVE-2020-1",
      related: [{ id: "CVE-2020-2" }, "CVE-2020-3"]
    }),
    ["CVE-2020-1"]
  );
  assert.deepEqual(relatedIdentifiersFromOsvVuln({ related: [{ id: "CVE-2020-2" }, "CVE-2020-3"] }), ["CVE-2020-2", "CVE-2020-3"]);
});

test("collectCvesFromOsvVulnsList respects cap", () => {
  const vulns = Array.from({ length: 10 }, (_, i) => ({ id: `CVE-2024-${1000 + i}` }));
  const got = collectCvesFromOsvVulnsList(vulns, 3);
  assert.equal(got.length, 3);
});

test("buildKevOsvIntersections finds overlap", () => {
  const kev = {
    vulnerabilities: [{ cveID: "CVE-2024-9999" }, { cveID: "CVE-2024-1000" }]
  };
  const osv = [
    {
      name: "left-pad",
      version: "1.0.0",
      cvesFromOsv: ["CVE-2024-1000", "CVE-2099-1"],
      sample: [{ id: "GHSA-zzz" }]
    },
    { name: "safe-pkg", version: "1.0.0", cvesFromOsv: ["CVE-2099-2"], sample: [] }
  ];
  const hits = buildKevOsvIntersections(kev, osv);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].name, "left-pad");
  assert.deepEqual(hits[0].kevCves, ["CVE-2024-1000"]);
});

test("actFirstMarkdownLines no overlap message", () => {
  const kev = { vulnerabilities: [{ cveID: "CVE-2024-1" }] };
  const osv = [{ name: "x", version: "1", cvesFromOsv: ["CVE-2024-2"], sample: [] }];
  const md = actFirstMarkdownLines(kev, osv).join("\n");
  assert.match(md, /### Act first:/);
  assert.match(md, /No overlap/);
});

test("actFirstMarkdownLines lists hits and OSV links", () => {
  const kev = { vulnerabilities: [{ cveID: "CVE-2024-1000" }] };
  const osv = [
    {
      name: "pkg",
      version: "2.0.0",
      cvesFromOsv: ["CVE-2024-1000"],
      sample: [{ id: "GHSA-abcd-1234" }]
    }
  ];
  const md = actFirstMarkdownLines(kev, osv).join("\n");
  assert.match(md, /pkg/);
  assert.match(md, /CVE-2024-1000/);
  assert.match(md, /osv\.dev\/vulnerability/);
});
