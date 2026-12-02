import fs from "node:fs/promises";
// Fully local API responses, even when the tool's consent input is true.
globalThis.fetch = async (url) => {
  await fs.appendFile(process.env.SECURITY_GATE_TEST_NETWORK_LOG, new URL(url).hostname + "\n");
  const mode = process.env.SECURITY_GATE_TEST_INTEL_MODE;
  if (mode === "failure") throw new Error("Fixture network failure.");
  const now = new Date().toISOString();
  const body = url.includes("cisa.gov")
    ? { catalogVersion: "fixture", dateReleased: now, count: 1, vulnerabilities: [{ cveID: "CVE-2024-1234" }] }
    : url.includes("/vulns/") ? { id: "GHSA-fixture", modified: now, aliases: ["CVE-2024-1234"], related: ["CVE-2024-5678"] }
    : { results: [mode === "findings" ? { vulns: [{ id: "GHSA-fixture", modified: now }] } : {}] };
  return new Response(JSON.stringify(body));
};
