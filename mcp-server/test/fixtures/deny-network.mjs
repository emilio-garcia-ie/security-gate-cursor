import fs from "node:fs/promises";
// Test-only preload: fail before any actual HTTP request and record attempted fetches.
globalThis.fetch = async () => {
  await fs.appendFile(process.env.SECURITY_GATE_TEST_NETWORK_LOG, "fetch attempted\n");
  throw new Error("Network disabled by test fixture.");
};
