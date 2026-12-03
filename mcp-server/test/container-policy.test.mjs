import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("experimental lab cannot start by default and has least-privilege compose controls", async () => {
  const compose = await fs.readFile(path.join(repository, "docker-compose.lab.yml"), "utf8");
  for (const service of ["semgrep-lab", "crucible-lab"]) {
    const section = new RegExp(`  ${service}:([\\s\\S]*?)(?=\\n  [a-z-]+:|\\nnetworks:)`).exec(compose)?.[1] ?? "";
    assert.match(section, /profiles:\s*\["unsupported-experimental"\]/);
    assert.match(section, /read_only:\s*true/);
    assert.match(section, /cap_drop:\s*\["ALL"\]/);
    assert.match(section, /no-new-privileges:true/);
    assert.match(section, /pids_limit:\s*64/);
    assert.match(section, /mem_limit:\s*512m/);
    assert.match(section, /read_only:\s*true/);
  }
  assert.match(compose, /networks:\n  lab:\n    driver: bridge\n    internal: true/);
  assert.match(compose, /only when the project policy allows `lab` and the user issued a one-time\n# receipt/);
});
