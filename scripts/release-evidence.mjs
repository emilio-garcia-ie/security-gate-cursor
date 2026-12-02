import { fileURLToPath } from "node:url";
import { collectReleaseEvidence } from "./lib/release-evidence.mjs";
try {
  if (process.argv.length !== 2) throw new Error("release:evidence accepts no options and uses this checkout only.");
  const result = await collectReleaseEvidence(fileURLToPath(new URL("../", import.meta.url)));
  console.log(JSON.stringify(result, null, 2));
} catch {
  console.error(JSON.stringify({ state: "failed", release_approved: false, error: "Release evidence could not be validated or written. Check the locked install, versions, artifact and confined output paths; no publication occurred." }));
  process.exitCode = 2;
}
