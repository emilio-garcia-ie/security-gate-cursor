import fs from "node:fs";
const [mode, marker] = process.argv.slice(2);
if (marker) fs.writeFileSync(marker, String(process.pid));
if (mode === "exit") { process.stderr.write("password=fixture-secret\n"); process.exit(7); }
if (mode === "overflow") process.stderr.write("x".repeat(100000));
if (mode === "malformed") process.stdout.write("not-json\n");
if (mode === "hang") process.on("SIGTERM", () => {});
setInterval(() => {}, 1000);
