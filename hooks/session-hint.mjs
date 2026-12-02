#!/usr/bin/env node
// Advisory only: no probes, workspace reads, configuration writes or authorization decisions.
process.stderr.write('Security Gate: ask “check my changes”, or “doctor” to inspect readiness. No scan has run.\n');
process.stdout.write("{}\n", () => process.exit(0));
