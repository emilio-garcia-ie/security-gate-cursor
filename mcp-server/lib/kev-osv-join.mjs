/**
 * CVE-level overlap between CISA KEV catalog and OSV npm query snapshots.
 * Heuristic only: matches CVE identifiers; not vendor/product reachability analysis.
 */

const CVE_PATTERN = /^CVE-\d{4}-\d+$/i;

/** @param {unknown} s */
export function normalizeCve(s) {
  if (typeof s !== "string") return null;
  const t = s.trim().toUpperCase();
  return CVE_PATTERN.test(t) ? t : null;
}

/** @param {any} v */
export function extractCvesFromOsvVuln(v) {
  if (!v || typeof v !== "object") return [];
  /** @type {string[]} */
  const out = [];
  const push = (x) => {
    const n = normalizeCve(x);
    if (n) out.push(n);
  };
  if (typeof v.id === "string") push(v.id);
  if (Array.isArray(v.aliases)) {
    for (const a of v.aliases) {
      if (typeof a === "string") push(a);
    }
  }
  return [...new Set(out)];
}

/** Related identifiers are context only. They must never establish KEV identity. */
export function relatedIdentifiersFromOsvVuln(v) {
  if (!v || typeof v !== "object" || !Array.isArray(v.related)) return [];
  return v.related.map((related) => typeof related === "string" ? related : related?.id).filter((id) => typeof id === "string");
}

/**
 * @param {unknown[]} vulns
 * @param {number} maxVulns
 * @returns {string[]}
 */
export function collectCvesFromOsvVulnsList(vulns, maxVulns) {
  const list = Array.isArray(vulns) ? vulns.slice(0, Math.max(0, maxVulns)) : [];
  const set = new Set();
  for (const v of list) {
    for (const c of extractCvesFromOsvVuln(v)) set.add(c);
  }
  return [...set].sort();
}

/** @param {Record<string, unknown> | null | undefined} kev */
export function kevCveSetFromCatalog(kev) {
  const set = new Set();
  const vulns = kev && typeof kev === "object" && Array.isArray(kev.vulnerabilities) ? kev.vulnerabilities : [];
  for (const row of vulns) {
    if (!row || typeof row !== "object") continue;
    const id = "cveID" in row ? row.cveID : "cveId" in row ? row.cveId : null;
    const n = normalizeCve(typeof id === "string" ? id : null);
    if (n) set.add(n);
  }
  return set;
}

/**
 * @param {Record<string, unknown> | null | undefined} kev
 * @param {Array<Record<string, unknown>>} osvRows
 */
export function buildKevOsvIntersections(kev, osvRows) {
  const kevSet = kevCveSetFromCatalog(kev);
  /** @type {Array<{ name: string; version: string; kevCves: string[]; sampleVulns: unknown[] }>} */
  const intersections = [];
  for (const row of osvRows || []) {
    if (!row || typeof row !== "object" || row.error || typeof row.name !== "string") continue;
    const cves = Array.isArray(row.cvesFromOsv) ? row.cvesFromOsv.filter((c) => typeof c === "string") : [];
    const kevCves = [...new Set(cves.map((c) => normalizeCve(c)).filter(Boolean))].filter((c) => kevSet.has(c));
    if (kevCves.length === 0) continue;
    const sample = Array.isArray(row.sample) ? row.sample : [];
    intersections.push({
      name: row.name,
      version: String(row.version ?? ""),
      kevCves: kevCves.sort(),
      sampleVulns: sample
    });
  }
  return intersections;
}

/**
 * @param {Record<string, unknown> | null | undefined} kev
 * @param {Array<Record<string, unknown>>} osvRows
 * @param {{ hasOsvCache?: boolean }} [opts] - when omitted, `hasOsvCache` defaults to whether `osvRows` is non-empty.
 */
export function actFirstMarkdownLines(kev, osvRows, opts = {}) {
  const hasOsvCache =
    typeof opts.hasOsvCache === "boolean" ? opts.hasOsvCache : (osvRows?.length ?? 0) > 0;
  const lines = [];
  lines.push("### Act first: npm dependencies overlapping CISA KEV (CVE match)");
  if (!kev || (typeof kev === "object" && "error" in kev && kev.error)) {
    lines.push("- **Skipped:** no valid `kev.json` on disk. Run `intel_refresh` after network access to CISA.");
    lines.push("");
    return lines;
  }
  if (!hasOsvCache || !osvRows?.length) {
    lines.push(
      "- **Skipped:** no OSV cache rows. Run `intel_refresh` with a workspace that has `package.json` npm dependencies."
    );
    lines.push("");
    return lines;
  }
  const hits = buildKevOsvIntersections(kev, osvRows);
  if (hits.length === 0) {
    lines.push(
      "- **No overlap** in this snapshot: none of the CVE identifiers extracted from OSV responses (capped per package in `intel_refresh`) appear in the cached CISA KEV CVE set. This does **not** prove the workspace is clean — coverage is limited by `maxPackages`, per-package OSV vuln cap, and OSV response shape."
    );
    lines.push("");
    return lines;
  }
  lines.push(
    `- **${hits.length}** package(s) in the OSV subset have at least one CVE that also appears in the cached KEV catalog (CVE id match only; not vendor/product correlation or reachability).`
  );
  for (const h of hits) {
    const cveList = h.kevCves.join(", ");
    const links = [];
    for (const sv of h.sampleVulns || []) {
      if (!sv || typeof sv !== "object") continue;
      const id = "id" in sv && typeof sv.id === "string" ? sv.id : "";
      if (id && !normalizeCve(id)) {
        links.push(`[${id}](https://osv.dev/vulnerability/${encodeURIComponent(id)})`);
      }
    }
    const linkSuffix = links.length ? ` — OSV records: ${links.join(", ")}` : "";
    lines.push(`- **${h.name}** @ \`${h.version}\`: **KEV ∩ OSV CVEs:** \`${cveList}\`${linkSuffix}`);
  }
  lines.push("");
  return lines;
}
