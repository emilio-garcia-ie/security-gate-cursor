import { canonicalRoot } from "./paths.mjs";
import { readConfinedFile } from "./storage.mjs";

const MANIFESTS = ["package.json", "requirements.txt", "pyproject.toml", "go.mod", "Gemfile"];
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

/** Coarse hints only: no imports, resolution, installs, subprocesses or dynamic recommendations. */
export async function projectProfile(workspaceRoot) {
  const root = await canonicalRoot(workspaceRoot);
  const languages = new Set(), frameworks = new Set(), present = [];
  let agentic = false, web = false;
  for (const name of MANIFESTS) {
    const bytes = await readConfinedFile(root, name, { maxBytes: 1000000, optional: true });
    if (bytes === null) continue;
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    present.push(name);
    if (name === "package.json") {
      let pkg;
      try { pkg = JSON.parse(text); } catch { throw new Error("Malformed package.json."); }
      if (!object(pkg)) throw new Error("package.json must contain an object.");
      for (const field of ["dependencies", "devDependencies"]) {
        if (pkg[field] !== undefined && (!object(pkg[field]) || Object.values(pkg[field]).some((version) => typeof version !== "string"))) throw new Error("Invalid dependency metadata in package.json.");
      }
      languages.add("javascript");
      const keys = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }).map((key) => key.toLowerCase());
      for (const framework of ["next", "react", "express", "fastify"]) if (keys.includes(framework)) frameworks.add(framework);
      if (keys.some((key) => key.startsWith("@next/"))) frameworks.add("next");
      if (keys.some((key) => key.startsWith("react-") || key.startsWith("@react/"))) frameworks.add("react");
      if (keys.some((key) => key.startsWith("@nestjs/"))) frameworks.add("nestjs");
      if (keys.some((key) => key.startsWith("@modelcontextprotocol/"))) frameworks.add("mcp-sdk");
      if (keys.some((key) => key.includes("langchain"))) { frameworks.add("langchain"); agentic = true; }
    } else if (name === "requirements.txt" || name === "pyproject.toml") {
      languages.add("python");
      for (const framework of ["streamlit", "fastapi", "flask", "django"]) if (new RegExp(`\\b${framework}\\b`, "i").test(text)) frameworks.add(framework);
      if (/langchain/i.test(text)) agentic = true;
    } else languages.add(name === "go.mod" ? "go" : "ruby");
  }
  web = [...frameworks].some((framework) => ["next", "nestjs", "express", "fastify", "streamlit", "fastapi", "flask", "django"].includes(framework));
  return { workspaceRoot: ".", languages: [...languages], frameworks: [...frameworks], agentic, web,
    manifests_inspected: [...MANIFESTS], manifests_present: present, recommended_dynamic_engine: "none",
    limitations: ["Manifest hints are not resolved dependency or runtime evidence. Optional dynamic actions remain disabled."] };
}
