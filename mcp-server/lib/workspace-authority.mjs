import path from "node:path";
import { canonicalRoot } from "../../packages/core/src/paths.mjs";

export class WorkspaceAuthorityError extends Error {
  constructor(message = "This Security Gate server has no trusted host workspace. Configure an absolute SECURITY_GATE_WORKSPACE value from the host before checking a workspace.") {
    super(message);
    this.name = "WorkspaceAuthorityError";
  }
}

/** A configuration variable the host left as literal text, such as "${workspaceFolder}". */
const UNEXPANDED = /^\$\{[^}]*\}$/;

/**
 * SECURITY_GATE_WORKSPACE comes first. Cursor 3.x starts some server processes without
 * expanding "${workspaceFolder}", but sets WORKSPACE_FOLDER_PATHS itself in every process
 * (observed on Cursor 3.32, macOS). That value is used only when SECURITY_GATE_WORKSPACE is
 * missing or unexpanded, and only if it is one existing folder; several folders do not
 * resolve and stay refused.
 */
function hostWorkspaceValue(environment) {
  const configured = environment?.SECURITY_GATE_WORKSPACE;
  if (typeof configured === "string" && configured.length > 0 && !UNEXPANDED.test(configured)) return configured;
  const cursor = environment?.WORKSPACE_FOLDER_PATHS;
  return typeof cursor === "string" && cursor.length > 0 ? cursor : configured;
}

/**
 * The host owns this environment value. Tool-call arguments can select only the
 * same canonical root, never widen the server's filesystem authority.
 */
export async function loadWorkspaceAuthority(environment = process.env) {
  const raw = hostWorkspaceValue(environment);
  if (typeof raw !== "string" || raw.length === 0) {
    return { root: null, error: "No trusted host workspace is configured." };
  }
  if (raw.length > 4096 || raw.trim() !== raw || raw.includes("\0") || !path.isAbsolute(raw)) {
    return { root: null, error: "The trusted host workspace configuration is invalid." };
  }
  try {
    return { root: await canonicalRoot(raw), error: null };
  } catch {
    return { root: null, error: "The trusted host workspace could not be safely resolved." };
  }
}

export async function resolveAuthorizedWorkspace(authority, input) {
  if (!authority?.root) throw new WorkspaceAuthorityError(authority?.error);
  const requested = input?.workspaceRoot;
  if (requested === undefined || requested === null || requested === "") return authority.root;
  if (typeof requested !== "string" || requested.length > 4096 || requested.trim() !== requested || requested.includes("\0") || !path.isAbsolute(requested)) {
    throw new WorkspaceAuthorityError("The requested workspace must be an absolute path matching the trusted host workspace.");
  }
  let canonicalRequested;
  try {
    canonicalRequested = await canonicalRoot(requested);
  } catch {
    throw new WorkspaceAuthorityError("The requested workspace could not be safely resolved.");
  }
  if (canonicalRequested !== authority.root) {
    throw new WorkspaceAuthorityError("The requested workspace does not match the trusted host workspace.");
  }
  return authority.root;
}
