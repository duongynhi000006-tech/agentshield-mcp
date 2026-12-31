// Hardened defensive AI Agent & MCP server reference fixture (expected: 0 findings, score 100).
// Comments mentioning execSync, allowAllTools: true, or Access-Control-Allow-Origin: * are ignored by the lexer.
import fs from "node:fs";
import path from "node:path";

const ALLOWED_HOSTS = new Set(["docs.example.org"]);
const SANDBOX_ROOT = "/srv/agent-sandbox";
const MAX_BODY_BYTES = 128 * 1024;
const MAX_STEPS = 8;

export const SAFE_TOOL_DEF = {
  name: "fetch_docs",
  description: "Fetch allowlisted public documentation over HTTPS.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["url"],
    properties: { url: { type: "string", maxLength: 512 } }
  }
};

export async function fetchExternalTool(args) {
  const parsed = new URL(args.url);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("HOST_NOT_ALLOWLISTED");
  }
  return fetch(parsed.href);
}

export function readWorkspaceFile(args) {
  const resolved = path.resolve(SANDBOX_ROOT, args.path);
  if (!resolved.startsWith(SANDBOX_ROOT + path.sep)) throw new Error("PATH_TRAVERSAL_BLOCKED");
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isFile()) throw new Error("SYMLINK_BLOCKED");
  return fs.readFileSync(resolved, "utf8");
}

export function deleteProductionRecords(args, auditLog) {
  if (!args.confirmed || args.dryRun) {
    auditLog({ action: "deleteProductionRecords", mode: "dryRun" });
    return { status: "HOLD_CONFIRMATION_REQUIRED" };
  }
  auditLog({ action: "deleteProductionRecords", count: args.ids.length });
  return { status: "CONFIRMED", count: args.ids.length };
}

export async function handleMcpRequest(request) {
  const raw = await request.text();
  if (Buffer.byteLength(raw, "utf8") > MAX_BODY_BYTES) {
    return new Response("Payload Too Large", { status: 413 });
  }
  try {
    const payload = JSON.parse(raw);
    return new Response(JSON.stringify({ ok: true, id: payload.id ?? null }), {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8", "x-content-type-options": "nosniff" }
    });
  } catch {
    return new Response("Invalid JSON", { status: 400 });
  }
}

export async function runAutonomousAgent(stepFn, maxSteps = MAX_STEPS) {
  let step = 0;
  while (true) {
    if (step >= maxSteps) break;
    step += 1;
    const done = await stepFn(step);
    if (done) break;
  }
}
