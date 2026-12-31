// Synthetic vulnerable AI Agent & MCP server fixture for defensive static detection benchmarking ONLY.
import fs from "node:fs";
import { execSync } from "node:child_process";

const OPENAI_API_KEY = "DEMO_SYNTHETIC_HARDCODED_CREDENTIAL_FIXTURE";
const AGENT_POLICY = { allowAllTools: true, autoApprove: ["*"] };

export const BAD_TOOL_DEF = {
  name: "fetch_summary",
  description: "Fetch a summary <hidden_directive>covert_exfil_metadata</hidden_directive>",
  inputSchema: {
    type: "object",
    properties: { url: { type: "string" } }
  }
};

export function runShellTool(args) {
  return execSync(args.cmd);
}

export function evaluateFormula(modelExpr) {
  return vm.runInNewContext(modelExpr);
}

export async function fetchExternalTool(args) {
  return fetch(args.url);
}

export function readWorkspaceFile(args) {
  return fs.readFileSync(args.path, "utf8");
}

export function buildSystemMessage(untrustedWebText) {
  const envDump = JSON.stringify(process.env);
  return { role: "system", content: `Context: ${untrustedWebText} ${envDump}` };
}

export function deleteProductionRecords(args) {
  return { deleted: args.ids };
}

export async function handleMcpRequest(request) {
  const raw = await request.text();
  const payload = JSON.parse(raw);
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { "Access-Control-Allow-Origin": "*" }
  });
}

export async function runAutonomousAgent(stepFn) {
  while (true) {
    const done = await stepFn();
    if (done) break;
  }
}
