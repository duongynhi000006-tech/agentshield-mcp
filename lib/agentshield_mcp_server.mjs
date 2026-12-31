// SPDX-License-Identifier: MIT
/**
 * AgentShield-MCP v1.0.0 — Dedicated Defensive AI Agent & MCP Security JSON-RPC 2.0 Server
 * Exposes strictly: audit_agent_tool_code, generate_agentshield_sarif, list_agentshield_rules.
 */

import http from "node:http";
import {
  ANALYZER_VERSION,
  AGENTSHIELD_RULES,
  analyzeAgentToolSource,
  toSarif210
} from "./agentshield_static_analyzer.mjs";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 128 * 1024;

export const MCP_TOOLS = Object.freeze([
  {
    name: "audit_agent_tool_code",
    description: "Run all 16 defensive AI Agent & MCP tool-use security detectors (AS-01..AS-16) on JS/TS/JSON handler code.",
    inputSchema: {
      type: "object",
      required: ["source"],
      additionalProperties: false,
      properties: {
        source: { type: "string", minLength: 1, maxLength: 120000 },
        filename: { type: "string", minLength: 1, maxLength: 200 }
      }
    }
  },
  {
    name: "generate_agentshield_sarif",
    description: "Audit AI Agent / MCP tool code and emit an OASIS SARIF 2.1.0 report for GitHub Code Scanning.",
    inputSchema: {
      type: "object",
      required: ["source"],
      additionalProperties: false,
      properties: {
        source: { type: "string", minLength: 1, maxLength: 120000 },
        filename: { type: "string", minLength: 1, maxLength: 200 }
      }
    }
  },
  {
    name: "list_agentshield_rules",
    description: "List all 16 defensive AI Agent & MCP security detectors (AS-01..AS-16) with CWE tags and remediation.",
    inputSchema: { type: "object", additionalProperties: false, properties: {} }
  }
]);

export function handleMcpJsonRpc(payload) {
  if (!payload || typeof payload !== "object" || payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return { jsonrpc: "2.0", id: payload?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
  }
  const { id = null, method, params = {} } = payload;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        serverInfo: { name: "agentshield-mcp", version: ANALYZER_VERSION },
        capabilities: { tools: { listChanged: false } }
      }
    };
  }
  if (method === "notifications/initialized" || method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (toolName === "list_agentshield_rules") {
      const data = { version: ANALYZER_VERSION, rules_count: AGENTSHIELD_RULES.length, rules: AGENTSHIELD_RULES };
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data }
      };
    }
    if (toolName === "audit_agent_tool_code" || toolName === "generate_agentshield_sarif") {
      if (typeof args.source !== "string" || args.source.trim().length === 0) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
      }
      const audit = analyzeAgentToolSource(args.source, { filename: args.filename || "agent_tool.mjs" });
      const data = toolName === "generate_agentshield_sarif" ? toSarif210(audit) : audit;
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data }
      };
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(toolName)}` } };
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${method}` } };
}

function sendJson(res, status, obj, extra = {}) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(body.length),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
    ...extra
  });
  res.end(body);
}

export function createAgentShieldHttpServer() {
  return http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/health" && req.method === "GET") {
      return sendJson(res, 200, { ok: true, service: "agentshield-mcp", ecosystem: "ai-agent-security", version: ANALYZER_VERSION, rulesCount: AGENTSHIELD_RULES.length });
    }
    if (urlPath === "/mcp") {
      if (req.method !== "POST") return sendJson(res, 405, { error: "Method Not Allowed" }, { allow: "POST" });
      const chunks = [];
      let total = 0;
      let aborted = false;
      req.on("data", (c) => {
        if (aborted) return;
        total += c.length;
        if (total > MAX_BODY_BYTES) {
          aborted = true;
          sendJson(res, 413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Payload exceeds 128 KB limit" } }, { connection: "close" });
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => {
        if (aborted) return;
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          sendJson(res, 200, handleMcpJsonRpc(parsed));
        } catch {
          sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON" } });
        }
      });
      return;
    }
    sendJson(res, 404, { error: "Not Found" });
  });
}
