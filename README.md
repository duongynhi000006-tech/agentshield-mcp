# AgentShield-MCP v1.0.0 — Defensive AI Agent & MCP Tool-Use Security Analyzer

Zero-dependency (`0` external npm packages), MIT-licensed **defensive-only** static security analyzer, OASIS SARIF `2.1.0` CI linter, and dedicated Streamable-HTTP Model Context Protocol (`MCP`) server for hardening AI agents and tool-calling servers.

## Live Dedicated Endpoints

- **Hosted MCP JSON-RPC `2.0`**: `POST https://agentshield-mcp.pages.dev/mcp`
- **Health**: `GET https://agentshield-mcp.pages.dev/health`
- **MCP Server Card**: `GET https://agentshield-mcp.pages.dev/.well-known/mcp/server-card.json`
- **MCP Tools (`3` defensive tools)**: `audit_agent_tool_code`, `generate_agentshield_sarif`, `list_agentshield_rules`

## Implemented Defensive Detectors (`16` Rules: `AS-01..AS-16`)

Detects unsanitized LLM tool shell execution (`AS-01`), tool-metadata poisoning markers (`AS-02`), dynamic code execution sinks (`AS-03`), agent HTTP SSRF (`AS-04`), filesystem path traversal (`AS-05`), raw `process.env` forwarding (`AS-06`), destructive tools lacking confirmation gates (`AS-07`), hardcoded model credentials (`AS-08`), wildcard MCP auto-approval (`AS-09`), untrusted external text concatenated into `role: "system"` prompts (`AS-10`), permissive `inputSchema` (`AS-11`), missing HTTP `413` body caps (`AS-12`), unbounded `while (true)` agent loops (`AS-13`), unprotected `JSON.parse` (`AS-14`), missing audit trails (`AS-15`), and wildcard CORS (`AS-16`).

## Offline Quickstart (Zero Dependencies, Node `>= 20`)

```bash
node cli/agentshield_cli.mjs --self-test
node cli/agentshield_cli.mjs --audit fixtures/vulnerable_agent_mcp_server.mjs
node cli/agentshield_cli.mjs --sarif fixtures/vulnerable_agent_mcp_server.mjs
node cli/verify_agentshield_public_stage.mjs --verify-stage
npm test
```

## Defensive-Only & Privacy Posture

- **100% Defensive Security Tooling**: Zero offensive exploit payloads or offensive scanners.
- **`0` External Dependencies, `0` Outbound Network Calls, `0` Code Retention**: Safe for private enterprise AI agent codebases.

## License

MIT — see [LICENSE](./LICENSE).
