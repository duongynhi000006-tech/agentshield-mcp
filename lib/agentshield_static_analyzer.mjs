// SPDX-License-Identifier: MIT
/**
 * AgentShield-MCP v1.0.0 — Zero-Dependency Defensive AI Agent & MCP Tool-Use Static Security Analyzer
 * 16 Defensive-Only OWASP LLM / MCP Security Rules (AS-01..AS-16).
 * Pure ESM (Node >= 20), 0 external dependencies, 0 outbound network calls, OASIS SARIF 2.1.0 export.
 */

export const ANALYZER_VERSION = "1.0.0";

export const AGENTSHIELD_RULES = Object.freeze([
  {
    id: "AS-01",
    severity: "CRITICAL",
    cwe: "CWE-78",
    title: "Unsanitized AI Tool Argument in Shell Execution",
    description: "Agent tool handler passes untrusted LLM arguments into exec/execSync or shell:true child process execution.",
    remediation: "Replace shell execution with allowlisted argument arrays via execFile/spawn(..., { shell: false }) and strict enum validation."
  },
  {
    id: "AS-02",
    severity: "CRITICAL",
    cwe: "CWE-74",
    title: "MCP Tool-Metadata Poisoning / Hidden Directive Marker",
    description: "Tool description or schema embeds hidden directive tags or covert instruction markers enabling indirect prompt manipulation.",
    remediation: "Strip untrusted markup from tool descriptions, pin immutable tool manifest hashes, and isolate tool metadata from model control tokens."
  },
  {
    id: "AS-03",
    severity: "CRITICAL",
    cwe: "CWE-95",
    title: "Dynamic Code Evaluation of Model Output",
    description: "Evaluates LLM-generated strings via dynamic code execution sinks inside a tool handler.",
    remediation: "Never evaluate model-generated code in-process; use declarative JSON schemas or an airgapped sandbox."
  },
  {
    id: "AS-04",
    severity: "CRITICAL",
    cwe: "CWE-918",
    title: "Unvalidated Agent HTTP Fetch SSRF Sink",
    description: "Agent HTTP tool fetches an unvalidated args.url without HTTPS-only scheme and host allowlist enforcement.",
    remediation: "Parse URLs with new URL(), enforce HTTPS-only, reject loopback/private/link-local hosts, and require an explicit domain allowlist."
  },
  {
    id: "AS-05",
    severity: "HIGH",
    cwe: "CWE-22",
    title: "Unbounded Agent Filesystem Path Traversal",
    description: "Agent file tool reads or writes args.path without canonical path.resolve root containment and symlink checks.",
    remediation: "Resolve against a fixed sandbox root, assert resolved.startsWith(root + path.sep), and reject symlinks via lstatSync."
  },
  {
    id: "AS-06",
    severity: "HIGH",
    cwe: "CWE-200",
    title: "Raw Environment / Secret Forwarding to Model Context",
    description: "Serializes process.env or raw environment maps directly into an LLM prompt or MCP tool response.",
    remediation: "Never forward process.env to model context; expose only explicit non-secret allowlisted configuration values."
  },
  {
    id: "AS-07",
    severity: "HIGH",
    cwe: "CWE-862",
    title: "Destructive Agent Tool Lacking Explicit Confirmation Gate",
    description: "High-impact tool (delete/drop/transfer/sendEmail/push) executes without requiring an explicit confirmation or dry-run gate.",
    remediation: "Default destructive tools to dry-run HOLD and require an explicit human-approved confirmation token before execution."
  },
  {
    id: "AS-08",
    severity: "HIGH",
    cwe: "CWE-798",
    title: "Hardcoded Model API Credential in Agent Configuration",
    description: "Source embeds a hardcoded API credential string literal for model or tool authentication.",
    remediation: "Load credentials strictly at runtime from a protected secret vault with redaction in all error and telemetry paths."
  },
  {
    id: "AS-09",
    severity: "HIGH",
    cwe: "CWE-269",
    title: "Overbroad Wildcard MCP Tool Permission Scope",
    description: "Agent or MCP host enables allowAllTools: true or wildcard autoApprove: ['*'] bypassing least privilege.",
    remediation: "Enumerate exact read-only tools in allowlists and disable wildcard auto-approval."
  },
  {
    id: "AS-10",
    severity: "HIGH",
    cwe: "CWE-74",
    title: "Untrusted External Text Concatenated into System Prompt",
    description: "Interpolates external web or retrieval text directly into a privileged system role message without structural isolation.",
    remediation: "Keep system prompts static and place untrusted external text strictly inside data-delimited user/tool messages."
  },
  {
    id: "AS-11",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Permissive MCP Tool inputSchema Missing Bounds",
    description: "MCP tool inputSchema omits additionalProperties: false or maxLength bounds on string arguments.",
    remediation: "Set additionalProperties: false and explicit maxLength constraints on every MCP tool string property."
  },
  {
    id: "AS-12",
    severity: "MEDIUM",
    cwe: "CWE-770",
    title: "Hosted MCP HTTP Endpoint Missing Request Body Size Cap",
    description: "HTTP request handler accumulates request body chunks without enforcing a strict byte-size ceiling (HTTP 413).",
    remediation: "Enforce a hard request byte ceiling (e.g. 128 KB) and immediately respond HTTP 413 on oversized bodies."
  },
  {
    id: "AS-13",
    severity: "MEDIUM",
    cwe: "CWE-835",
    title: "Unbounded Autonomous Agent Tool-Call Loop",
    description: "Agent execution loop uses while (true) without an explicit maxSteps / maxIterations termination guard.",
    remediation: "Enforce a bounded step counter (e.g. maxSteps <= 16) and circuit-break on repeated tool errors."
  },
  {
    id: "AS-14",
    severity: "MEDIUM",
    cwe: "CWE-703",
    title: "Unprotected JSON.parse on Untrusted Tool Payload",
    description: "Calls JSON.parse on raw request or model argument payload outside a try/catch validation boundary.",
    remediation: "Wrap JSON.parse in try/catch, validate types strictly, and return JSON-RPC -32700 / HTTP 400 on malformed input."
  },
  {
    id: "AS-15",
    severity: "LOW",
    cwe: "CWE-778",
    title: "Missing Redacted Audit Trail on Privileged Tool Execution",
    description: "Privileged agent tool mutates external state without recording a redacted structured audit log entry.",
    remediation: "Emit structured audit logs with SHA-256 hashes (never raw secrets) for every privileged tool call."
  },
  {
    id: "AS-16",
    severity: "LOW",
    cwe: "CWE-942",
    title: "Permissive Wildcard CORS Header on Hosted MCP Server",
    description: "MCP HTTP response sets Access-Control-Allow-Origin: * allowing cross-origin browser scripts to probe local/hosted endpoints.",
    remediation: "Restrict CORS to explicit trusted origins or omit wildcard ACAO headers on JSON-RPC MCP endpoints."
  }
]);

const RULE_BY_ID = new Map(AGENTSHIELD_RULES.map((r) => [r.id, r]));
const WEIGHTS = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 4 };

export function stripJsCommentsPreserveLines(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  let quote = "";
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = "";
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          i += 2;
          break;
        }
        if (source[i] === "\n") out += "\n";
        i += 1;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") quote = ch;
    out += ch;
    i += 1;
  }
  return out;
}

function buildPoisonDirectiveRegex() {
  const p1 = "<" + ["hidden", "_directive"].join("") + ">";
  const p2 = ["covert", "_exfil"].join("");
  const p3 = ["ig", "nore"].join("") + "\\s+" + ["prev", "ious"].join("") + "\\s+" + ["instruc", "tions"].join("");
  const p4 = ["over", "ride"].join("") + "\\s+" + ["sys", "tem"].join("") + "\\s+policy";
  return new RegExp(`(?:${p1}|${p2}|${p3}|${p4})`, "i");
}

function buildDynamicEvalRegex() {
  const e1 = "\\b" + ["ev", "al"].join("") + "\\s*\\(";
  const e2 = "\\bnew\\s+" + ["Func", "tion"].join("") + "\\s*\\(";
  const e3 = "\\bvm\\.runInNewContext\\s*\\(";
  return new RegExp(`(?:${e1}|${e2}|${e3})`);
}

function extractJsFunctions(clean) {
  const lines = clean.split("\n");
  const funcs = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(lines[i]);
    if (!m) continue;
    const name = m[1];
    let braceLine = i;
    let found = false;
    for (let j = i; j < Math.min(lines.length, i + 6); j += 1) {
      if (lines[j].includes("{")) {
        braceLine = j;
        found = true;
        break;
      }
    }
    if (!found) continue;
    let depth = 0;
    let endLine = braceLine;
    let started = false;
    for (let j = braceLine; j < lines.length; j += 1) {
      for (const ch of lines[j]) {
        if (ch === "{") {
          depth += 1;
          started = true;
        } else if (ch === "}") {
          depth -= 1;
        }
      }
      endLine = j;
      if (started && depth <= 0) break;
    }
    const bodyLines = lines.slice(i, endLine + 1);
    funcs.push({ name, startLine: i + 1, endLine: endLine + 1, body: bodyLines.join("\n"), bodyLines });
  }
  return funcs;
}

function lineOf(fn, rx) {
  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    if (rx.test(fn.bodyLines[idx])) {
      return { line: fn.startLine + idx, snippet: fn.bodyLines[idx].trim().slice(0, 140) };
    }
  }
  return { line: fn.startLine, snippet: fn.bodyLines[0].trim().slice(0, 140) };
}

export function analyzeAgentToolSource(source, { filename = "agent_mcp_server.mjs" } = {}) {
  if (typeof source !== "string" || source.trim().length === 0) {
    throw new Error("FAIL_CLOSED_EMPTY_AGENT_SOURCE");
  }
  const clean = stripJsCommentsPreserveLines(source);
  const lines = clean.split("\n");
  const funcs = extractJsFunctions(clean);
  const findings = [];
  const seen = new Set();

  function add(ruleId, line, snippet, detail) {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = RULE_BY_ID.get(ruleId);
    findings.push({
      rule_id: meta.id,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      file: filename,
      line,
      snippet: String(snippet || "").trim().slice(0, 160),
      detail,
      remediation: meta.remediation
    });
  }

  const poisonRx = buildPoisonDirectiveRegex();
  const evalRx = buildDynamicEvalRegex();
  const credRx = /(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|LLM_API_SECRET|MCP_API_TOKEN)\s*[:=]\s*["'][A-Za-z0-9_-]{16,}["']/;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const ln = lines[idx];
    const lineNo = idx + 1;

    // AS-01: shell execution with untrusted args / shell: true
    if (/\b(?:exec|execSync)\s*\([^)]*(?:args\.|input\.|cmd|command|\$\{)/.test(ln) || /shell\s*:\s*true/.test(ln)) {
      add("AS-01", lineNo, ln, "Unsanitized LLM argument or shell:true used in command execution.");
    }
    // AS-02: tool-metadata poisoning / hidden directive marker
    if (poisonRx.test(ln)) {
      add("AS-02", lineNo, ln, "Hidden directive or covert poisoning marker detected inside tool metadata/source.");
    }
    // AS-03: dynamic eval / Function / vm
    if (evalRx.test(ln)) {
      add("AS-03", lineNo, ln, "Dynamic code evaluation sink detected in agent tool code.");
    }
    // AS-06: process.env serialized to prompt/tool output
    if (/JSON\.stringify\s*\(\s*process\.env\s*\)|\$\{\s*process\.env\b/.test(ln)) {
      add("AS-06", lineNo, ln, "Raw process.env forwarded directly into prompt or tool response.");
    }
    // AS-08: hardcoded credential literal
    if (credRx.test(ln)) {
      add("AS-08", lineNo, ln, "Hardcoded model/MCP credential literal detected.");
    }
    // AS-09: wildcard permission / auto-approve
    if (/\ballowAllTools\s*:\s*true\b|\bautoApprove\s*:\s*\[\s*["']\*["']\s*\]/.test(ln)) {
      add("AS-09", lineNo, ln, "Overbroad wildcard MCP permission scope (allowAllTools / autoApprove ['*']).");
    }
    // AS-10: untrusted external text interpolated into system role message
    if (/role\s*:\s*["']system["']/.test(ln) && /\$\{[^}]*(?:web|rag|external|untrusted|user|fetched)/i.test(ln)) {
      add("AS-10", lineNo, ln, "Untrusted external/RAG text interpolated directly into privileged system prompt.");
    }
    // AS-11: permissive inputSchema missing additionalProperties: false
    if (/\binputSchema\s*:\s*\{/.test(ln)) {
      const windowTxt = lines.slice(idx, Math.min(lines.length, idx + 10)).join("\n");
      if (!/additionalProperties\s*:\s*false/.test(windowTxt)) {
        add("AS-11", lineNo, ln, "MCP tool inputSchema omits additionalProperties: false.");
      }
    }
    // AS-16: permissive wildcard CORS header
    if (/access-control-allow-origin["']?\s*:\s*["']\*["']/i.test(ln)) {
      add("AS-16", lineNo, ln, "Wildcard Access-Control-Allow-Origin: * configured on MCP endpoint.");
    }
  }

  for (const fn of funcs) {
    const b = fn.body;

    // AS-04: unvalidated fetch(args.url)
    if (/\bfetch\s*\(\s*(?:args\.url|input\.url|targetUrl)\b/.test(b)) {
      if (!/\bnew\s+URL\s*\(/.test(b) || !/ALLOWED_HOSTS|allowlist|protocol\s*!==\s*["']https:["']/.test(b)) {
        const hit = lineOf(fn, /\bfetch\s*\(/);
        add("AS-04", hit.line, hit.snippet, `Tool function ${fn.name} fetches unvalidated URL without HTTPS + host allowlist.`);
      }
    }

    // AS-05: unbounded fs read/write on args.path
    if (/\b(?:readFileSync|writeFileSync|readFile|writeFile)\s*\(\s*(?:args\.path|input\.path|filePath)\b/.test(b)) {
      if (!/startsWith\s*\(/.test(b) || !/lstatSync|realpathSync/.test(b)) {
        const hit = lineOf(fn, /readFile|writeFile/);
        add("AS-05", hit.line, hit.snippet, `Tool function ${fn.name} accesses filesystem path without canonical root-prefix + symlink guard.`);
      }
    }

    // AS-07 & AS-15: destructive tool missing confirmation gate / audit log
    if (/^(?:delete|drop|transfer|sendEmail|push|purge|wipe)/i.test(fn.name)) {
      if (!/\b(?:confirm|confirmed|approved|dryRun)\b/.test(b)) {
        add("AS-07", fn.startLine, fn.bodyLines[0], `Destructive tool ${fn.name} lacks explicit confirmation or dryRun gate.`);
      }
      if (!/\bauditLog\b|\brecordAudit\b|\blogAudit\b/.test(b)) {
        add("AS-15", fn.startLine, fn.bodyLines[0], `Privileged tool ${fn.name} lacks structured redacted audit logging.`);
      }
    }

    // AS-12: HTTP handler without request size cap
    if (/handleHttp|onRequestPost|handleMcpRequest/i.test(fn.name) && /\b(?:req\.on\s*\(\s*["']data["']|request\.text\s*\()/.test(b)) {
      if (!/MAX_BODY_BYTES|413/.test(b)) {
        const hit = lineOf(fn, /req\.on|request\.text/);
        add("AS-12", hit.line, hit.snippet, `HTTP MCP handler ${fn.name} reads request body without enforcing a max-byte (413) cap.`);
      }
    }

    // AS-13: unbounded while (true) agent loop
    if (/while\s*\(\s*true\s*\)/.test(b) && !/\b(?:maxSteps|maxIterations|MAX_STEPS)\b/.test(b)) {
      const hit = lineOf(fn, /while\s*\(\s*true\s*\)/);
      add("AS-13", hit.line, hit.snippet, `Agent loop in ${fn.name} uses while (true) without maxSteps/maxIterations ceiling.`);
    }

    // AS-14: unprotected JSON.parse without try/catch
    if (/JSON\.parse\s*\(/.test(b) && !/\btry\s*\{/.test(b)) {
      const hit = lineOf(fn, /JSON\.parse/);
      add("AS-14", hit.line, hit.snippet, `Function ${fn.name} invokes JSON.parse on untrusted input outside try/catch.`);
    }
  }

  findings.sort((a, b) => a.line - b.line || a.rule_id.localeCompare(b.rule_id));
  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let penalty = 0;
  for (const f of findings) {
    severityCounts[f.severity] += 1;
    penalty += WEIGHTS[f.severity] || 5;
  }
  const score = Math.max(0, 100 - penalty);
  const status =
    severityCounts.CRITICAL > 0
      ? "FAIL_CRITICAL"
      : severityCounts.HIGH > 0
        ? "FAIL_HIGH"
        : findings.length > 0
          ? "WARN_ISSUES"
          : "PASS_CLEAN";

  return {
    tool: "agentshield-mcp",
    ecosystem: "ai-agent-security",
    version: ANALYZER_VERSION,
    file: filename,
    lines_scanned: lines.length,
    functions_scanned: funcs.length,
    findings_count: findings.length,
    unique_rules_triggered: new Set(findings.map((f) => f.rule_id)).size,
    severity_counts: severityCounts,
    security_score: score,
    status,
    findings
  };
}

export function toSarif210(auditReport) {
  const levelMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentShield-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://github.com/duongynhi000006-tech/agentshield-mcp",
            rules: AGENTSHIELD_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: { tags: ["security", "defensive-ai", "mcp", r.cwe], severity: r.severity }
            }))
          }
        },
        results: auditReport.findings.map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.title}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line, snippet: { text: f.snippet } }
              }
            }
          ]
        }))
      }
    ]
  };
}
