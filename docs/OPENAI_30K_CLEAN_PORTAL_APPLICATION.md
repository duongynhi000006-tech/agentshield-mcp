# OpenAI Cybersecurity Grant Program Application ($30,000 USD)

- **Official Form URL**: `https://openai.com/form/cybersecurity-grant-program/` (verified live `HTTP 200`, `Step 1` + `Step 2` live fields on `2026-12-31 giờ VN`)
- **Dedicated Public Repository**: `https://github.com/duongynhi000006-tech/agentshield-mcp` *(publish cleanly before form submit)*
- **Dedicated Hosted MCP Endpoint**: `POST https://agentshield-mcp.pages.dev/mcp` *(deploy cleanly before form submit)*

---

## Step 1 — Applicant Information (Exact Form Fields)

- **First name**: `Quang Huy`
- **Last name**: `Nguyen`
- **Email**: `duongynhi000005@gmail.com`
- **Company or University**: `Independent Open-Source Security Researcher`
- **Role / Title**: `Principal Defensive AI Security Engineer`
- **LinkedIn**: *(Confirm active LinkedIn profile URL before live submission)*
- **Additional notes**: `Open-source MIT reference implementation (AgentShield-MCP v1.0.0) and synthetic zero-PII benchmark fixtures are published publicly at github.com/duongynhi000006-tech/agentshield-mcp with a zero-telemetry hosted MCP demo at agentshield-mcp.pages.dev/mcp. Strictly defensive-only.`

---

## Step 2 — Project Title (One Descriptive Sentence)

`AgentShield-MCP: Open-Source Defensive Static Security Analyzer, Hybrid LLM-Verifier Benchmark Dataset, and OASIS SARIF 2.1.0 CI Gate for Hardening AI Agents and Model Context Protocol Tool Servers.`

---

## Step 2 — What problem are you trying to solve? (Strictly <= 200 Words)

<!-- PROBLEM_START -->
Production AI agents increasingly connect frontier models to shell commands, local filesystems, outbound HTTP clients, and enterprise APIs through Model Context Protocol (MCP) tool servers. Standard linters and general-purpose code review models routinely miss agent-specific defensive boundaries: unsanitized model arguments passed into child-process shells, unvalidated agent HTTP URLs enabling cloud metadata SSRF, filesystem path traversal without symlink checks, raw environment secret forwarding into model context, wildcard auto-approval policies on destructive tools, unbounded autonomous loops, and untrusted retrieval text concatenated into privileged system prompts. Worse, security teams lack an open, zero-PII benchmark dataset measuring where frontier models miss or hallucinate these vulnerabilities during defensive code review. AgentShield-MCP solves both gaps with a deterministic zero-dependency static analyzer (OASIS SARIF 2.1.0) paired with an open, reproducible synthetic defensive benchmark suite that quantifies precision, recall, and false-positive rates across static rules and LLM-assisted security reviewers.
<!-- PROBLEM_END -->

---

## Step 2 — Project Proposal (Plaintext Only, NO Links or Images, <= 3,000 Words)

<!-- PROPOSAL_PLAINTEXT_START -->
PROJECT OVERVIEW AND DEFENSIVE MISSION

AgentShield-MCP is a strictly defensive, MIT-licensed static security analyzer, GitHub Code Scanning OASIS SARIF 2.1.0 CI linter, and open evaluation benchmark designed to harden AI agent tool servers and Model Context Protocol implementations before deployment. No offensive exploit tooling, attack automation, or vulnerability weaponization is included at any stage; every detector, benchmark fixture, and remediation template exists solely to help defenders identify and eliminate unsafe agent boundaries early in software engineering workflows.

WHY CURRENT AI SECURITY REVIEWS FALL SHORT

When software teams rely solely on general-purpose LLM code reviews to audit AI agent and MCP tool repositories, three measurable failure modes recur. First, models frequently approve tool handlers that wrap dangerous sinks inside plausible helper functions, such as passing a model-controlled file path through path.join without canonical root-prefix containment or symlink checks, or validating an outbound fetch URL with a loose regular expression vulnerable to userinfo spoofing. Second, models often miss structural server-level controls such as absent HTTP 413 payload limits, permissive JSON Schema tool definitions lacking additionalProperties false, missing confirmation gates on destructive actions, or wildcard auto-approve lists. Third, purely prompt-based code audits are non-deterministic in continuous integration, creating alert fatigue when identical pull requests produce inconsistent findings.

WORKING MVP ALREADY BUILT AND VERIFIED

A zero-dependency working MVP (AgentShield-MCP v1.0.0, pure Node.js standard library, zero external packages, zero outbound network calls, zero user code retention) is already implemented and tested. It provides 16 deterministic defensive detectors (AS-01 through AS-16) covering shell execution of untrusted tool arguments, hidden tool-metadata poisoning markers, dynamic code execution sinks, unvalidated HTTP SSRF sinks, filesystem path traversal, raw environment forwarding, destructive tools lacking explicit confirmation or dry-run gates, hardcoded model credentials, wildcard tool auto-approval, system-prompt concatenation of untrusted text, permissive MCP inputSchema definitions, missing HTTP 413 payload size caps, unbounded autonomous loops, unprotected JSON parsing, missing redacted audit logging, and wildcard CORS headers. Against our open synthetic vulnerable and hardened MCP server fixtures, the MVP achieves 16 of 16 unique rule recall (security score 0) on vulnerable code and 0 of 16 false positives (security score 100) on hardened reference code while emitting valid OASIS SARIF 2.1.0 output.

RESEARCH METHODOLOGY, MODELS, AND NEW OPEN DATASET

During the 12-week grant period, we will execute three concrete engineering workstreams:

1. Deterministic Defensive Rule Engine Expansion (16 to 48 Rules across TypeScript, JavaScript, and Python): Expand static detectors to cover Python FastAPI and LangGraph/MCP tool handlers alongside Node.js, adding taint-aware path containment, SSRF redirect verification, subprocess argument sanitization, OAuth/token scope minimization, and structured output validation.

2. Open Synthetic Zero-PII Defensive Benchmark Dataset (AgentShield-Bench v1.0, 200 Paired Cases): Create and publish a 100 percent synthetic, zero-PII benchmark corpus containing 100 realistic vulnerable agent/MCP handlers and 100 hardened negative controls spanning all 48 CWE-mapped defensive rules. We will evaluate frontier models (including OpenAI reasoning and coding models alongside lightweight baselines) both standalone and paired with AgentShield-MCP static SARIF context, measuring exact precision, recall, F1, false-positive rate, and patch-verification accuracy so defenders can see concrete empirical evidence of where hybrid static-plus-LLM review outperforms either approach alone.

3. Public Goods Distribution and Reproducible CI Integration: Release a zero-config GitHub Action posting inline SARIF 2.1.0 pull-request annotations, IDE setup guides, an offline strict-CSP SARIF Explorer, and a complete reproducible benchmark evaluation harness under the MIT license so any security researcher or open-source maintainer can reproduce every table and extend the benchmark freely.

TEAM AND EXECUTION TRACK RECORD

Led by Nguyen Quang Huy, an independent defensive security engineer based in Vietnam with proven experience shipping zero-dependency static security analyzers, SARIF 2.1.0 CI tools, and strict-CSP developer tooling under permissive open-source licenses. Working solo keeps overhead near zero so 100 percent of grant funding goes directly into rule engineering, benchmark curation, model evaluation, and public documentation.
<!-- PROPOSAL_PLAINTEXT_END -->

---

## Step 2 — Project Timeline (`Month / Year – Milestone`)

- `02/2027 – Milestone 1`: Expand AgentShield-MCP from 16 to 48 deterministic defensive rules across JavaScript, TypeScript, and Python MCP/agent tool servers; ship 150+ unit tests and MIT GitHub Action SARIF 2.1.0 CI linter.
- `03/2027 – Milestone 2`: Release AgentShield-Bench v1.0 (200 zero-PII synthetic vulnerable/hardened paired benchmark cases) and publish reproducible evaluation comparing standalone OpenAI models vs hybrid static-plus-LLM defensive code review.
- `04/2027 – Milestone 3`: Publish remediation patch-verifier, zero-CDN offline Strict-CSP SARIF Explorer, IDE integration guides, and final open research report quantifying real-world false-positive reduction across 50+ public open-source MCP repositories.

---

## Step 2 — Requested Funding / API Credits / Resources Needed

Applying for a **full research grant of `$30,000 USD`** (plus optional `$2,000` in OpenAI API evaluation credits strictly for running the reproducible AgentShield-Bench model comparison). Transparent scope scaling by funding tier:
- **At `$10,000 USD`**: Deliver Milestone 1 (`32` defensive JS/TS/Python rules, `100+` unit tests, SARIF `2.1.0` GitHub Action) + `80`-case open synthetic benchmark.
- **At `$20,000 USD`**: Deliver Milestones 1 + 2 (`48` defensive rules, full `200`-case AgentShield-Bench v1.0 zero-PII dataset, full standalone vs hybrid LLM precision/recall study).
- **At `$30,000 USD`**: Deliver all 3 Milestones (`48` rules, `200`-case benchmark, automated patch-verifier, `50+` OSS MCP repo empirical study, offline Strict-CSP SARIF Explorer, and full MIT public goods release).
