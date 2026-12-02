# PRISM: RESPONSIBLE AI AUDIT — Enterprise AI Security Firewall, DLP Token Vault & Agentic Governance Platform

PRISM: RESPONSIBLE AI AUDIT is a full-stack **Next.js 16 + TypeScript + Drizzle ORM + Neon PostgreSQL + Better Auth** AI Security Operations Center (AI-SOC) and Reverse-Proxy Firewall aligned with the **OWASP Top 10 for LLM Applications (2026)** and **OWASP Top 10 for Agentic Applications (2026)** (`ASI01`–`ASI10`).

## Core Enterprise Modules

1. **Command Overview & Telemetry HUD:** Executive KPIs, real-time verdict distribution, risk trajectory charts, OWASP LLM/ASI breakdown, provider cost/latency tracking, and forensic drill-downs.
2. **3-Mode Live Firewall Inspector:**
   - **Single Prompt Guard:** Sub-15ms deterministic engine (Prompt Injection, Base64/Hex/ROT13/Zero-Width decoding, Luhn credit card verification, secrets/PII detection, SQLi/XSS checks) + optional Deep Semantic Audit via Gemini API.
   - **Multi-Turn Crescendo Tracker:** Detects gradual multi-turn jailbreak escalation with cumulative threat scoring and automated circuit breaker trips.
   - **Agent & MCP Tool-Call Firewall (`ASI01`, `ASI02`, `ASI03`, `ASI05`):** Validates JSON agent tool invocations against least-privilege allowlists, catches shell/RCE injection, path traversal, SSRF, and privilege escalation.
3. **Indirect Prompt Injection & RAG Memory Poisoning Scanner (`ASI06`):** Scans retrieved RAG chunks, HTML/Markdown documents, and emails for hidden instructions, invisible Unicode smuggling, and context-hijacking payloads.
4. **MCP Supply-Chain Auditor (`ASI04`):** Audits Model Context Protocol (MCP) server manifests for tool-description shadow instructions, unpinned endpoints, excessive OAuth scopes, and SHA-256 rug-pull hash drift.
5. **PII Token Vault & Diff Studio:** Reversible tokenization (`[EMAIL_01]`, `[AWS_KEY_01]`, `[CARD_01]`), side-by-side highlighted diff viewer, reveal/hide vault controls, and detokenization simulator.
6. **Custom Policy & Guardrail Studio:** Full CRUD custom Regex/Keyword policy manager with a live inline Regex Test Bench.
7. **Automated OWASP 2026 Red-Team Arena:** 14 adversarial attack vectors (LLM01–LLM10 + ASI01–ASI10) with one-click automated benchmark execution and Defense Score telemetry.
8. **Webhook & SIEM Alerting Hub + Multi-Tenant RBAC:** Configure Slack, Discord, PagerDuty, or custom SIEM webhooks with **HMAC-SHA256** payload signing (`X-Prism-Signature-256`), live test-firing, and 4-tier RBAC (`OWNER`, `SECOPS_ADMIN`, `AUDITOR`, `VIEWER`).
9. **Production Gateway API (`POST /api/v1/guard`) & SDK Generator:** Provision/revoke SHA-256 hashed `prism_live_...` API keys with token budget tracking, live HTTP inspector, and copy-paste cURL/TypeScript/Python snippets.
10. **Compliance & Audit Trail Ledger:** Searchable, multi-filter audit ledger mapped to OWASP 2026, GDPR, HIPAA, and SOC 2 with one-click CSV and JSON exports.

## Quick Start (30 Seconds — Zero-Config Sandbox Mode)

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. Without a `DATABASE_URL`, PRISM automatically boots with a full in-memory runtime store so every API route, policy rule, API key, webhook, and audit log works immediately.

## Production Setup (Neon PostgreSQL + Better Auth)

1. Copy `.env.example` to `.env.local`.
2. Add your Neon PostgreSQL `DATABASE_URL` and a 32-character `BETTER_AUTH_SECRET` (`openssl rand -base64 32`).
3. Push the Drizzle schema and seed default OWASP 2026 policies:
```bash
npm run db:push
npm run db:seed
npm run dev
```

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/guard` | Production Prompt Firewall (Bearer `prism_live_...` or Session) |
| `POST` | `/api/v1/agent-guard` | Agentic Tool-Call Firewall (`ASI01`–`ASI10`) |
| `POST` | `/api/v1/rag-scan` | Indirect Prompt Injection & RAG Context Scanner (`ASI06`) |
| `POST` | `/api/v1/mcp-audit` | MCP Manifest & Supply-Chain Auditor (`ASI04`) |
| `GET/POST/PATCH/DELETE` | `/api/policies` | Custom Guardrail Policy CRUD |
| `GET/POST/DELETE` | `/api/keys` | Gateway API Key Provisioning & Revocation |
| `GET/POST/PATCH/DELETE` | `/api/webhooks` | SIEM/Webhook Alerting & HMAC-SHA256 Test-Fire |
| `GET/POST/PATCH` | `/api/workspace` | Multi-Tenant Workspace Switcher & RBAC Management |
| `GET` | `/api/logs` | Audit Ledger Query, Telemetry & CSV/JSON Export |
| `POST` | `/api/redteam` | Execute Full OWASP 2026 Adversarial Benchmark Suite |
