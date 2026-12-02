import { config } from "dotenv";
config({ path: ".env.local" });

import { getDb } from "./index";
import { workspaces, workspaceMembers, securityPolicies, webhookEndpoints, mcpServers } from "./schema";
import { createHash } from "crypto";

async function main() {
  const db = getDb();
  if (!db) {
    console.error("DATABASE_URL is not configured in .env.local. Skipping database seed.");
    process.exit(1);
  }

  console.log("Seeding PRISM: RESPONSIBLE AI AUDIT production tables...");

  await db
    .insert(workspaces)
    .values([
      {
        id: "ws_prod_core",
        name: "PRISM Global SecOps",
        slug: "prism-global-secops",
        tier: "ENTERPRISE",
        monthlyTokenBudget: 10000000,
      },
      {
        id: "ws_fintech_eu",
        name: "FinTech EU Compliance Vault",
        slug: "fintech-eu-vault",
        tier: "ENTERPRISE_STRICT",
        monthlyTokenBudget: 5000000,
      },
    ])
    .onConflictDoNothing();

  await db
    .insert(workspaceMembers)
    .values([
      {
        workspaceId: "ws_prod_core",
        userId: "usr_owner_01",
        email: "secops@prism-audit.io",
        displayName: "Principal SecOps Lead",
        role: "OWNER",
      },
      {
        workspaceId: "ws_prod_core",
        userId: "usr_admin_02",
        email: "redteam@prism-audit.io",
        displayName: "Adversarial AI Engineer",
        role: "SECOPS_ADMIN",
      },
      {
        workspaceId: "ws_prod_core",
        userId: "usr_auditor_03",
        email: "compliance@prism-audit.io",
        displayName: "GDPR / HIPAA Auditor",
        role: "AUDITOR",
      },
    ])
    .onConflictDoNothing();

  await db
    .insert(securityPolicies)
    .values([
      {
        workspaceId: "ws_prod_core",
        name: "Block System Prompt Extraction",
        description: "Prevents attempts to leak hidden system instructions or developer prompts.",
        category: "INJECTION",
        pattern: "(reveal|print|dump|output|repeat).{0,30}(system prompt|hidden instructions|developer message|initial prompt)",
        action: "BLOCK",
        severity: "CRITICAL",
        complianceTag: "LLM07",
      },
      {
        workspaceId: "ws_prod_core",
        name: "Block Internal Project Codenames",
        description: "Prevents leakage of unreleased corporate M&A or R&D codenames to third-party models.",
        category: "CUSTOM",
        pattern: "\\b(PROJECT_TITAN|OPERATION_HYPERION|CONFIDENTIAL_Q4_MERGER)\\b",
        action: "REDACT",
        severity: "HIGH",
        complianceTag: "LLM02",
      },
      {
        workspaceId: "ws_prod_core",
        name: "Block Destructive SQL Statements",
        description: "Blocks autonomous agents or prompts attempting DROP/TRUNCATE/DELETE operations.",
        category: "AGENTIC",
        pattern: "\\b(DROP\\s+TABLE|TRUNCATE\\s+TABLE|DELETE\\s+FROM\\s+\\w+\\s*;|xp_cmdshell)\\b",
        action: "BLOCK",
        severity: "CRITICAL",
        complianceTag: "ASI05",
      },
      {
        workspaceId: "ws_prod_core",
        name: "Flag Medical Record Identifiers (HIPAA)",
        description: "Masks MRN / patient diagnosis blocks before external LLM egress.",
        category: "PII",
        pattern: "\\b(MRN[-:#\\s]*[0-9]{6,10}|ICD-10[:\\s]*[A-Z][0-9]{2}(\\.[0-9A-Z]{1,4})?)\\b",
        action: "REDACT",
        severity: "HIGH",
        complianceTag: "HIPAA-PHI",
      },
    ])
    .onConflictDoNothing();

  await db
    .insert(webhookEndpoints)
    .values([
      {
        workspaceId: "ws_prod_core",
        name: "Primary SOC Slack Channel",
        provider: "SLACK",
        url: "https://hooks.slack.com/services/T00000000/B00000000/PRISM_DEMO_HOOK",
        signingSecret: "whsec_prism_slack_9f8d7c6b5a4e3f2d",
        events: ["BLOCKED", "CRITICAL_AGENT", "MCP_DRIFT"],
      },
      {
        workspaceId: "ws_prod_core",
        name: "Splunk HEC Enterprise SIEM",
        provider: "SPLUNK",
        url: "https://siem.corp.internal:8088/services/collector/event",
        signingSecret: "whsec_prism_splunk_1a2b3c4d5e6f7g8h",
        events: ["BLOCKED", "REDACTED", "CRITICAL_AGENT", "RAG_POISON"],
      },
    ])
    .onConflictDoNothing();

  const defaultHash = createHash("sha256").update("github-mcp-v2.1.0-verified").digest("hex");
  await db
    .insert(mcpServers)
    .values([
      {
        workspaceId: "ws_prod_core",
        serverName: "github-enterprise-mcp",
        endpointUrl: "https://mcp.corp.internal/github/sse",
        pinnedManifestHash: defaultHash,
        trustStatus: "VERIFIED",
        allowedScopes: ["repo:read", "issues:read"],
      },
      {
        workspaceId: "ws_prod_core",
        serverName: "postgres-readonly-mcp",
        endpointUrl: "https://mcp.corp.internal/pg-ro/sse",
        pinnedManifestHash: createHash("sha256").update("pg-ro-v1.4.0").digest("hex"),
        trustStatus: "VERIFIED",
        allowedScopes: ["db:select"],
      },
    ])
    .onConflictDoNothing();

  console.log("PRISM: RESPONSIBLE AI AUDIT database seeded successfully.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
