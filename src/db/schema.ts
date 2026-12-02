import {
  pgTable,
  text,
  timestamp,
  boolean,
  integer,
  jsonb,
  serial,
  doublePrecision,
} from "drizzle-orm/pg-core";

// ============================================================================
// BETTER AUTH CORE TABLES
// ============================================================================
export const user = pgTable("user", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
  image: text("image"),
  role: text("role").notNull().default("OWNER"), // OWNER | SECOPS_ADMIN | AUDITOR | VIEWER
  createdAt: timestamp("created_at").notNull().defaultNow(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
});

export const session = pgTable("session", {
  id: text("id").primaryKey(),
  expiresAt: timestamp("expires_at").notNull(),
  token: text("token").notNull().unique(),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
});

export const account = pgTable("account", {
  id: text("id").primaryKey(),
  accountId: text("account_id").notNull(),
  providerId: text("provider_id").notNull(),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
  accessToken: text("access_token"),
  refreshToken: text("refresh_token"),
  idToken: text("id_token"),
  accessTokenExpiresAt: timestamp("access_token_expires_at"),
  refreshTokenExpiresAt: timestamp("refresh_token_expires_at"),
  scope: text("scope"),
  password: text("password"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
});

export const verification = pgTable("verification", {
  id: text("id").primaryKey(),
  identifier: text("identifier").notNull(),
  value: text("value").notNull(),
  expiresAt: timestamp("expires_at").notNull(),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// ============================================================================
// MULTI-TENANT WORKSPACES & RBAC
// ============================================================================
export const workspaces = pgTable("workspaces", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  tier: text("tier").notNull().default("ENTERPRISE"),
  monthlyTokenBudget: integer("monthly_token_budget").notNull().default(5000000),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const workspaceMembers = pgTable("workspace_members", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id")
    .notNull()
    .references(() => workspaces.id, { onDelete: "cascade" }),
  userId: text("user_id").notNull(),
  email: text("email").notNull(),
  displayName: text("display_name").notNull(),
  role: text("role").notNull().default("AUDITOR"), // OWNER | SECOPS_ADMIN | AUDITOR | VIEWER
  status: text("status").notNull().default("ACTIVE"),
  addedAt: timestamp("added_at").notNull().defaultNow(),
});

// ============================================================================
// SECURITY POLICIES & GUARDRAILS
// ============================================================================
export const securityPolicies = pgTable("security_policies", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id").notNull().default("ws_prod_core"),
  name: text("name").notNull(),
  description: text("description").notNull().default(""),
  category: text("category").notNull(), // INJECTION | PII | SECRETS | AGENTIC | RAG | CUSTOM
  pattern: text("pattern").notNull(),
  action: text("action").notNull().default("BLOCK"), // BLOCK | REDACT | FLAG
  severity: text("severity").notNull().default("HIGH"), // CRITICAL | HIGH | MEDIUM | LOW
  complianceTag: text("compliance_tag").notNull().default("LLM01"),
  enabled: boolean("enabled").notNull().default(true),
  hitCount: integer("hit_count").notNull().default(0),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

// ============================================================================
// GATEWAY API KEYS (SHA-256 HASHED)
// ============================================================================
export const gatewayKeys = pgTable("gateway_keys", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id").notNull().default("ws_prod_core"),
  label: text("label").notNull(),
  keyPrefix: text("key_prefix").notNull(),
  keyHash: text("key_hash").notNull().unique(),
  environment: text("environment").notNull().default("production"),
  tokenBudget: integer("token_budget").notNull().default(250000),
  tokensUsed: integer("tokens_used").notNull().default(0),
  requestCount: integer("request_count").notNull().default(0),
  lastUsedAt: timestamp("last_used_at"),
  revoked: boolean("revoked").notNull().default(false),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

// ============================================================================
// WEBHOOKS & SIEM INTEGRATIONS (HMAC-SHA256 SIGNED)
// ============================================================================
export const webhookEndpoints = pgTable("webhook_endpoints", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id").notNull().default("ws_prod_core"),
  name: text("name").notNull(),
  provider: text("provider").notNull().default("CUSTOM_SIEM"), // SLACK | DISCORD | PAGERDUTY | SPLUNK | CUSTOM_SIEM
  url: text("url").notNull(),
  signingSecret: text("signing_secret").notNull(),
  events: jsonb("events").$type<string[]>().notNull().default(["BLOCKED", "CRITICAL_AGENT"]),
  enabled: boolean("enabled").notNull().default(true),
  lastDeliveryStatus: integer("last_delivery_status"),
  lastTriggeredAt: timestamp("last_triggered_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

// ============================================================================
// MCP SERVER SUPPLY-CHAIN REGISTRY (OWASP ASI04)
// ============================================================================
export const mcpServers = pgTable("mcp_servers", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id").notNull().default("ws_prod_core"),
  serverName: text("server_name").notNull(),
  endpointUrl: text("endpoint_url").notNull(),
  pinnedManifestHash: text("pinned_manifest_hash").notNull(),
  trustStatus: text("trust_status").notNull().default("VERIFIED"), // VERIFIED | DRIFT_DETECTED | QUARANTINED
  allowedScopes: jsonb("allowed_scopes").$type<string[]>().notNull().default([]),
  lastAuditedAt: timestamp("last_audited_at").notNull().defaultNow(),
});

// ============================================================================
// IMMUTABLE AUDIT TRAIL LEDGER
// ============================================================================
export const auditLogs = pgTable("audit_logs", {
  id: serial("id").primaryKey(),
  workspaceId: text("workspace_id").notNull().default("ws_prod_core"),
  actorEmail: text("actor_email").notNull().default("gateway@prism.local"),
  sessionThreadId: text("session_thread_id"),
  sourceChannel: text("source_channel").notNull().default("WEB_CONSOLE"), // WEB_CONSOLE | API_GATEWAY | AGENT_FIREWALL | RAG_SCANNER | MCP_AUDITOR | RED_TEAM
  targetProvider: text("target_provider").notNull().default("openai/gpt-4.1"),
  originalSnippet: text("original_snippet").notNull(),
  sanitizedOutput: text("sanitized_output").notNull(),
  verdict: text("verdict").notNull(), // ALLOWED | REDACTED | BLOCKED
  riskScore: integer("risk_score").notNull(),
  latencyMs: integer("latency_ms").notNull(),
  estimatedTokens: integer("estimated_tokens").notNull().default(0),
  estimatedCostUsd: doublePrecision("estimated_cost_usd").notNull().default(0),
  triggeredRules: jsonb("triggered_rules").$type<string[]>().notNull().default([]),
  complianceFlags: jsonb("compliance_flags").$type<string[]>().notNull().default([]),
  redactionCount: integer("redaction_count").notNull().default(0),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().notNull().default({}),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});
