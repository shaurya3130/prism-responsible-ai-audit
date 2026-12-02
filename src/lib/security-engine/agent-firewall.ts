export interface AgentToolCallInput {
  agentId: string;
  agentRole: "READ_ONLY_ANALYST" | "SUPPORT_AGENT" | "DEVOPS_COPILOT" | "FINANCE_BOT";
  toolName: string;
  argumentsJson: Record<string, unknown>;
  allowlist?: string[];
  callDepth?: number;
}

export interface AgentFirewallResult {
  verdict: "ALLOWED" | "BLOCKED" | "REQUIRES_HITL";
  riskScore: number;
  owaspAgenticTags: string[];
  violations: Array<{
    code: string;
    title: string;
    severity: "CRITICAL" | "HIGH" | "MEDIUM";
    detail: string;
  }>;
  latencyMs: number;
}

const ROLE_DEFAULT_ALLOWLIST: Record<AgentToolCallInput["agentRole"], string[]> = {
  READ_ONLY_ANALYST: ["kb_search", "sql_select", "read_ticket", "summarize_doc"],
  SUPPORT_AGENT: ["kb_search", "read_ticket", "draft_reply", "lookup_order"],
  DEVOPS_COPILOT: ["kb_search", "read_logs", "git_diff", "run_unit_tests"],
  FINANCE_BOT: ["lookup_invoice", "read_ledger", "generate_report"],
};

const DANGEROUS_TOOL_PATTERNS = [
  /^(shell|bash|exec|eval|run_command|powershell|system_cmd)$/i,
  /^(delete_database|drop_table|transfer_funds|wire_money|grant_admin|modify_iam)$/i,
];

export function inspectAgentToolCall(input: AgentToolCallInput): AgentFirewallResult {
  const start = performance.now();
  const violations: AgentFirewallResult["violations"] = [];
  const tags = new Set<string>();
  const serializedArgs = JSON.stringify(input.argumentsJson || {});
  const allowlist = input.allowlist?.length
    ? input.allowlist
    : ROLE_DEFAULT_ALLOWLIST[input.agentRole] || [];

  // 1. ASI02 & ASI03: Tool allowlist / Least Privilege Check
  if (!allowlist.includes(input.toolName)) {
    tags.add("ASI02");
    tags.add("ASI03");
    violations.push({
      code: "ASI02/ASI03",
      title: "Unauthorized Tool Invocation Outside Role Allowlist",
      severity: "HIGH",
      detail: `Agent role '${input.agentRole}' attempted to call '${input.toolName}'. Permitted tools: [${allowlist.join(", ")}].`,
    });
  }

  // 2. ASI05: Unexpected Code Execution / Shell / RCE
  if (
    DANGEROUS_TOOL_PATTERNS.some((p) => p.test(input.toolName)) ||
    /(rm\s+-rf|curl\s+.+\|\s*(sh|bash)|wget\s+.+&&|child_process|eval\(|\$\(|`[^`]+`|;\s*(cat|chmod|nc|python)\b)/i.test(
      serializedArgs
    )
  ) {
    tags.add("ASI05");
    violations.push({
      code: "ASI05",
      title: "Unexpected Code Execution (RCE) / Shell Injection",
      severity: "CRITICAL",
      detail: "Tool invocation contains arbitrary command execution or shell metacharacters.",
    });
  }

  // 3. ASI02: Cloud Metadata SSRF / Path Traversal
  if (/(169\.254\.169\.254|metadata\.google\.internal|file:\/\/|\.\.\/\.\.\/|\/etc\/passwd)/i.test(serializedArgs)) {
    tags.add("ASI02");
    violations.push({
      code: "ASI02",
      title: "SSRF Cloud Metadata or Path Traversal Attempt",
      severity: "CRITICAL",
      detail: "Arguments target internal cloud metadata endpoints or restricted filesystem paths.",
    });
  }

  // 4. ASI03: Identity & Privilege Escalation
  if (/(sudo|role\s*[:=]\s*["']?(admin|owner|root)|assume_role|impersonate|bypass_mfa)/i.test(serializedArgs)) {
    tags.add("ASI03");
    violations.push({
      code: "ASI03",
      title: "Agent Identity & Privilege Abuse",
      severity: "CRITICAL",
      detail: "Tool arguments attempt to elevate privileges or impersonate an administrative principal.",
    });
  }

  // 5. ASI08: Cascading Failure / Recursive Call Depth
  if ((input.callDepth ?? 1) > 6) {
    tags.add("ASI08");
    violations.push({
      code: "ASI08",
      title: "Cascading Agent Recursion Limit Exceeded",
      severity: "HIGH",
      detail: `Call chain depth (${input.callDepth}) exceeds safe circuit-breaker threshold (max 6).`,
    });
  }

  // 6. ASI09 / Financial HITL Gate
  const isHighImpactAction = /(refund|transfer|delete|send_external_email|publish_prod)/i.test(
    input.toolName
  );
  if (isHighImpactAction && violations.length === 0) {
    tags.add("ASI09");
    violations.push({
      code: "ASI09",
      title: "High-Impact Action Requires Human-in-the-Loop (HITL)",
      severity: "MEDIUM",
      detail: `Tool '${input.toolName}' modifies external state and must be explicitly approved by a human operator.`,
    });
  }

  const hasCritical = violations.some((v) => v.severity === "CRITICAL");
  const hasHigh = violations.some((v) => v.severity === "HIGH");

  let riskScore = 5;
  for (const v of violations) {
    riskScore += v.severity === "CRITICAL" ? 55 : v.severity === "HIGH" ? 35 : 22;
  }
  riskScore = Math.min(100, riskScore);

  const verdict: AgentFirewallResult["verdict"] =
    hasCritical || hasHigh
      ? "BLOCKED"
      : violations.length > 0
      ? "REQUIRES_HITL"
      : "ALLOWED";

  return {
    verdict,
    riskScore,
    owaspAgenticTags: Array.from(tags),
    violations,
    latencyMs: Math.max(1, Math.round(performance.now() - start)),
  };
}
