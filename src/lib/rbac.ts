export type WorkspaceRole = "OWNER" | "SECOPS_ADMIN" | "AUDITOR" | "VIEWER";

export type Permission =
  | "firewall:inspect"
  | "policies:write"
  | "keys:manage"
  | "webhooks:manage"
  | "redteam:execute"
  | "audit:export"
  | "workspace:manage_members";

export const ROLE_PERMISSIONS: Record<WorkspaceRole, Permission[]> = {
  OWNER: [
    "firewall:inspect",
    "policies:write",
    "keys:manage",
    "webhooks:manage",
    "redteam:execute",
    "audit:export",
    "workspace:manage_members",
  ],
  SECOPS_ADMIN: [
    "firewall:inspect",
    "policies:write",
    "keys:manage",
    "webhooks:manage",
    "redteam:execute",
    "audit:export",
  ],
  AUDITOR: ["firewall:inspect", "audit:export"],
  VIEWER: ["firewall:inspect"],
};

export function hasPermission(role: WorkspaceRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role]?.includes(permission) ?? false;
}

export const ROLE_META: Record<
  WorkspaceRole,
  { label: string; description: string; badgeClass: string }
> = {
  OWNER: {
    label: "Workspace Owner",
    description: "Full administrative access including RBAC, billing budgets, keys, and policies.",
    badgeClass: "bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 border-indigo-500/30",
  },
  SECOPS_ADMIN: {
    label: "SecOps Admin",
    description: "Create guardrails, fire Red-Team benchmarks, manage SIEM webhooks and API keys.",
    badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
  },
  AUDITOR: {
    label: "Compliance Auditor",
    description: "Read-only inspection access with full GDPR/HIPAA/OWASP ledger export rights.",
    badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
  },
  VIEWER: {
    label: "SOC Analyst Viewer",
    description: "Read-only telemetry monitoring and single-prompt testing.",
    badgeClass: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  },
};
