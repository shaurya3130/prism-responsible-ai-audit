"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Shield,
  LayoutDashboard,
  Flame,
  FileSearch,
  Lock,
  Sliders,
  Crosshair,
  Webhook,
  KeyRound,
  ScrollText,
  Sun,
  Moon,
  Database,
  LogIn,
} from "lucide-react";
import type {
  AuditLogRecord,
  GatewayKeyRecord,
  MemberRecord,
  PolicyRecord,
  WebhookRecord,
  WorkspaceRecord,
} from "@/lib/memory-store";
import type { GuardInspectionResponse } from "@/lib/security-engine";
import { hasPermission, type WorkspaceRole } from "@/lib/rbac";

import OverviewView from "./views/OverviewView";
import FirewallView from "./views/FirewallView";
import RagMcpView from "./views/RagMcpView";
import TokenVaultView from "./views/TokenVaultView";
import PoliciesView from "./views/PoliciesView";
import RedTeamView from "./views/RedTeamView";
import WebhooksRbacView from "./views/WebhooksRbacView";
import ApiGatewayView from "./views/ApiGatewayView";
import AuditLedgerView from "./views/AuditLedgerView";

const NAV_ITEMS = [
  { id: "overview", label: "Command Overview", icon: LayoutDashboard },
  { id: "firewall", label: "Live Firewall & Agents", icon: Flame },
  { id: "ragmcp", label: "RAG & MCP Supply-Chain", icon: FileSearch },
  { id: "vault", label: "PII Token Vault", icon: Lock },
  { id: "policies", label: "Guardrail Policies", icon: Sliders },
  { id: "redteam", label: "Red-Team Arena", icon: Crosshair },
  { id: "webhooks", label: "SIEM Webhooks & RBAC", icon: Webhook },
  { id: "gateway", label: "API Keys & Gateway", icon: KeyRound },
  { id: "ledger", label: "Compliance Ledger", icon: ScrollText },
];

export default function PrismApp() {
  const [activeTab, setActiveTab] = useState("overview");
  const [darkMode, setDarkMode] = useState(true);
  const [storageMode, setStorageMode] = useState("LOCAL_SANDBOX_MEMORY");
  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState("ws_prod_core");
  const [activeRole, setActiveRole] = useState<WorkspaceRole>("OWNER");

  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [telemetry, setTelemetry] = useState({
    total: 0,
    blocked: 0,
    redacted: 0,
    allowed: 0,
    blockRatePct: 0,
    avgLatencyMs: 0,
    totalTokens: 0,
    totalCostUsd: 0,
    owaspCounts: {} as Record<string, number>,
  });
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [keys, setKeys] = useState<GatewayKeyRecord[]>([]);
  const [sandboxKeyHint, setSandboxKeyHint] = useState<string | null>(null);
  const [webhooks, setWebhooks] = useState<WebhookRecord[]>([]);
  const [members, setMembers] = useState<MemberRecord[]>([]);
  const [vaultHandoff, setVaultHandoff] = useState<GuardInspectionResponse | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  const refreshAll = useCallback(async () => {
    const [wsRes, logsRes, polRes, keyRes, hookRes] = await Promise.all([
      fetch("/api/workspace").then((r) => r.json()),
      fetch("/api/logs").then((r) => r.json()),
      fetch("/api/policies").then((r) => r.json()),
      fetch("/api/keys").then((r) => r.json()),
      fetch("/api/webhooks").then((r) => r.json()),
    ]);
    setStorageMode(wsRes.storageMode || "LOCAL_SANDBOX_MEMORY");
    setWorkspaces(wsRes.workspaces || []);
    setMembers(wsRes.members || []);
    setLogs(logsRes.logs || []);
    if (logsRes.telemetry) setTelemetry(logsRes.telemetry);
    setPolicies(polRes.policies || []);
    setKeys(keyRes.keys || []);
    setSandboxKeyHint(keyRes.sandboxKeyHint || null);
    setWebhooks(hookRes.webhooks || []);
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  return (
    <div className="min-h-screen flex bg-[#f4f5f7] dark:bg-[#090b10] text-slate-900 dark:text-slate-100">
      {/* Persistent Tactical Sidebar */}
      <aside className="w-64 shrink-0 hidden md:flex flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d1018]">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-indigo-600 text-white">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="text-sm font-extrabold tracking-wider">PRISM: RESPONSIBLE AI AUDIT</div>
            <div className="text-[10px] font-mono text-slate-500">AI-SOC // OWASP 2026</div>
          </div>
        </div>

        {/* Workspace Tenant Switcher */}
        <div className="p-3 border-b border-slate-200 dark:border-slate-800">
          <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">
            Tenant Workspace
          </label>
          <select
            value={activeWorkspaceId}
            onChange={(e) => setActiveWorkspaceId(e.target.value)}
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
          >
            {workspaces.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name}
              </option>
            ))}
          </select>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full px-3 py-2 rounded-lg text-xs font-semibold flex items-center gap-2.5 transition ${
                  active
                    ? "bg-indigo-600 text-white shadow-sm"
                    : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2 text-[10px] font-mono">
          <div className="flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
            <Database className="w-3.5 h-3.5" />
            <span>{storageMode === "NEON_POSTGRESQL" ? "NEON POSTGRES LIVE" : "SANDBOX MEMORY STORE"}</span>
          </div>
          <Link
            href="/auth"
            className="w-full py-1.5 px-2.5 rounded border border-slate-200 dark:border-slate-700 flex items-center justify-center gap-1.5 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <LogIn className="w-3 h-3" /> Better Auth Portal
          </Link>
        </div>
      </aside>

      {/* Main Mission Control Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-[#0d1018]/90 backdrop-blur flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-bold">
              {NAV_ITEMS.find((n) => n.id === activeTab)?.label}
            </h2>
            <span className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              EDGE SHIELD ACTIVE
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            {/* Simulated RBAC Role Switcher for testing permissions */}
            <div className="flex items-center gap-1.5 text-[11px] font-mono">
              <span className="hidden sm:inline text-slate-500">RBAC Role:</span>
              <select
                value={activeRole}
                onChange={(e) => setActiveRole(e.target.value as WorkspaceRole)}
                className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-transparent font-semibold"
              >
                <option value="OWNER">OWNER</option>
                <option value="SECOPS_ADMIN">SECOPS_ADMIN</option>
                <option value="AUDITOR">AUDITOR</option>
                <option value="VIEWER">VIEWER</option>
              </select>
            </div>

            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Toggle Light / Dark Theme"
            >
              {darkMode ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-700" />}
            </button>
          </div>
        </header>

        {/* Mobile Nav Bar */}
        <div className="flex md:hidden gap-1.5 p-2 overflow-x-auto border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0d1018]">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`px-2.5 py-1.5 rounded text-[11px] font-semibold whitespace-nowrap ${
                activeTab === item.id ? "bg-indigo-600 text-white" : "bg-slate-100 dark:bg-slate-800"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <main className="flex-1 p-5 lg:p-6 max-w-7xl w-full mx-auto">
          {activeTab === "overview" && (
            <OverviewView logs={logs} telemetry={telemetry} onNavigate={setActiveTab} />
          )}
          {activeTab === "firewall" && (
            <FirewallView
              workspaceId={activeWorkspaceId}
              onRefresh={refreshAll}
              onSendToVault={(res) => {
                setVaultHandoff(res);
                setActiveTab("vault");
              }}
            />
          )}
          {activeTab === "ragmcp" && (
            <RagMcpView workspaceId={activeWorkspaceId} onRefresh={refreshAll} />
          )}
          {activeTab === "vault" && <TokenVaultView initialInspection={vaultHandoff} />}
          {activeTab === "policies" && (
            <PoliciesView
              policies={policies}
              canWrite={hasPermission(activeRole, "policies:write")}
              onRefresh={refreshAll}
            />
          )}
          {activeTab === "redteam" && (
            <RedTeamView canExecute={hasPermission(activeRole, "redteam:execute")} />
          )}
          {activeTab === "webhooks" && (
            <WebhooksRbacView
              webhooks={webhooks}
              members={members}
              canManageWebhooks={hasPermission(activeRole, "webhooks:manage")}
              canManageMembers={hasPermission(activeRole, "workspace:manage_members")}
              onRefresh={refreshAll}
            />
          )}
          {activeTab === "gateway" && (
            <ApiGatewayView
              keys={keys}
              sandboxKeyHint={sandboxKeyHint}
              canManageKeys={hasPermission(activeRole, "keys:manage")}
              onRefresh={refreshAll}
            />
          )}
          {activeTab === "ledger" && (
            <AuditLedgerView logs={logs} canExport={hasPermission(activeRole, "audit:export")} />
          )}
        </main>
      </div>
    </div>
  );
}
