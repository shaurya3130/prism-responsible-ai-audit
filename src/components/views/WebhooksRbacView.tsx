"use client";

import { useState } from "react";
import { Webhook, Users, Send, Trash2, ShieldCheck } from "lucide-react";
import type { WebhookRecord, MemberRecord } from "@/lib/memory-store";
import { ROLE_META, type WorkspaceRole } from "@/lib/rbac";

export default function WebhooksRbacView({
  webhooks,
  members,
  canManageWebhooks,
  canManageMembers,
  onRefresh,
}: {
  webhooks: WebhookRecord[];
  members: MemberRecord[];
  canManageWebhooks: boolean;
  canManageMembers: boolean;
  onRefresh: () => void;
}) {
  const [hookName, setHookName] = useState("");
  const [provider, setProvider] = useState("SLACK");
  const [url, setUrl] = useState("https://hooks.slack.com/services/T0PRISM/B0ALERT/DEMO_SIMULATED");
  const [testReceipt, setTestReceipt] = useState<Record<string, unknown> | null>(null);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [inviteRole, setInviteRole] = useState<WorkspaceRole>("AUDITOR");

  async function addWebhook(e: React.FormEvent) {
    e.preventDefault();
    await fetch("/api/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: hookName, provider, url, events: ["BLOCKED", "CRITICAL_AGENT", "RAG_POISON"] }),
    });
    setHookName("");
    onRefresh();
  }

  async function testFire(id: number) {
    const res = await fetch("/api/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "test", id }),
    });
    const data = await res.json();
    setTestReceipt(data.delivery);
    onRefresh();
  }

  async function removeWebhook(id: number) {
    await fetch(`/api/webhooks?id=${id}`, { method: "DELETE" });
    onRefresh();
  }

  async function inviteMember(e: React.FormEvent) {
    e.preventDefault();
    await fetch("/api/workspace", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: inviteEmail, displayName: inviteName, role: inviteRole }),
    });
    setInviteEmail("");
    setInviteName("");
    onRefresh();
  }

  async function updateMemberRole(memberId: number, role: WorkspaceRole) {
    await fetch("/api/workspace", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ memberId, role }),
    });
    onRefresh();
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
      {/* SIEM & Webhooks */}
      <div className="space-y-4">
        <form
          onSubmit={addWebhook}
          className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-3"
        >
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Webhook className="w-4 h-4 text-indigo-500" /> SIEM &amp; Webhook Alerting (HMAC-SHA256)
          </h3>
          <div className="grid grid-cols-3 gap-2">
            <input
              required
              disabled={!canManageWebhooks}
              value={hookName}
              onChange={(e) => setHookName(e.target.value)}
              placeholder="Endpoint Label"
              className="col-span-2 px-3 py-2 rounded-lg text-xs border border-slate-300 dark:border-slate-700 bg-transparent"
            />
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
              className="px-2 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
            >
              <option value="SLACK">SLACK</option>
              <option value="DISCORD">DISCORD</option>
              <option value="PAGERDUTY">PAGERDUTY</option>
              <option value="SPLUNK">SPLUNK</option>
              <option value="CUSTOM_SIEM">CUSTOM_SIEM</option>
            </select>
          </div>
          <input
            required
            disabled={!canManageWebhooks}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://hooks.slack.com/..."
            className="w-full px-3 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          />
          <button
            type="submit"
            disabled={!canManageWebhooks}
            className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold disabled:opacity-50"
          >
            Register Signed Webhook Endpoint
          </button>
        </form>

        <div className="space-y-3">
          {webhooks.map((h) => (
            <div
              key={h.id}
              className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-2"
            >
              <div className="flex items-center justify-between">
                <div>
                  <span className="text-xs font-bold">{h.name}</span>
                  <span className="ml-2 text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-600 dark:text-indigo-300">
                    {h.provider}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => testFire(h.id)}
                    className="px-2.5 py-1 rounded bg-slate-900 dark:bg-indigo-600 text-white text-[11px] font-semibold flex items-center gap-1"
                  >
                    <Send className="w-3 h-3" /> Test Fire
                  </button>
                  <button
                    disabled={!canManageWebhooks}
                    onClick={() => removeWebhook(h.id)}
                    className="p-1 text-slate-400 hover:text-rose-500 disabled:opacity-40"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
              <div className="font-mono text-[10px] text-slate-500 truncate">{h.url}</div>
              <div className="font-mono text-[10px] text-slate-500">
                Secret: {h.signingSecret.slice(0, 18)}•••• | Last HTTP: {h.lastDeliveryStatus ?? "—"}
              </div>
            </div>
          ))}
        </div>

        {testReceipt && (
          <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/30">
            <div className="text-[10px] font-mono font-bold text-emerald-600 dark:text-emerald-400 mb-1">
              SIGNED HMAC-SHA256 DELIVERY RECEIPT (HTTP {String(testReceipt.status)})
            </div>
            <pre className="font-mono text-[10px] whitespace-pre-wrap break-all">
              {JSON.stringify(testReceipt, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Multi-Tenant Workspace RBAC */}
      <div className="space-y-4">
        <form
          onSubmit={inviteMember}
          className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-3"
        >
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Users className="w-4 h-4 text-indigo-500" /> Multi-Tenant RBAC Access Control
          </h3>
          <div className="grid grid-cols-2 gap-2">
            <input
              required
              disabled={!canManageMembers}
              value={inviteName}
              onChange={(e) => setInviteName(e.target.value)}
              placeholder="Operator Full Name"
              className="px-3 py-2 rounded-lg text-xs border border-slate-300 dark:border-slate-700 bg-transparent"
            />
            <input
              required
              type="email"
              disabled={!canManageMembers}
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="operator@company.io"
              className="px-3 py-2 rounded-lg text-xs border border-slate-300 dark:border-slate-700 bg-transparent"
            />
          </div>
          <div className="flex gap-2">
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as WorkspaceRole)}
              className="flex-1 px-3 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
            >
              <option value="OWNER">OWNER</option>
              <option value="SECOPS_ADMIN">SECOPS_ADMIN</option>
              <option value="AUDITOR">AUDITOR</option>
              <option value="VIEWER">VIEWER</option>
            </select>
            <button
              type="submit"
              disabled={!canManageMembers}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold disabled:opacity-50"
            >
              Add Operator
            </button>
          </div>
        </form>

        <div className="rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
          {members.map((m) => (
            <div key={m.id} className="p-4 flex items-center justify-between gap-3">
              <div>
                <div className="text-xs font-bold flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-indigo-500" />
                  {m.displayName}
                </div>
                <div className="text-[11px] font-mono text-slate-500">{m.email}</div>
                <div className="text-[10px] text-slate-500 mt-0.5">{ROLE_META[m.role]?.description}</div>
              </div>
              <select
                disabled={!canManageMembers}
                value={m.role}
                onChange={(e) => updateMemberRole(m.id, e.target.value as WorkspaceRole)}
                className="px-2.5 py-1.5 rounded-lg text-[11px] font-mono border border-slate-300 dark:border-slate-700 bg-transparent disabled:opacity-50"
              >
                <option value="OWNER">OWNER</option>
                <option value="SECOPS_ADMIN">SECOPS_ADMIN</option>
                <option value="AUDITOR">AUDITOR</option>
                <option value="VIEWER">VIEWER</option>
              </select>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
