"use client";

import { useState } from "react";
import { Plus, Trash2, ToggleLeft, ToggleRight, FlaskConical } from "lucide-react";
import type { PolicyRecord } from "@/lib/memory-store";
import { SeverityBadge, OwaspTag } from "@/components/ui/Badges";

export default function PoliciesView({
  policies,
  canWrite,
  onRefresh,
}: {
  policies: PolicyRecord[];
  canWrite: boolean;
  onRefresh: () => void;
}) {
  const [name, setName] = useState("");
  const [pattern, setPattern] = useState("\\b(INTERNAL_SALARY|BOARD_DECK_2026)\\b");
  const [category, setCategory] = useState("CUSTOM");
  const [action, setAction] = useState("BLOCK");
  const [severity, setSeverity] = useState("HIGH");
  const [complianceTag, setComplianceTag] = useState("LLM02");
  const [testSample, setTestSample] = useState("Please summarize the BOARD_DECK_2026 financials.");
  const [error, setError] = useState<string | null>(null);

  let regexMatch: string | null = null;
  let regexInvalid = false;
  try {
    const m = testSample.match(new RegExp(pattern, "i"));
    regexMatch = m ? m[0] : null;
  } catch {
    regexInvalid = true;
  }

  async function createPolicy(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const res = await fetch("/api/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, pattern, category, action, severity, complianceTag }),
    });
    if (!res.ok) {
      const data = await res.json();
      setError(data.message || "Failed to create policy.");
      return;
    }
    setName("");
    onRefresh();
  }

  async function togglePolicy(id: number, enabled: boolean) {
    await fetch("/api/policies", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, enabled: !enabled }),
    });
    onRefresh();
  }

  async function deletePolicy(id: number) {
    await fetch(`/api/policies?id=${id}`, { method: "DELETE" });
    onRefresh();
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
      <form
        onSubmit={createPolicy}
        className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-3"
      >
        <h3 className="text-sm font-bold flex items-center gap-2">
          <Plus className="w-4 h-4 text-indigo-500" /> Create Custom Guardrail
        </h3>
        {!canWrite && (
          <p className="text-xs text-amber-600 dark:text-amber-400">
            Your active RBAC role is read-only. Switch to OWNER or SECOPS_ADMIN in the header to edit policies.
          </p>
        )}
        <input
          required
          disabled={!canWrite}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Policy Name (e.g., Block Board Deck Leaks)"
          className="w-full px-3 py-2 rounded-lg text-xs border border-slate-300 dark:border-slate-700 bg-transparent"
        />
        <input
          required
          disabled={!canWrite}
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
          placeholder="Regular Expression"
          className="w-full px-3 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
        />
        <div className="grid grid-cols-2 gap-2">
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="px-2.5 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          >
            <option value="CUSTOM">CUSTOM</option>
            <option value="INJECTION">INJECTION</option>
            <option value="PII">PII</option>
            <option value="SECRETS">SECRETS</option>
            <option value="AGENTIC">AGENTIC</option>
          </select>
          <select
            value={action}
            onChange={(e) => setAction(e.target.value)}
            className="px-2.5 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          >
            <option value="BLOCK">BLOCK</option>
            <option value="REDACT">REDACT</option>
            <option value="FLAG">FLAG</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="px-2.5 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
          </select>
          <input
            value={complianceTag}
            onChange={(e) => setComplianceTag(e.target.value)}
            placeholder="OWASP / Reg Tag"
            className="px-2.5 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          />
        </div>

        {/* Live Inline Regex Test Bench */}
        <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2">
          <div className="flex items-center justify-between text-[10px] font-mono uppercase text-slate-500">
            <span className="flex items-center gap-1">
              <FlaskConical className="w-3 h-3" /> Live Regex Test Bench
            </span>
            {regexInvalid ? (
              <span className="text-rose-500 font-bold">INVALID REGEX</span>
            ) : regexMatch ? (
              <span className="text-emerald-600 font-bold">MATCHED: {regexMatch}</span>
            ) : (
              <span>NO MATCH</span>
            )}
          </div>
          <input
            value={testSample}
            onChange={(e) => setTestSample(e.target.value)}
            className="w-full px-2 py-1.5 rounded text-xs font-mono border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          />
        </div>

        {error && <p className="text-xs text-rose-500">{error}</p>}

        <button
          type="submit"
          disabled={!canWrite || regexInvalid}
          className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold disabled:opacity-50"
        >
          Deploy Guardrail Immediately
        </button>
      </form>

      <div className="lg:col-span-2 space-y-3">
        {policies.map((p) => (
          <div
            key={p.id}
            className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4"
          >
            <div className="space-y-1.5 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-sm font-bold">{p.name}</span>
                <SeverityBadge severity={p.severity} />
                <OwaspTag tag={p.complianceTag} />
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                  {p.action}
                </span>
              </div>
              <pre className="text-[11px] font-mono text-indigo-600 dark:text-indigo-300 bg-slate-50 dark:bg-slate-900 px-2.5 py-1.5 rounded overflow-x-auto">
                /{p.pattern}/i
              </pre>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                disabled={!canWrite}
                onClick={() => togglePolicy(p.id, p.enabled)}
                className="text-indigo-600 dark:text-indigo-400 disabled:opacity-40"
                title="Toggle Policy"
              >
                {p.enabled ? <ToggleRight className="w-6 h-6" /> : <ToggleLeft className="w-6 h-6 text-slate-400" />}
              </button>
              <button
                disabled={!canWrite}
                onClick={() => deletePolicy(p.id)}
                className="p-1.5 text-slate-400 hover:text-rose-500 disabled:opacity-40"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
