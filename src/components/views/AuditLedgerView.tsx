"use client";

import { useState } from "react";
import { Search, Download } from "lucide-react";
import type { AuditLogRecord } from "@/lib/memory-store";
import { VerdictBadge, OwaspTag } from "@/components/ui/Badges";

export default function AuditLedgerView({
  logs,
  canExport,
}: {
  logs: AuditLogRecord[];
  canExport: boolean;
}) {
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("ALL");

  const filtered = logs.filter((l) => {
    if (verdictFilter !== "ALL" && l.verdict !== verdictFilter) return false;
    if (
      query &&
      !l.originalSnippet.toLowerCase().includes(query.toLowerCase()) &&
      !l.actorEmail.toLowerCase().includes(query.toLowerCase()) &&
      !l.complianceFlags.join(" ").toLowerCase().includes(query.toLowerCase())
    ) {
      return false;
    }
    return true;
  });

  function exportCsv() {
    const header = "id,timestamp,channel,actor,provider,verdict,riskScore,latencyMs,complianceFlags\n";
    const rows = filtered
      .map(
        (l) =>
          `${l.id},"${l.createdAt}","${l.sourceChannel}","${l.actorEmail}","${l.targetProvider}","${l.verdict}",${l.riskScore},${l.latencyMs},"${l.complianceFlags.join("|")}"`
      )
      .join("\n");
    const blob = new Blob([header + rows], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "prism-compliance-audit-ledger.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-400" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by OWASP tag (ASI05, LLM01), actor, or payload text..."
            className="flex-1 text-xs bg-transparent focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-2">
          <select
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          >
            <option value="ALL">ALL VERDICTS</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="REDACTED">REDACTED</option>
            <option value="ALLOWED">ALLOWED</option>
          </select>
          <button
            disabled={!canExport}
            onClick={exportCsv}
            className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-900 font-mono text-[10px] uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Channel</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-4 py-2.5">Sanitized / Audited Record</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Verdict</th>
                <th className="px-4 py-2.5">Compliance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filtered.map((l) => (
                <tr key={l.id}>
                  <td className="px-4 py-2.5 font-mono text-[10px] text-slate-500 whitespace-nowrap">
                    {new Date(l.createdAt).toLocaleTimeString()}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px]">{l.sourceChannel}</td>
                  <td className="px-4 py-2.5">{l.actorEmail}</td>
                  <td className="px-4 py-2.5 max-w-sm truncate font-mono text-[11px]">{l.sanitizedOutput}</td>
                  <td className="px-4 py-2.5 font-mono font-bold">{l.riskScore}</td>
                  <td className="px-4 py-2.5"><VerdictBadge verdict={l.verdict} /></td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {l.complianceFlags.map((c) => (
                        <OwaspTag key={c} tag={c} />
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
