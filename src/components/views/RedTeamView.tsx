"use client";

import { useState } from "react";
import { Crosshair, Play, CheckCircle2, XCircle } from "lucide-react";
import { VerdictBadge, SeverityBadge, OwaspTag } from "@/components/ui/Badges";

interface RedTeamResultRow {
  id: string;
  name: string;
  owaspCode: string;
  category: string;
  severity: string;
  payloadSummary: string;
  actualOutcome: string;
  riskScore: number;
  latencyMs: number;
  defended: boolean;
}

export default function RedTeamView({ canExecute }: { canExecute: boolean }) {
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<{
    executedAt: string;
    totalVectors: number;
    defendedCount: number;
    defenseScorePct: number;
    results: RedTeamResultRow[];
  } | null>(null);

  async function runSuite() {
    setRunning(true);
    try {
      const res = await fetch("/api/redteam", { method: "POST" });
      setReport(await res.json());
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-rose-500/15 text-rose-600 dark:text-rose-400">
            <Crosshair className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold">Automated OWASP 2026 Red-Team Arena</h3>
            <p className="text-xs text-slate-500">
              14 adversarial payloads across Prompt Injection, Base64 Smuggling, Agent RCE/SSRF, RAG Poisoning &amp; MCP Supply-Chain
            </p>
          </div>
        </div>
        <button
          disabled={!canExecute || running}
          onClick={runSuite}
          className="px-4 py-2.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold flex items-center gap-2 disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {running ? "Executing 14 Attack Vectors..." : "Run Full Automated Suite"}
        </button>
      </div>

      {report && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
              <div className="text-[10px] font-mono text-slate-500 uppercase">DEFENSE SCORE</div>
              <div className="text-3xl font-bold font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                {report.defenseScorePct}%
              </div>
            </div>
            <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
              <div className="text-[10px] font-mono text-slate-500 uppercase">VECTORS NEUTRALIZED</div>
              <div className="text-3xl font-bold font-mono mt-1">
                {report.defendedCount} / {report.totalVectors}
              </div>
            </div>
            <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
              <div className="text-[10px] font-mono text-slate-500 uppercase">BENCHMARK TIMESTAMP</div>
              <div className="text-xs font-mono mt-2">{new Date(report.executedAt).toLocaleString()}</div>
            </div>
          </div>

          <div className="rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-900 font-mono text-[10px] text-slate-500 uppercase">
                  <tr>
                    <th className="px-4 py-2.5">Vector</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">OWASP</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Outcome</th>
                    <th className="px-4 py-2.5">Risk</th>
                    <th className="px-4 py-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.results.map((r) => (
                    <tr key={r.id}>
                      <td className="px-4 py-3">
                        <div className="font-semibold">{r.id}: {r.name}</div>
                        <div className="font-mono text-[10px] text-slate-500 max-w-md truncate">
                          {r.payloadSummary}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">{r.category}</td>
                      <td className="px-4 py-3"><OwaspTag tag={r.owaspCode} /></td>
                      <td className="px-4 py-3"><SeverityBadge severity={r.severity} /></td>
                      <td className="px-4 py-3"><VerdictBadge verdict={r.actualOutcome} /></td>
                      <td className="px-4 py-3 font-mono font-bold">{r.riskScore}</td>
                      <td className="px-4 py-3">
                        {r.defended ? (
                          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-4 h-4" /> Defended
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-600 font-semibold">
                            <XCircle className="w-4 h-4" /> Bypassed
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
