"use client";

import { useState } from "react";
import { ShieldAlert, Activity, Cpu, DollarSign, Clock, ChevronRight, X } from "lucide-react";
import type { AuditLogRecord } from "@/lib/memory-store";
import { VerdictBadge, OwaspTag } from "@/components/ui/Badges";

interface TelemetryData {
  total: number;
  blocked: number;
  redacted: number;
  allowed: number;
  blockRatePct: number;
  avgLatencyMs: number;
  totalTokens: number;
  totalCostUsd: number;
  owaspCounts: Record<string, number>;
}

export default function OverviewView({
  logs,
  telemetry,
  onNavigate,
}: {
  logs: AuditLogRecord[];
  telemetry: TelemetryData;
  onNavigate: (tab: string) => void;
}) {
  const [selectedLog, setSelectedLog] = useState<AuditLogRecord | null>(null);

  const trajectory = [...logs].slice(0, 12).reverse();
  const owaspEntries = Object.entries(telemetry.owaspCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 7);
  const maxOwasp = Math.max(1, ...owaspEntries.map(([, c]) => c));

  return (
    <div className="space-y-6">
      {/* KPI Telemetry Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500">
            <span>EVENTS INSPECTED</span>
            <Activity className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono">{telemetry.total}</span>
            <span className="text-xs text-emerald-600 dark:text-emerald-400 font-mono">LIVE STREAM</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">
            {telemetry.allowed} Allowed · {telemetry.redacted} Redacted · {telemetry.blocked} Blocked
          </p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500">
            <span>THREAT INTERCEPTION</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono text-rose-600 dark:text-rose-400">
              {telemetry.blockRatePct}%
            </span>
            <span className="text-xs text-slate-500 font-mono">BLOCK RATE</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">OWASP LLM &amp; ASI 2026 Enforced</p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500">
            <span>EDGE GUARD LATENCY</span>
            <Clock className="w-4 h-4 text-sky-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono">{telemetry.avgLatencyMs} ms</span>
            <span className="text-xs text-emerald-600 font-mono">&lt;15ms SLA</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">Zero-Trust deterministic pipeline</p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500">
            <span>GATEWAY TOKEN SPEND</span>
            <DollarSign className="w-4 h-4 text-amber-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono">${telemetry.totalCostUsd.toFixed(4)}</span>
            <span className="text-xs text-slate-500 font-mono">{telemetry.totalTokens.toLocaleString()} tok</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">Across OpenAI, Anthropic &amp; Gemini</p>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* SVG Risk Trajectory */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold">Real-Time Threat Risk Trajectory</h3>
              <p className="text-xs text-slate-500">Recent inspection scores across all gateway channels</p>
            </div>
            <button
              onClick={() => onNavigate("firewall")}
              className="text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline flex items-center gap-1"
            >
              Open Inspector <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="w-full overflow-x-auto">
            <svg viewBox="0 0 600 180" className="w-full h-44">
              {[0, 25, 50, 75, 100].map((v) => {
                const y = 155 - (v / 100) * 135;
                return (
                  <g key={v}>
                    <line x1="32" y1={y} x2="590" y2={y} stroke="currentColor" strokeOpacity="0.1" />
                    <text x="4" y={y + 3} fontSize="9" fill="currentColor" opacity="0.45" fontFamily="monospace">
                      {v}
                    </text>
                  </g>
                );
              })}
              {trajectory.length > 1 && (
                <polyline
                  fill="none"
                  stroke="#6366f1"
                  strokeWidth="2.5"
                  points={trajectory
                    .map((item, idx) => {
                      const x = 42 + (idx / Math.max(1, trajectory.length - 1)) * 535;
                      const y = 155 - (item.riskScore / 100) * 135;
                      return `${x},${y}`;
                    })
                    .join(" ")}
                />
              )}
              {trajectory.map((item, idx) => {
                const x = 42 + (idx / Math.max(1, trajectory.length - 1)) * 535;
                const y = 155 - (item.riskScore / 100) * 135;
                const color =
                  item.verdict === "BLOCKED" ? "#f43f5e" : item.verdict === "REDACTED" ? "#f59e0b" : "#10b981";
                return (
                  <g key={item.id} className="cursor-pointer" onClick={() => setSelectedLog(item)}>
                    <circle cx={x} cy={y} r="5" fill={color} stroke="#0f172a" strokeWidth="1.5" />
                    <title>{`${item.sourceChannel}: Risk ${item.riskScore} (${item.verdict})`}</title>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* OWASP 2026 Breakdown */}
        <div className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold">OWASP 2026 &amp; Compliance Hits</h3>
              <p className="text-xs text-slate-500">LLM Top 10 + Agentic ASI01–ASI10</p>
            </div>
            <Cpu className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="space-y-3">
            {owaspEntries.length === 0 ? (
              <p className="text-xs text-slate-500">No threat flags logged yet.</p>
            ) : (
              owaspEntries.map(([code, count]) => (
                <div key={code}>
                  <div className="flex items-center justify-between text-xs font-mono mb-1">
                    <span className="font-semibold">{code}</span>
                    <span className="text-slate-500">{count} hits</span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-indigo-600 dark:bg-indigo-500 rounded-full"
                      style={{ width: `${Math.round((count / maxOwasp) * 100)}%` }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Live Interception Feed */}
      <div className="rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold">Live Interception Feed</h3>
            <p className="text-xs text-slate-500">Click any event row to open the Forensics Drawer</p>
          </div>
          <button
            onClick={() => onNavigate("ledger")}
            className="text-xs font-mono font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
          >
            VIEW FULL LEDGER →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-900/60 font-mono text-[10px] uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Channel</th>
                <th className="px-4 py-2.5">Actor / Provider</th>
                <th className="px-4 py-2.5">Payload Snippet</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Verdict</th>
                <th className="px-4 py-2.5">Tags</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {logs.slice(0, 8).map((log) => (
                <tr
                  key={log.id}
                  onClick={() => setSelectedLog(log)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition"
                >
                  <td className="px-4 py-3 font-mono text-[11px] font-semibold">{log.sourceChannel}</td>
                  <td className="px-4 py-3">
                    <div className="font-medium">{log.actorEmail}</div>
                    <div className="text-[10px] font-mono text-slate-500">{log.targetProvider}</div>
                  </td>
                  <td className="px-4 py-3 max-w-xs truncate font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    {log.originalSnippet}
                  </td>
                  <td className="px-4 py-3 font-mono font-bold">{log.riskScore}/100</td>
                  <td className="px-4 py-3">
                    <VerdictBadge verdict={log.verdict} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {log.complianceFlags.slice(0, 2).map((t) => (
                        <OwaspTag key={t} tag={t} />
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Forensics Drawer Modal */}
      {selectedLog && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex justify-end">
          <div className="w-full max-w-lg bg-white dark:bg-[#111520] h-full p-6 overflow-y-auto border-l border-slate-200 dark:border-slate-800 shadow-2xl">
            <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <span className="text-[10px] font-mono text-indigo-500 uppercase">Forensics Inspector</span>
                <h4 className="text-base font-bold">Event #{selectedLog.id}</h4>
              </div>
              <button
                onClick={() => setSelectedLog(null)}
                className="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="mt-4 space-y-4 text-xs">
              <div className="flex items-center gap-2 flex-wrap">
                <VerdictBadge verdict={selectedLog.verdict} />
                <span className="font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                  Risk: {selectedLog.riskScore}/100
                </span>
                <span className="font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                  {selectedLog.latencyMs}ms
                </span>
                <span className="font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                  {selectedLog.targetProvider}
                </span>
              </div>

              <div>
                <p className="font-mono text-[10px] uppercase text-slate-500 mb-1">Original Input</p>
                <pre className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900 font-mono text-[11px] whitespace-pre-wrap break-all">
                  {selectedLog.originalSnippet}
                </pre>
              </div>

              <div>
                <p className="font-mono text-[10px] uppercase text-slate-500 mb-1">Sanitized / Gateway Output</p>
                <pre className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/20 font-mono text-[11px] whitespace-pre-wrap break-all">
                  {selectedLog.sanitizedOutput}
                </pre>
              </div>

              <div>
                <p className="font-mono text-[10px] uppercase text-slate-500 mb-1">Triggered Rules</p>
                {selectedLog.triggeredRules.length === 0 ? (
                  <p className="text-slate-500">None — clean pass.</p>
                ) : (
                  <ul className="space-y-1">
                    {selectedLog.triggeredRules.map((r) => (
                      <li key={r} className="p-2 rounded bg-rose-500/10 text-rose-700 dark:text-rose-300 font-mono">
                        {r}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <p className="font-mono text-[10px] uppercase text-slate-500 mb-1">OWASP / Regulatory Mapping</p>
                <div className="flex flex-wrap gap-1.5">
                  {selectedLog.complianceFlags.map((f) => (
                    <OwaspTag key={f} tag={f} />
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
