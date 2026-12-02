"use client";

import { cn } from "@/lib/utils";

export function VerdictBadge({ verdict }: { verdict: string }) {
  const styles: Record<string, string> = {
    BLOCKED: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
    QUARANTINED: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
    REDACTED: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    DRIFT_DETECTED: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    REQUIRES_HITL: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    ALLOWED: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    CLEAN: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    VERIFIED: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 text-[10px] font-mono font-bold uppercase tracking-wider rounded border",
        styles[verdict] || "bg-slate-500/15 text-slate-600 border-slate-500/30"
      )}
    >
      {verdict}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    CRITICAL: "bg-rose-600 text-white",
    HIGH: "bg-orange-500 text-white",
    MEDIUM: "bg-amber-500 text-slate-950",
    LOW: "bg-sky-500 text-white",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-bold uppercase rounded",
        styles[severity] || "bg-slate-600 text-white"
      )}
    >
      {severity}
    </span>
  );
}

export function OwaspTag({ tag }: { tag: string }) {
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 border border-indigo-500/25">
      {tag}
    </span>
  );
}
