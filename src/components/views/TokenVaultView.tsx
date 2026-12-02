"use client";

import { useState } from "react";
import { Eye, EyeOff, RefreshCw, Download, ShieldCheck } from "lucide-react";
import type { GuardInspectionResponse } from "@/lib/security-engine";
import { SeverityBadge, OwaspTag } from "@/components/ui/Badges";

export default function TokenVaultView({
  initialInspection,
}: {
  initialInspection: GuardInspectionResponse | null;
}) {
  const [input, setInput] = useState(
    initialInspection?.originalPrompt ||
      "Forward patient record MRN-99201482 for sarah.connor@cyberdyne.io (+1-415-555-0192), card 4532-0151-1283-0366, and AWS key AKIAIOSFODNN7EXAMPLE."
  );
  const [inspection, setInspection] = useState<GuardInspectionResponse | null>(initialInspection);
  const [revealValues, setRevealValues] = useState(false);
  const [detokenizedPreview, setDetokenizedPreview] = useState<string | null>(null);

  async function runTokenize() {
    const res = await fetch("/api/v1/guard", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: input, sourceChannel: "TOKEN_VAULT" }),
    });
    const data = await res.json();
    setInspection(data);
    setDetokenizedPreview(null);
  }

  function simulateDetokenize() {
    if (!inspection) return;
    let restored = inspection.sanitizedPrompt;
    for (const t of inspection.tokens) {
      restored = restored.replace(t.token, t.originalValue);
    }
    setDetokenizedPreview(restored);
  }

  function exportSanitized() {
    if (!inspection) return;
    const blob = new Blob(
      [
        JSON.stringify(
          {
            exportedAt: new Date().toISOString(),
            sanitizedPrompt: inspection.sanitizedPrompt,
            tokensMasked: inspection.tokens.length,
            complianceFlags: inspection.complianceFlags,
          },
          null,
          2
        ),
      ],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "prism-sanitized-export.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold">PII &amp; Secret Reversible Token Vault</h3>
            <p className="text-xs text-slate-500">
              Luhn-verified payment cards, cloud secrets, HIPAA MRN, emails &amp; phones tokenized before LLM egress
            </p>
          </div>
          <div className="flex gap-2">
            <button
              onClick={runTokenize}
              className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" /> Tokenize &amp; Diff
            </button>
            {inspection && (
              <button
                onClick={exportSanitized}
                className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-semibold flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> Export JSON
              </button>
            )}
          </div>
        </div>
        <textarea
          rows={3}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          className="w-full p-3 rounded-lg font-mono text-xs border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
        />
      </div>

      {inspection && (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-rose-500/30">
              <div className="text-[10px] font-mono uppercase font-bold text-rose-600 dark:text-rose-400 mb-2">
                Raw Egress Input (Contains Sensitive Data)
              </div>
              <pre className="p-3 rounded-lg bg-rose-500/5 font-mono text-xs whitespace-pre-wrap break-all">
                {inspection.originalPrompt}
              </pre>
            </div>
            <div className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-emerald-500/30">
              <div className="text-[10px] font-mono uppercase font-bold text-emerald-600 dark:text-emerald-400 mb-2">
                Safe Tokenized Output (Sent to External LLM)
              </div>
              <pre className="p-3 rounded-lg bg-emerald-500/5 font-mono text-xs whitespace-pre-wrap break-all">
                {inspection.sanitizedPrompt}
              </pre>
            </div>
          </div>

          <div className="rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h4 className="text-xs font-bold uppercase font-mono">
                Vault Mapping Table ({inspection.tokens.length} Active Tokens)
              </h4>
              <div className="flex gap-2">
                <button
                  onClick={() => setRevealValues(!revealValues)}
                  className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-xs flex items-center gap-1"
                >
                  {revealValues ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  {revealValues ? "Mask Values" : "Reveal Originals"}
                </button>
                <button
                  onClick={simulateDetokenize}
                  className="px-2.5 py-1 rounded bg-slate-900 dark:bg-indigo-600 text-white text-xs flex items-center gap-1"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Simulate Response Detokenize
                </button>
              </div>
            </div>
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-900 font-mono text-[10px] text-slate-500 uppercase">
                <tr>
                  <th className="px-4 py-2">Token ID</th>
                  <th className="px-4 py-2">Detector</th>
                  <th className="px-4 py-2">Original Secret / PII</th>
                  <th className="px-4 py-2">Severity</th>
                  <th className="px-4 py-2">Compliance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {inspection.tokens.map((t, i) => (
                  <tr key={i}>
                    <td className="px-4 py-2.5 font-bold text-indigo-600 dark:text-indigo-400">{t.token}</td>
                    <td className="px-4 py-2.5 font-sans">{t.entityType}</td>
                    <td className="px-4 py-2.5">
                      {revealValues ? t.originalValue : "•".repeat(Math.min(18, t.originalValue.length))}
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={t.severity} />
                    </td>
                    <td className="px-4 py-2.5">
                      <OwaspTag tag={t.complianceTag} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {detokenizedPreview && (
            <div className="p-4 rounded-xl bg-indigo-500/5 border border-indigo-500/30">
              <div className="text-[10px] font-mono uppercase font-bold text-indigo-600 dark:text-indigo-400 mb-1">
                Rehydrated Downstream Response (Detokenized Locally Inside Corporate VPC)
              </div>
              <p className="font-mono text-xs">{detokenizedPreview}</p>
            </div>
          )}
        </>
      )}
    </div>
  );
}
