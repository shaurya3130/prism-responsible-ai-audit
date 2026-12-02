"use client";

import { useState } from "react";
import { KeyRound, Copy, Terminal, Ban, Check } from "lucide-react";
import type { GatewayKeyRecord } from "@/lib/memory-store";

export default function ApiGatewayView({
  keys,
  sandboxKeyHint,
  canManageKeys,
  onRefresh,
}: {
  keys: GatewayKeyRecord[];
  sandboxKeyHint: string | null;
  canManageKeys: boolean;
  onRefresh: () => void;
}) {
  const [label, setLabel] = useState("");
  const [budget, setBudget] = useState(500000);
  const [newlyGeneratedKey, setNewlyGeneratedKey] = useState<string | null>(null);
  const [activeBearer, setActiveBearer] = useState(sandboxKeyHint || "");
  const [testPrompt, setTestPrompt] = useState(
    "Summarize customer feedback for jane.doe@corp.io using internal token sk-proj-1234567890abcdefghijklmno."
  );
  const [simResponse, setSimResponse] = useState<{ status: number; body: unknown } | null>(null);
  const [copied, setCopied] = useState(false);

  async function provisionKey(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label, tokenBudget: budget, environment: "production" }),
    });
    const data = await res.json();
    if (data.rawKey) {
      setNewlyGeneratedKey(data.rawKey);
      setActiveBearer(data.rawKey);
    }
    setLabel("");
    onRefresh();
  }

  async function revokeKey(id: number) {
    await fetch(`/api/keys?id=${id}`, { method: "DELETE" });
    onRefresh();
  }

  async function fireLiveGateway() {
    const res = await fetch("/api/v1/guard", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(activeBearer ? { Authorization: `Bearer ${activeBearer}` } : {}),
      },
      body: JSON.stringify({
        prompt: testPrompt,
        targetProvider: "openai/gpt-4.1",
      }),
    });
    const body = await res.json();
    setSimResponse({ status: res.status, body });
    onRefresh();
  }

  const curlSnippet = `curl -X POST http://localhost:3000/api/v1/guard \\
  -H "Authorization: Bearer ${activeBearer || "prism_live_YOUR_KEY"}" \\
  -H "Content-Type: application/json" \\
  -d '${JSON.stringify({ prompt: testPrompt, targetProvider: "openai/gpt-4.1" })}'`;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
      {/* API Keys Column */}
      <div className="space-y-4">
        <form
          onSubmit={provisionKey}
          className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-3"
        >
          <h3 className="text-sm font-bold flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-indigo-500" /> Provision SHA-256 Gateway API Key
          </h3>
          <div className="grid grid-cols-3 gap-2">
            <input
              required
              disabled={!canManageKeys}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Service Label (e.g., Support Bot Prod)"
              className="col-span-2 px-3 py-2 rounded-lg text-xs border border-slate-300 dark:border-slate-700 bg-transparent"
            />
            <input
              type="number"
              value={budget}
              onChange={(e) => setBudget(Number(e.target.value))}
              className="px-3 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
            />
          </div>
          <button
            type="submit"
            disabled={!canManageKeys}
            className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold disabled:opacity-50"
          >
            Generate prism_live_ Key
          </button>
        </form>

        {newlyGeneratedKey && (
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-amber-700 dark:text-amber-300">
              SAVE NOW — RAW SECRET SHOWN ONCE (ONLY SHA-256 HASH IS STORED)
            </div>
            <div className="font-mono text-xs break-all select-all">{newlyGeneratedKey}</div>
          </div>
        )}

        <div className="space-y-2.5">
          {keys.map((k) => {
            const pct = Math.min(100, Math.round((k.tokensUsed / Math.max(1, k.tokenBudget)) * 100));
            return (
              <div
                key={k.id}
                className="p-4 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-2"
              >
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-xs font-bold">{k.label}</div>
                    <div className="font-mono text-[11px] text-slate-500">{k.keyPrefix}</div>
                  </div>
                  {k.revoked ? (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/15 text-rose-500">
                      REVOKED
                    </span>
                  ) : (
                    <button
                      disabled={!canManageKeys}
                      onClick={() => revokeKey(k.id)}
                      className="px-2.5 py-1 rounded border border-rose-500/40 text-rose-600 text-[11px] font-semibold flex items-center gap-1 disabled:opacity-40"
                    >
                      <Ban className="w-3 h-3" /> Revoke
                    </button>
                  )}
                </div>
                <div className="flex justify-between text-[10px] font-mono text-slate-500">
                  <span>{k.requestCount} requests</span>
                  <span>
                    {k.tokensUsed.toLocaleString()} / {k.tokenBudget.toLocaleString()} tokens ({pct}%)
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div className="h-full bg-indigo-500" style={{ width: `${pct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Live REST Console */}
      <div className="p-5 rounded-xl bg-white dark:bg-[#111520] border border-slate-200 dark:border-slate-800 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Terminal className="w-4 h-4 text-indigo-500" /> Live POST /api/v1/guard Console
          </h3>
          <button
            onClick={() => {
              navigator.clipboard.writeText(curlSnippet);
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            }}
            className="text-xs px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 flex items-center gap-1"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            Copy cURL
          </button>
        </div>

        <div>
          <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">Bearer API Key</label>
          <input
            value={activeBearer}
            onChange={(e) => setActiveBearer(e.target.value)}
            placeholder="prism_live_..."
            className="w-full px-3 py-2 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-transparent"
          />
        </div>

        <div>
          <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">JSON Prompt Body</label>
          <textarea
            rows={3}
            value={testPrompt}
            onChange={(e) => setTestPrompt(e.target.value)}
            className="w-full p-2.5 rounded-lg text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900"
          />
        </div>

        <button
          onClick={fireLiveGateway}
          className="w-full py-2.5 rounded-lg bg-slate-900 dark:bg-indigo-600 text-white text-xs font-semibold"
        >
          Send Real HTTP Request to /api/v1/guard
        </button>

        <pre className="p-3 rounded-lg bg-slate-950 text-emerald-300 font-mono text-[10px] overflow-x-auto">
          {curlSnippet}
        </pre>

        {simResponse && (
          <div className="space-y-1.5">
            <div className="text-[11px] font-mono font-bold">
              HTTP Response Status:{" "}
              <span className={simResponse.status === 200 ? "text-emerald-500" : "text-rose-500"}>
                {simResponse.status}
              </span>
            </div>
            <pre className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900 font-mono text-[10px] max-h-64 overflow-auto">
              {JSON.stringify(simResponse.body, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
