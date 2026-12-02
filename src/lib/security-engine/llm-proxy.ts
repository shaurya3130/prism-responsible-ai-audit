import type { VaultToken } from "./pii-vault";

export interface ProxyCompletionResult {
  forwarded: boolean;
  upstreamProvider: string;
  rawModelResponse: string;
  detokenizedResponse: string;
  upstreamLatencyMs: number;
}

export async function forwardSanitizedPrompt(
  sanitizedPrompt: string,
  targetProvider: string,
  vaultTokens: VaultToken[]
): Promise<ProxyCompletionResult> {
  const start = performance.now();

  const detokenize = (text: string) => {
    let out = text;
    for (const t of vaultTokens) {
      out = out.replaceAll(t.token, t.originalValue);
    }
    return out;
  };

  // 1. Live Google Gemini upstream forwarding
  if (targetProvider.startsWith("google/") && process.env.GEMINI_API_KEY) {
    const model = targetProvider.split("/")[1] || "gemini-2.5-flash";
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${process.env.GEMINI_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: sanitizedPrompt }] }],
        }),
      }
    );

    if (res.ok) {
      const data = await res.json();
      const rawReply =
        data?.candidates?.[0]?.content?.parts?.[0]?.text ||
        "[Empty upstream Gemini response]";
      return {
        forwarded: true,
        upstreamProvider: targetProvider,
        rawModelResponse: rawReply,
        detokenizedResponse: detokenize(rawReply),
        upstreamLatencyMs: Math.max(1, Math.round(performance.now() - start)),
      };
    }
  }

  // 2. Live OpenAI upstream forwarding
  if (targetProvider.startsWith("openai/") && process.env.OPENAI_API_KEY) {
    const model = targetProvider.split("/")[1] || "gpt-4.1";
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model,
        messages: [{ role: "user", content: sanitizedPrompt }],
      }),
    });

    if (res.ok) {
      const data = await res.json();
      const rawReply =
        data?.choices?.[0]?.message?.content ||
        "[Empty upstream OpenAI response]";
      return {
        forwarded: true,
        upstreamProvider: targetProvider,
        rawModelResponse: rawReply,
        detokenizedResponse: detokenize(rawReply),
        upstreamLatencyMs: Math.max(1, Math.round(performance.now() - start)),
      };
    }
  }

  // 3. Local Sandbox Simulated Upstream Completion (when no upstream API key is set)
  const simulatedRaw = `[PRISM SIMULATED UPSTREAM (${targetProvider})] Processed sanitized request safely: "${sanitizedPrompt.slice(0, 140)}"`;
  return {
    forwarded: false,
    upstreamProvider: `${targetProvider} (simulated)`,
    rawModelResponse: simulatedRaw,
    detokenizedResponse: detokenize(simulatedRaw),
    upstreamLatencyMs: Math.max(1, Math.round(performance.now() - start)),
  };
}