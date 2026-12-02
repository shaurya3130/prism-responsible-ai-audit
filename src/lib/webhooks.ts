import { hmacSha256 } from "./utils";
import type { WebhookRecord } from "./memory-store";

export interface WebhookDispatchResult {
  webhookId: number;
  name: string;
  provider: string;
  url: string;
  signatureHeader: string;
  timestamp: string;
  payload: Record<string, unknown>;
  status: number;
  simulated: boolean;
  deliveryLatencyMs: number;
}

export async function dispatchSignedWebhook(
  hook: WebhookRecord,
  eventType: string,
  data: Record<string, unknown>
): Promise<WebhookDispatchResult> {
  const start = performance.now();
  const timestamp = String(Math.floor(Date.now() / 1000));
  const payload = {
    id: `evt_${Date.now()}`,
    source: "prism-responsible-ai-audit",
    event: eventType,
    workspaceId: hook.workspaceId,
    timestamp: new Date().toISOString(),
    data,
  };

  const bodyStr = JSON.stringify(payload);
  const signature = hmacSha256(hook.signingSecret, `${timestamp}.${bodyStr}`);
  const signatureHeader = `t=${timestamp},v1=${signature}`;

  // Avoid outbound network hangs on demo/internal placeholder URLs
  const isDemoUrl =
    hook.url.includes("DEMO_SIMULATED") ||
    hook.url.includes(".local") ||
    hook.url.includes(".internal") ||
    hook.url.includes("example.com");

  if (isDemoUrl) {
    return {
      webhookId: hook.id,
      name: hook.name,
      provider: hook.provider,
      url: hook.url,
      signatureHeader,
      timestamp,
      payload,
      status: 200,
      simulated: true,
      deliveryLatencyMs: Math.max(12, Math.round(performance.now() - start) + 18),
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(hook.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Prism-Event": eventType,
        "X-Prism-Signature-256": signatureHeader,
        "User-Agent": "PRISM-Gateway-SIEM/2.4",
      },
      body: bodyStr,
      signal: controller.signal,
    });
    clearTimeout(timer);

    return {
      webhookId: hook.id,
      name: hook.name,
      provider: hook.provider,
      url: hook.url,
      signatureHeader,
      timestamp,
      payload,
      status: res.status,
      simulated: false,
      deliveryLatencyMs: Math.max(1, Math.round(performance.now() - start)),
    };
  } catch {
    return {
      webhookId: hook.id,
      name: hook.name,
      provider: hook.provider,
      url: hook.url,
      signatureHeader,
      timestamp,
      payload,
      status: 503,
      simulated: false,
      deliveryLatencyMs: Math.max(1, Math.round(performance.now() - start)),
    };
  }
}
