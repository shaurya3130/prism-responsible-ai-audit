import { NextResponse } from "next/server";
import { z } from "zod";
import { randomBytes } from "crypto";
import { db } from "@/db";
import { webhookEndpoints } from "@/db/schema";
import { eq, desc } from "drizzle-orm";
import { getMemoryStore } from "@/lib/memory-store";
import { dispatchSignedWebhook } from "@/lib/webhooks";

const CreateHookSchema = z.object({
  workspaceId: z.string().default("ws_prod_core"),
  name: z.string().min(2).max(100),
  provider: z.enum(["SLACK", "DISCORD", "PAGERDUTY", "SPLUNK", "CUSTOM_SIEM"]).default("CUSTOM_SIEM"),
  url: z.string().url(),
  events: z.array(z.string()).min(1).default(["BLOCKED", "CRITICAL_AGENT"]),
});

export async function GET() {
  if (db) {
    const rows = await db.select().from(webhookEndpoints).orderBy(desc(webhookEndpoints.id));
    return NextResponse.json({ webhooks: rows });
  }
  return NextResponse.json({ webhooks: getMemoryStore().webhooks });
}

export async function POST(req: Request) {
  const body = await req.json();

  // Live HMAC-SHA256 Test-Fire Mode
  if (body?.action === "test" && typeof body.id === "number") {
    const store = getMemoryStore();
    const hook = store.webhooks.find((w) => w.id === body.id);
    if (!hook) return NextResponse.json({ error: "WEBHOOK_NOT_FOUND" }, { status: 404 });

    const delivery = await dispatchSignedWebhook(hook, "PRISM_TEST_ALERT", {
      severity: "CRITICAL",
      verdict: "BLOCKED",
      owaspTag: "ASI05",
      summary: "Simulated RCE shell_exec interception verified via HMAC-SHA256.",
    });
    hook.lastDeliveryStatus = delivery.status;
    hook.lastTriggeredAt = new Date().toISOString();
    return NextResponse.json({ delivery });
  }

  const parsed = CreateHookSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_WEBHOOK", details: parsed.error.flatten() }, { status: 400 });
  }

  const signingSecret = `whsec_prism_${randomBytes(16).toString("hex")}`;

  if (db) {
    const [inserted] = await db
      .insert(webhookEndpoints)
      .values({ ...parsed.data, signingSecret })
      .returning();
    return NextResponse.json({ webhook: inserted }, { status: 201 });
  }

  const store = getMemoryStore();
  const created = {
    id: store.nextId++,
    ...parsed.data,
    signingSecret,
    enabled: true,
    lastDeliveryStatus: null,
    lastTriggeredAt: null,
    createdAt: new Date().toISOString(),
  };
  store.webhooks.unshift(created);
  return NextResponse.json({ webhook: created }, { status: 201 });
}

export async function DELETE(req: Request) {
  const { searchParams } = new URL(req.url);
  const id = Number(searchParams.get("id"));
  if (!id) return NextResponse.json({ error: "MISSING_ID" }, { status: 400 });

  if (db) {
    await db.delete(webhookEndpoints).where(eq(webhookEndpoints.id, id));
    return NextResponse.json({ deleted: id });
  }

  const store = getMemoryStore();
  store.webhooks = store.webhooks.filter((w) => w.id !== id);
  return NextResponse.json({ deleted: id });
}
