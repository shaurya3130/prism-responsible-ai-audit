import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { gatewayKeys } from "@/db/schema";
import { eq, desc } from "drizzle-orm";
import { getMemoryStore, DEMO_SANDBOX_KEY } from "@/lib/memory-store";
import { generateApiKey } from "@/lib/utils";

const CreateKeySchema = z.object({
  workspaceId: z.string().default("ws_prod_core"),
  label: z.string().min(2).max(100),
  environment: z.enum(["production", "staging"]).default("production"),
  tokenBudget: z.number().int().min(10000).max(50000000).default(500000),
});

export async function GET() {
  if (db) {
    const rows = await db.select().from(gatewayKeys).orderBy(desc(gatewayKeys.id));
    return NextResponse.json({ keys: rows, sandboxKeyHint: null });
  }
  return NextResponse.json({
    keys: getMemoryStore().keys,
    sandboxKeyHint: DEMO_SANDBOX_KEY,
  });
}

export async function POST(req: Request) {
  const body = await req.json();
  const parsed = CreateKeySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_KEY_REQUEST" }, { status: 400 });
  }

  const { rawKey, keyPrefix, keyHash } = generateApiKey(parsed.data.environment);

  if (db) {
    const [inserted] = await db
      .insert(gatewayKeys)
      .values({
        workspaceId: parsed.data.workspaceId,
        label: parsed.data.label,
        keyPrefix,
        keyHash,
        environment: parsed.data.environment,
        tokenBudget: parsed.data.tokenBudget,
      })
      .returning();
    return NextResponse.json({ key: inserted, rawKey }, { status: 201 });
  }

  const store = getMemoryStore();
  const created = {
    id: store.nextId++,
    workspaceId: parsed.data.workspaceId,
    label: parsed.data.label,
    keyPrefix,
    keyHash,
    environment: parsed.data.environment,
    tokenBudget: parsed.data.tokenBudget,
    tokensUsed: 0,
    requestCount: 0,
    lastUsedAt: null,
    revoked: false,
    createdAt: new Date().toISOString(),
  };
  store.keys.unshift(created);
  return NextResponse.json({ key: created, rawKey }, { status: 201 });
}

export async function DELETE(req: Request) {
  const { searchParams } = new URL(req.url);
  const id = Number(searchParams.get("id"));
  if (!id) return NextResponse.json({ error: "MISSING_ID" }, { status: 400 });

  if (db) {
    await db.update(gatewayKeys).set({ revoked: true }).where(eq(gatewayKeys.id, id));
    return NextResponse.json({ revoked: id });
  }

  const store = getMemoryStore();
  const found = store.keys.find((k) => k.id === id);
  if (found) found.revoked = true;
  return NextResponse.json({ revoked: id });
}
