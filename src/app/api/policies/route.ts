import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { securityPolicies } from "@/db/schema";
import { eq, desc } from "drizzle-orm";
import { getMemoryStore } from "@/lib/memory-store";

const CreatePolicySchema = z.object({
  workspaceId: z.string().default("ws_prod_core"),
  name: z.string().min(2).max(120),
  description: z.string().max(300).default(""),
  category: z.enum(["INJECTION", "PII", "SECRETS", "AGENTIC", "RAG", "CUSTOM"]).default("CUSTOM"),
  pattern: z.string().min(1).max(500),
  action: z.enum(["BLOCK", "REDACT", "FLAG"]).default("BLOCK"),
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).default("HIGH"),
  complianceTag: z.string().min(2).max(32).default("LLM01"),
});

export async function GET() {
  if (db) {
    const rows = await db.select().from(securityPolicies).orderBy(desc(securityPolicies.id));
    return NextResponse.json({ policies: rows });
  }
  return NextResponse.json({ policies: getMemoryStore().policies });
}

export async function POST(req: Request) {
  const body = await req.json();
  const parsed = CreatePolicySchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_POLICY", details: parsed.error.flatten() }, { status: 400 });
  }
  try {
    new RegExp(parsed.data.pattern, "i");
  } catch {
    return NextResponse.json({ error: "INVALID_REGEX", message: "The regex pattern failed compilation." }, { status: 400 });
  }

  if (db) {
    const [inserted] = await db.insert(securityPolicies).values(parsed.data).returning();
    return NextResponse.json({ policy: inserted }, { status: 201 });
  }

  const store = getMemoryStore();
  const created = {
    id: store.nextId++,
    ...parsed.data,
    enabled: true,
    hitCount: 0,
    createdAt: new Date().toISOString(),
  };
  store.policies.unshift(created);
  return NextResponse.json({ policy: created }, { status: 201 });
}

export async function PATCH(req: Request) {
  const { id, enabled } = await req.json();
  if (typeof id !== "number") return NextResponse.json({ error: "MISSING_ID" }, { status: 400 });

  if (db) {
    const [updated] = await db
      .update(securityPolicies)
      .set({ enabled: Boolean(enabled) })
      .where(eq(securityPolicies.id, id))
      .returning();
    return NextResponse.json({ policy: updated });
  }

  const store = getMemoryStore();
  const found = store.policies.find((p) => p.id === id);
  if (!found) return NextResponse.json({ error: "NOT_FOUND" }, { status: 404 });
  found.enabled = Boolean(enabled);
  return NextResponse.json({ policy: found });
}

export async function DELETE(req: Request) {
  const { searchParams } = new URL(req.url);
  const id = Number(searchParams.get("id"));
  if (!id) return NextResponse.json({ error: "MISSING_ID" }, { status: 400 });

  if (db) {
    await db.delete(securityPolicies).where(eq(securityPolicies.id, id));
    return NextResponse.json({ deleted: id });
  }

  const store = getMemoryStore();
  store.policies = store.policies.filter((p) => p.id !== id);
  return NextResponse.json({ deleted: id });
}
