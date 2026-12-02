import { NextResponse } from "next/server";
import { z } from "zod";
import { getMemoryStore } from "@/lib/memory-store";
import { isDatabaseConfigured } from "@/db";

const InviteSchema = z.object({
  workspaceId: z.string().default("ws_prod_core"),
  email: z.string().email(),
  displayName: z.string().min(2),
  role: z.enum(["OWNER", "SECOPS_ADMIN", "AUDITOR", "VIEWER"]).default("AUDITOR"),
});

export async function GET() {
  const store = getMemoryStore();
  return NextResponse.json({
    storageMode: isDatabaseConfigured ? "NEON_POSTGRESQL" : "LOCAL_SANDBOX_MEMORY",
    workspaces: store.workspaces,
    members: store.members,
  });
}

export async function POST(req: Request) {
  const body = await req.json();
  const parsed = InviteSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_MEMBER" }, { status: 400 });
  }

  const store = getMemoryStore();
  const created = {
    id: store.nextId++,
    workspaceId: parsed.data.workspaceId,
    userId: `usr_${Date.now()}`,
    email: parsed.data.email,
    displayName: parsed.data.displayName,
    role: parsed.data.role,
    status: "ACTIVE",
    addedAt: new Date().toISOString(),
  };
  store.members.push(created);
  return NextResponse.json({ member: created }, { status: 201 });
}

export async function PATCH(req: Request) {
  const { memberId, role } = await req.json();
  const store = getMemoryStore();
  const member = store.members.find((m) => m.id === memberId);
  if (!member) return NextResponse.json({ error: "NOT_FOUND" }, { status: 404 });
  if (["OWNER", "SECOPS_ADMIN", "AUDITOR", "VIEWER"].includes(role)) {
    member.role = role;
  }
  return NextResponse.json({ member });
}
