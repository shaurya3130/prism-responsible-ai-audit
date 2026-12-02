import { auth } from "@/lib/auth";
import { toNextJsHandler } from "better-auth/next-js";
import { NextResponse } from "next/server";

const handler = auth ? toNextJsHandler(auth) : null;

export async function GET(req: Request) {
  if (!handler) {
    return NextResponse.json({
      mode: "sandbox",
      user: {
        id: "usr_owner_01",
        name: "Ayush Pratap Singh",
        email: "ayush@prism-audit.io",
        role: "OWNER",
      },
    });
  }
  return handler.GET(req);
}

export async function POST(req: Request) {
  if (!handler) {
    return NextResponse.json({
      mode: "sandbox",
      authenticated: true,
      user: {
        id: "usr_owner_01",
        name: "Ayush Pratap Singh",
        email: "ayush@prism-audit.io",
        role: "OWNER",
      },
    });
  }
  return handler.POST(req);
}
