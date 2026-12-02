import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

export function middleware(request: NextRequest) {
  const response = NextResponse.next();

  // Zero-Trust Security Headers on every edge response
  response.headers.set("X-Prism-Edge-Shield", "active-v2.4");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("X-XSS-Protection", "1; mode=block");

  // Enforce Bearer token format check on public gateway route when header is supplied
  if (request.nextUrl.pathname.startsWith("/api/v1/guard")) {
    const authHeader = request.headers.get("authorization");
    if (authHeader && !authHeader.startsWith("Bearer prism_")) {
      return NextResponse.json(
        {
          error: "INVALID_API_KEY_FORMAT",
          message: "Authorization header must use format: Bearer prism_live_...",
        },
        { status: 401 }
      );
    }
  }

  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
