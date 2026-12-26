import { NextRequest, NextResponse } from "next/server";

const ADMIN_SESSION_COOKIE = "agentshield_admin_jwt";

export async function POST(request: NextRequest): Promise<NextResponse> {
  const isLocalLoopback =
    request.nextUrl.hostname === "localhost" || request.nextUrl.hostname === "127.0.0.1";
  const isHttps =
    request.nextUrl.protocol === "https:" ||
    request.headers.get("x-forwarded-proto") === "https";
  const secureCookie =
    isHttps ||
    process.env.COOKIE_SECURE === "true" ||
    (process.env.NODE_ENV === "production" && !isLocalLoopback);

  const response = NextResponse.json(
    { authenticated: false },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
  response.cookies.set(ADMIN_SESSION_COOKIE, "", {
    httpOnly: true,
    sameSite: "lax",
    secure: secureCookie,
    path: "/",
    maxAge: 0,
  });
  return response;
}
