import { NextRequest, NextResponse } from "next/server";

const CONTROL_PLANE_API_URL = (
  process.env.CONTROL_PLANE_API_URL ?? "http://127.0.0.1:8000/api/v1"
).replace(/\/+$/, "");

const ADMIN_SESSION_COOKIE = "agentshield_admin_jwt";

export async function POST(request: NextRequest): Promise<NextResponse> {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return NextResponse.json(
      { error_code: "INVALID_JSON", message: "Request body must be valid JSON" },
      { status: 400 },
    );
  }

  try {
    const upstream = await fetch(`${CONTROL_PLANE_API_URL}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });

    const bodyText = await upstream.text();
    if (!upstream.ok) {
      return new NextResponse(bodyText, {
        status: upstream.status,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    const data = JSON.parse(bodyText) as {
      access_token: string;
      expires_in: number;
      role: string;
      email: string;
    };

    const response = NextResponse.json(
      {
        authenticated: true,
        email: data.email,
        role: data.role,
        expires_in: data.expires_in,
      },
      { status: 200, headers: { "Cache-Control": "no-store" } },
    );
    const isLocalLoopback =
      request.nextUrl.hostname === "localhost" || request.nextUrl.hostname === "127.0.0.1";
    const isHttps =
      request.nextUrl.protocol === "https:" ||
      request.headers.get("x-forwarded-proto") === "https";
    const secureCookie =
      isHttps ||
      process.env.COOKIE_SECURE === "true" ||
      (process.env.NODE_ENV === "production" && !isLocalLoopback);

    response.cookies.set(ADMIN_SESSION_COOKIE, data.access_token, {
      httpOnly: true,
      sameSite: "lax",
      secure: secureCookie,
      path: "/",
      maxAge: data.expires_in,
    });
    return response;
  } catch {
    return NextResponse.json(
      {
        error_code: "CONTROL_PLANE_UNREACHABLE",
        message: "Unable to contact AgentShield Control Plane for authentication",
      },
      { status: 503 },
    );
  }
}
