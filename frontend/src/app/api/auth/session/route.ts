import { NextRequest, NextResponse } from "next/server";

const CONTROL_PLANE_API_URL = (
  process.env.CONTROL_PLANE_API_URL ?? "http://127.0.0.1:8000/api/v1"
).replace(/\/+$/, "");

const ADMIN_BOOTSTRAP_TOKEN =
  process.env.ADMIN_BOOTSTRAP_TOKEN ?? "dev-only-bootstrap-admin-token-replace-in-env";

const ALLOW_DEV_BOOTSTRAP_PROXY = process.env.ALLOW_DEV_BOOTSTRAP_PROXY !== "false";
const ADMIN_SESSION_COOKIE = "agentshield_admin_jwt";

export async function GET(request: NextRequest): Promise<NextResponse> {
  const cookieJwt = request.cookies.get(ADMIN_SESSION_COOKIE)?.value;
  const headers = new Headers({ Accept: "application/json" });

  if (cookieJwt) {
    headers.set("Authorization", `Bearer ${cookieJwt}`);
  } else if (ALLOW_DEV_BOOTSTRAP_PROXY) {
    headers.set("X-Admin-Token", ADMIN_BOOTSTRAP_TOKEN);
  } else {
    return NextResponse.json(
      { authenticated: false, principal: null },
      { status: 200, headers: { "Cache-Control": "no-store" } },
    );
  }

  try {
    const upstream = await fetch(`${CONTROL_PLANE_API_URL}/auth/me`, {
      method: "GET",
      headers,
      cache: "no-store",
    });
    if (!upstream.ok) {
      return NextResponse.json(
        { authenticated: false, principal: null },
        { status: 200, headers: { "Cache-Control": "no-store" } },
      );
    }
    const principal = (await upstream.json()) as {
      actor_id: string;
      email: string;
      role: string;
      auth_method: string;
    };
    return NextResponse.json(
      { authenticated: true, principal },
      { status: 200, headers: { "Cache-Control": "no-store" } },
    );
  } catch {
    return NextResponse.json(
      { authenticated: false, principal: null },
      { status: 200, headers: { "Cache-Control": "no-store" } },
    );
  }
}
