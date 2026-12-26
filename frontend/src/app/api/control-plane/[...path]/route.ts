import { NextRequest, NextResponse } from "next/server";

const CONTROL_PLANE_API_URL = (
  process.env.CONTROL_PLANE_API_URL ?? "http://127.0.0.1:8000/api/v1"
).replace(/\/+$/, "");

const ADMIN_BOOTSTRAP_TOKEN =
  process.env.ADMIN_BOOTSTRAP_TOKEN ?? "dev-only-bootstrap-admin-token-replace-in-env";

const ALLOWED_ROOT_SEGMENTS = new Set([
  "health",
  "auth",
  "dashboard",
  "agents",
  "tools",
  "policies",
  "approvals",
  "audit",
]);

function buildSafeUpstreamUrl(segments: string[], search: string): string | null {
  if (segments.length === 0) {
    return null;
  }
  if (!ALLOWED_ROOT_SEGMENTS.has(segments[0])) {
    return null;
  }
  for (const segment of segments) {
    if (!segment || segment === "." || segment === ".." || segment.includes("\\")) {
      return null;
    }
  }
  const encodedPath = segments.map((s) => encodeURIComponent(s)).join("/");
  return `${CONTROL_PLANE_API_URL}/${encodedPath}${search}`;
}

async function forwardRequest(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  const { path } = await context.params;
  const upstreamUrl = buildSafeUpstreamUrl(path, request.nextUrl.search);

  if (!upstreamUrl) {
    return NextResponse.json(
      { error_code: "INVALID_PROXY_PATH", message: "Disallowed control plane API path" },
      { status: 400 },
    );
  }

  const headers = new Headers();
  headers.set("Accept", "application/json");
  headers.set("X-Admin-Token", ADMIN_BOOTSTRAP_TOKEN);

  let body: string | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    const contentType = request.headers.get("content-type");
    if (contentType) {
      headers.set("Content-Type", contentType);
    }
    body = await request.text();
  }

  try {
    const upstreamResponse = await fetch(upstreamUrl, {
      method: request.method,
      headers,
      body,
      cache: "no-store",
    });

    const responseText = await upstreamResponse.text();
    return new NextResponse(responseText, {
      status: upstreamResponse.status,
      headers: {
        "Content-Type": upstreamResponse.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      {
        error_code: "CONTROL_PLANE_UNREACHABLE",
        message: "Unable to connect to AgentShield Control Plane backend",
      },
      { status: 503 },
    );
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  return forwardRequest(request, context);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  return forwardRequest(request, context);
}

export async function PATCH(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  return forwardRequest(request, context);
}
