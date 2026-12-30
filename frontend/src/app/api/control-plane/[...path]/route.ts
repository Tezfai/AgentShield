import { NextRequest, NextResponse } from "next/server";

const CONTROL_PLANE_API_URL = (
  process.env.CONTROL_PLANE_API_URL ?? "http://127.0.0.1:8000/api/v1"
).replace(/\/+$/, "");

const ADMIN_BOOTSTRAP_TOKEN =
  process.env.ADMIN_BOOTSTRAP_TOKEN ?? "dev-only-bootstrap-admin-token-replace-in-env";

const ALLOW_DEV_BOOTSTRAP_PROXY = process.env.ALLOW_DEV_BOOTSTRAP_PROXY !== "false";
const ADMIN_SESSION_COOKIE = "agentshield_admin_jwt";

const ALLOWED_ROOT_SEGMENTS = new Set([
  "health",
  "auth",
  "dashboard",
  "agents",
  "tools",
  "policies",
  "approvals",
  "audit",
  "incidents",
  "traces",
  "stream",
  "benchmarks",
  "system",
  "metrics",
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
): Promise<Response> {
  const { path } = await context.params;
  const upstreamUrl = buildSafeUpstreamUrl(path, request.nextUrl.search);

  if (!upstreamUrl) {
    return NextResponse.json(
      { error_code: "INVALID_PROXY_PATH", message: "Disallowed control plane API path" },
      { status: 400 },
    );
  }

  const headers = new Headers();
  const accept = request.headers.get("accept");
  headers.set("Accept", accept ?? "application/json");

  const cookieJwt = request.cookies.get(ADMIN_SESSION_COOKIE)?.value;
  if (cookieJwt) {
    headers.set("Authorization", `Bearer ${cookieJwt}`);
  } else if (ALLOW_DEV_BOOTSTRAP_PROXY) {
    headers.set("X-Admin-Token", ADMIN_BOOTSTRAP_TOKEN);
  }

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

    const contentType = upstreamResponse.headers.get("content-type") ?? "application/json";

    // Stream Server-Sent Events directly without buffering
    if (contentType.includes("text/event-stream") && upstreamResponse.body) {
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        headers: {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache, no-store",
          Connection: "keep-alive",
          "X-Accel-Buffering": "no",
        },
      });
    }

    const responseText = await upstreamResponse.text();
    const outHeaders: Record<string, string> = {
      "Content-Type": contentType,
      "Cache-Control": "no-store",
    };
    const disposition = upstreamResponse.headers.get("content-disposition");
    if (disposition) {
      outHeaders["Content-Disposition"] = disposition;
    }
    const bundleSha = upstreamResponse.headers.get("x-agentshield-bundle-sha256");
    if (bundleSha) {
      outHeaders["X-AgentShield-Bundle-SHA256"] = bundleSha;
    }
    const proofValid = upstreamResponse.headers.get("x-agentshield-proof-valid");
    if (proofValid) {
      outHeaders["X-AgentShield-Proof-Valid"] = proofValid;
    }

    return new NextResponse(responseText, {
      status: upstreamResponse.status,
      headers: outHeaders,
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
): Promise<Response> {
  return forwardRequest(request, context);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  return forwardRequest(request, context);
}

export async function PATCH(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<Response> {
  return forwardRequest(request, context);
}
