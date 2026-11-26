import type { Context } from "hono";
import { safeEqual } from "@komisar/crypto";
import type { AppDeps } from "../app.js";

export interface RpClientAuthentication {
  authorized: boolean;
  body: Record<string, unknown>;
}

export function parseBasicAuth(header?: string | undefined): {
  clientId?: string | undefined;
  clientSecret?: string | undefined;
} {
  if (!header?.startsWith("Basic ")) return {};
  try {
    const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    if (idx <= 0) return {};
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
    };
  } catch {
    return {};
  }
}

function constantTimeStringEqual(a: string, b: string): boolean {
  return safeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export function clientCredentialsValid(
  clientId: string | undefined,
  clientSecret: string | undefined,
  expectedClientId: string,
  expectedClientSecret: string,
): boolean {
  if (!clientId || !clientSecret) return false;
  return (
    constantTimeStringEqual(clientId, expectedClientId) &&
    constantTimeStringEqual(clientSecret, expectedClientSecret)
  );
}

async function readRpBody(c: Context): Promise<Record<string, unknown>> {
  const contentType = c.req.header("content-type") ?? "";
  const isJson = contentType.includes("application/json");
  const isForm = contentType.includes("application/x-www-form-urlencoded");
  if (!isJson && !isForm) return {};
  const text = await c.req.text();
  if (!text.trim()) return {};
  if (isForm) return Object.fromEntries(new URLSearchParams(text));
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : {};
  } catch {
    return {};
  }
}

export async function authenticateRpClient(
  c: Context,
  deps: AppDeps,
): Promise<RpClientAuthentication> {
  const basic = parseBasicAuth(c.req.header("authorization"));
  const body = await readRpBody(c);
  const clientId = typeof body.client_id === "string" ? body.client_id : basic.clientId;
  const clientSecret =
    typeof body.client_secret === "string" ? body.client_secret : basic.clientSecret;
  return {
    authorized: clientCredentialsValid(
      clientId,
      clientSecret,
      deps.env.CLIENT_ID,
      deps.env.CLIENT_SECRET,
    ),
    body,
  };
}
