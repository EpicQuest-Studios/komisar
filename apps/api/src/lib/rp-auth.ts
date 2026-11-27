import { safeEqual } from "@komisar/crypto";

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
