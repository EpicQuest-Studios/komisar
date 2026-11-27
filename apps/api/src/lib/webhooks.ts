import type { Env } from "@komisar/config";
import { hmacSha256, uuidv7 } from "@komisar/crypto";
import { recordHttpClientRequest } from "./otel.js";

export interface WebhookDeps {
  env: Pick<Env, "EVENT_WEBHOOK_URL" | "EVENT_WEBHOOK_SECRET">;
}

export interface SecurityEventInput {
  /** Event type, using the same action vocabulary as the audit log. */
  type: string;
  /** Pairwise subject the event concerns. */
  sub: string;
  /** Actor that triggered the event (for example `operator` or `user:<sub>`). */
  actor: string;
  /** Optional event-specific details. */
  data?: Record<string, unknown> | undefined;
}

export interface SecurityEventPayload {
  id: string;
  type: string;
  occurredAt: string;
  sub: string;
  actor: string;
  data?: Record<string, unknown> | undefined;
}

/**
 * Build the X-Komisar-Signature header value for a webhook delivery:
 * `t=<unix_seconds>,v1=<hex HMAC-SHA256 of "<t>.<rawBody>" under secret>`.
 * Receivers recompute the HMAC over the same timestamp + raw body and compare
 * with a timing-safe equality check.
 */
export function signWebhookPayload(
  secret: string,
  timestampSeconds: number,
  rawBody: string,
): string {
  const signature = hmacSha256(secret, `${timestampSeconds}.${rawBody}`).toString("hex");
  return `t=${timestampSeconds},v1=${signature}`;
}

function logDeliveryFailure(eventType: string, webhookHost: string | null, err: unknown): void {
  // The failure record intentionally carries only the event type and the
  // destination host — never the signature, the request body, or
  // EVENT_WEBHOOK_SECRET.
  console.error(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "error",
      service: "komisar-api",
      msg: "security event webhook delivery failed",
      eventType,
      webhookHost,
      error: err instanceof Error ? err.message : String(err),
    }),
  );
}

async function deliverSecurityEvent(
  url: string,
  signature: string,
  rawBody: string,
  eventType: string,
): Promise<void> {
  const start = performance.now();
  let parsedUrl: URL | null = null;
  let status: number | undefined;
  let errorType: string | undefined;
  try {
    parsedUrl = new URL(url);
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-komisar-signature": signature,
      },
      body: rawBody,
      redirect: "error",
      signal: AbortSignal.timeout(5_000),
    });
    status = res.status;
    if (!res.ok) {
      errorType = String(res.status);
      throw new Error(`event webhook returned HTTP ${res.status}`);
    }
  } catch (err) {
    if (!errorType) {
      errorType = err instanceof Error ? err.name : "Error";
    }
    logDeliveryFailure(eventType, parsedUrl?.hostname ?? null, err);
  } finally {
    if (parsedUrl) {
      recordHttpClientRequest({
        method: "POST",
        serverAddress: parsedUrl.hostname,
        route: parsedUrl.pathname,
        durationSeconds: (performance.now() - start) / 1000,
        ...(status !== undefined ? { status } : {}),
        ...(errorType ? { errorType } : {}),
      });
    }
  }
}

/**
 * Emit a signed security event to the configured webhook. No-ops unless both
 * EVENT_WEBHOOK_URL and EVENT_WEBHOOK_SECRET are set. Delivery is
 * at-most-once and asynchronous: the returned promise resolves after the
 * delivery attempt finishes (delivery failures are caught and logged, never
 * thrown), so request handlers should fire-and-forget it with
 * `void emitSecurityEvent(...)` rather than extending the response path.
 */
export function emitSecurityEvent(
  deps: WebhookDeps,
  input: SecurityEventInput,
): Promise<void> {
  const url = deps.env.EVENT_WEBHOOK_URL;
  const secret = deps.env.EVENT_WEBHOOK_SECRET;
  if (!url || !secret) return Promise.resolve();

  const payload: SecurityEventPayload = {
    id: uuidv7(),
    type: input.type,
    occurredAt: new Date().toISOString(),
    sub: input.sub,
    actor: input.actor,
    ...(input.data ? { data: input.data } : {}),
  };
  const rawBody = JSON.stringify(payload);
  const timestampSeconds = Math.floor(Date.now() / 1000);
  const signature = signWebhookPayload(secret, timestampSeconds, rawBody);
  return deliverSecurityEvent(url, signature, rawBody, payload.type);
}
