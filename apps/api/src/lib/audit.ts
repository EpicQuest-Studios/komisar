import type { Env } from "@komisar/config";
import { uuidv7 } from "@komisar/crypto";
import { insertAuditEvent, type Db } from "@komisar/db";

export interface AuditMeta {
  ip?: string | null | undefined;
  ua?: string | null | undefined;
}

function sanitizeIp(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128 || /[\s,]/.test(trimmed)) return null;
  return trimmed;
}

export function reqMeta(
  c: {
    req: { header: (name: string) => string | undefined };
    env?: unknown;
  },
  env?: Pick<Env, "TRUST_PROXY" | "NODE_ENV"> | undefined,
): AuditMeta {
  const trustForwarded = env ? env.TRUST_PROXY || env.NODE_ENV === "test" : true;
  const forwardedIp = trustForwarded
    ? sanitizeIp(c.req.header("x-real-ip")) ??
      sanitizeIp(c.req.header("x-forwarded-for")?.split(",")[0]) ??
      sanitizeIp(c.req.header("cf-connecting-ip"))
    : null;
  const socketIp = sanitizeIp(
    (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming?.socket
      ?.remoteAddress,
  );
  const ip = forwardedIp ?? socketIp ?? null;
  const ua = c.req.header("user-agent") ?? null;
  return { ip, ua };
}

export async function audit(
  db: Db,
  action: string,
  target?: string | undefined,
  actor = "system",
  meta?: AuditMeta,
): Promise<void> {
  await insertAuditEvent(db, {
    id: uuidv7(),
    actor,
    action,
    target: target ?? null,
    ip: meta?.ip ? meta.ip.slice(0, 128) : null,
    ua: meta?.ua ? meta.ua.slice(0, 512) : null,
  });
}
