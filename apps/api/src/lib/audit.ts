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
  env?: Pick<Env, "CLIENT_IP_HEADER"> | undefined,
): AuditMeta {
  const socketIp = sanitizeIp(
    (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming?.socket
      ?.remoteAddress,
  );
  // Exactly one operator-configured header is ever trusted: the one the edge
  // proxy is expected to overwrite (for example cf-connecting-ip). Every other
  // client-supplied forwarded header is ignored, so spoofing x-real-ip or
  // x-forwarded-for cannot influence rate limiting or audit entries.
  const configuredHeader = env?.CLIENT_IP_HEADER;
  const headerIp = configuredHeader ? sanitizeIp(c.req.header(configuredHeader)) : null;
  const ip = headerIp ?? socketIp ?? null;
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
