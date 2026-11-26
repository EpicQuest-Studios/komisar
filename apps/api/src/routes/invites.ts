import { Hono } from "hono";
import { InviteCreateRequestSchema } from "@komisar/contracts";
import { randomBytesBase64url, sha256, uuidv7 } from "@komisar/crypto";
import {
  deleteRegistrationInvite,
  getRegistrationInviteById,
  insertRegistrationInvite,
  queryRegistrationInvites,
  type RegistrationInviteRow,
} from "@komisar/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import { authenticateRpClient } from "../lib/rp-auth.js";
import { z } from "zod";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const DEFAULT_INVITE_TTL_SECONDS = 7 * 24 * 60 * 60;
const InviteListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["created_at", "expires_at"]).optional(),
  order: orderQueryParam,
  status: z.enum(["active", "expired", "consumed"]).optional(),
});

type InviteDescriptorRow = Pick<
  RegistrationInviteRow,
  "id" | "label" | "created_at" | "expires_at" | "consumed_at"
>;

function inviteDescriptor(row: InviteDescriptorRow, at = Date.now()) {
  const status = row.consumed_at !== null
    ? "consumed" as const
    : row.expires_at <= at
      ? "expired" as const
      : "active" as const;
  return {
    inviteId: row.id,
    label: row.label,
    status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
  };
}

function normalizeCreateBody(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    ...raw,
    expires_in_seconds: raw.expires_in_seconds ?? raw.expiresInSeconds,
  };
}

export function inviteRoutes(deps: AppDeps) {
  const app = new Hono();

  app.post("/v1/invites", async (c) => {
    const auth = await authenticateRpClient(c, deps);
    if (!auth.authorized) {
      return c.json(err("invalid_client", "unknown client credentials"), 401);
    }
    const body = InviteCreateRequestSchema.parse(normalizeCreateBody(auth.body));
    const inviteId = uuidv7();
    const inviteToken = `pki_${randomBytesBase64url(32)}`;
    const expiresAt = Date.now() + (body.expires_in_seconds ?? DEFAULT_INVITE_TTL_SECONDS) * 1000;

    await insertRegistrationInvite(deps.db, {
      id: inviteId,
      tokenHash: sha256(inviteToken),
      label: body.label ?? null,
      expiresAt,
    });
    await audit(
      deps.db,
      "registration_invite.created",
      `invite:${inviteId}`,
      `rp:${deps.env.CLIENT_ID}`,
      reqMeta(c, deps.env),
    );

    return c.json({ inviteId, inviteToken, expiresAt }, 201);
  });

  app.get("/v1/invites", async (c) => {
    if (!(await authenticateRpClient(c, deps)).authorized) {
      return c.json(err("invalid_client", "unknown client credentials"), 401);
    }
    const query = InviteListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      status: c.req.query("status"),
    });
    const page = await queryRegistrationInvites(deps.db, query);
    return c.json({
      invites: page.rows.map((row) => inviteDescriptor(row)),
      nextCursor: page.nextCursor,
    });
  });

  app.delete("/v1/invites/:inviteId", async (c) => {
    if (!(await authenticateRpClient(c, deps)).authorized) {
      return c.json(err("invalid_client", "unknown client credentials"), 401);
    }
    const inviteId = c.req.param("inviteId");
    const existing = await getRegistrationInviteById(deps.db, inviteId);
    if (!existing) return c.json(err("not_found", "invite not found"), 404);
    if (existing.consumed_at !== null) {
      return c.json(err("conflict", "consumed invites cannot be revoked"), 409);
    }

    const revoked = await deleteRegistrationInvite(deps.db, inviteId);
    if (!revoked) {
      const fresh = await getRegistrationInviteById(deps.db, inviteId);
      if (fresh && fresh.consumed_at !== null) {
        return c.json(err("conflict", "consumed invites cannot be revoked"), 409);
      }
      return c.json(err("not_found", "invite not found"), 404);
    }
    await audit(
      deps.db,
      "registration_invite.revoked",
      `invite:${inviteId}`,
      `rp:${deps.env.CLIENT_ID}`,
      reqMeta(c, deps.env),
    );
    return c.json({ ok: true });
  });

  return app;
}
