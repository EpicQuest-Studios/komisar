import { randomBytesBase64url, sha256, uuidv7 } from "@komisar/crypto";
import type { EmailProvider } from "./email.js";

export interface EmailChallenge {
  id: string;
  token: string;
  tokenHash: Uint8Array;
  expiresAt: number;
}

export function newEmailChallenge(prefix: "evt" | "prt" | "eml", ttlSeconds: number): EmailChallenge {
  const token = `${prefix}_${randomBytesBase64url(24)}`;
  return {
    id: uuidv7(),
    token,
    tokenHash: sha256(token),
    expiresAt: Date.now() + ttlSeconds * 1000,
  };
}

export async function sendEmailChallenge(
  provider: EmailProvider,
  input: {
    to: string;
    userId?: string | undefined;
    token: string;
    subject: string;
    text: string;
  },
): Promise<void> {
  await provider.sendOtp({
    to: input.to,
    userId: input.userId,
    subject: input.subject,
    text: input.text,
    otp: input.token,
  });
}
