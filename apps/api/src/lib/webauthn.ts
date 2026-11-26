import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import type {
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from "@simplewebauthn/server";
import type { Env } from "@komisar/config";
import { ACR_PASSKEY } from "@komisar/contracts";

export { ACR_PASSKEY };

export interface WebAuthnRpOverride {
  rpID: string;
  rpName?: string | undefined;
  expectedOrigin: string | string[];
}

function fallbackOrigins(env: Env): string[] {
  return [new URL(env.API_ORIGIN).origin];
}

export async function regOptions(
  env: Env,
  userId: Uint8Array,
  userName: string,
  excludeCredentials?: { id: string; transports?: string[] }[],
  rpOverride?: WebAuthnRpOverride,
) {
  return generateRegistrationOptions({
    rpName: rpOverride?.rpName ?? env.RP_NAME,
    rpID: rpOverride?.rpID ?? env.RP_ID,
    userID: new Uint8Array(userId),
    userName,
    userDisplayName: userName,
    attestationType: "none",
    ...(excludeCredentials?.length
      ? {
          excludeCredentials: excludeCredentials.map((credential) => ({
            id: credential.id,
            ...(credential.transports?.length
              ? { transports: credential.transports as never }
              : {}),
          })),
        }
      : {}),
    authenticatorSelection: {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
    },
    supportedAlgorithmIDs: [-7, -257],
    timeout: 120_000,
  });
}

export async function regVerify(
  env: Env,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
  rpOverride?: WebAuthnRpOverride,
) {
  return verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: rpOverride?.expectedOrigin ?? fallbackOrigins(env),
    expectedRPID: rpOverride?.rpID ?? env.RP_ID,
    requireUserVerification: true,
  });
}

export async function authOptions(
  env: Env,
  rpOverride?: Pick<WebAuthnRpOverride, "rpID">,
) {
  return generateAuthenticationOptions({
    rpID: rpOverride?.rpID ?? env.RP_ID,
    userVerification: "required",
    timeout: 120_000,
  });
}

export async function authVerify(
  env: Env,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
  credential: { id: string; publicKey: Uint8Array; counter: number },
  rpOverride?: WebAuthnRpOverride,
) {
  return verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: rpOverride?.expectedOrigin ?? fallbackOrigins(env),
    expectedRPID: rpOverride?.rpID ?? env.RP_ID,
    requireUserVerification: true,
    credential: {
      id: credential.id,
      publicKey: new Uint8Array(credential.publicKey),
      counter: credential.counter,
    },
  });
}
