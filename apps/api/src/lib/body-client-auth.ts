import { clientCredentialsValid, parseBasicAuth } from "./rp-auth.js";
import type { AppDeps } from "../app.js";

export function bodyClientCredentialsValid(
  deps: AppDeps,
  body: Record<string, unknown>,
  authorization: string | undefined,
): boolean {
  const basic = parseBasicAuth(authorization);
  const clientId = typeof body.client_id === "string" ? body.client_id : basic.clientId;
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : basic.clientSecret;
  return clientCredentialsValid(
    clientId,
    clientSecret,
    deps.env.CLIENT_ID,
    deps.env.CLIENT_SECRET,
  );
}
