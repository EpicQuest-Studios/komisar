import { z } from "zod";

export const API_VERSION = "v1";
export const ACR_PASSKEY = "urn:komisar:acr:passkey";
export const ACR_PASSWORD = "urn:komisar:acr:password";
export const ACR_EMAIL = "urn:komisar:acr:email";

export const HealthSchema = z.object({
  status: z.literal("ok"),
  service: z.string(),
  version: z.string(),
  now: z.iso.datetime(),
});
export type Health = z.infer<typeof HealthSchema>;

export const ReadySchema = HealthSchema.extend({
  status: z.enum(["ok", "degraded", "draining"]),
  db: z.enum(["up", "down", "draining"]),
});
export type Ready = z.infer<typeof ReadySchema>;

export const ErrorCodeSchema = z.enum([
  "bad_request",
  "invalid_client",
  "invalid_redirect_uri",
  "invalid_grant",
  "invalid_code",
  "invalid_origin",
  "invalid_request",
  "not_found",
  "expired",
  "forbidden",
  "unauthorized",
  "conflict",
  "attestation_failed",
  "assertion_failed",
  "unknown_credential",
  "credential_exists",
  "last_credential",
  "registration_closed",
  "invite_required",
  "invalid_invite",
  "invalid_credentials",
  "email_not_verified",
  "username_taken",
  "email_taken",
  "password_too_weak",
  "feature_disabled",
  "pow_required",
  "pow_invalid",
  "reauth_required",
  "rate_limited",
  "server_error",
  "internal",
]);
export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

export const ErrorEnvelopeSchema = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
    requestId: z.string().optional(),
    issues: z
      .array(
        z.object({
          path: z.string(),
          message: z.string(),
        }),
      )
      .optional(),
  }),
});
export type ErrorEnvelope = z.infer<typeof ErrorEnvelopeSchema>;

/** Safe public metadata for one enrolled passkey (never contains key material). */
export const CredentialDescriptorSchema = z.object({
  credentialId: z.string(),
  deviceName: z.string().nullable(),
  transports: z.array(z.string()),
  aaguid: z.string().nullable(),
  backupEligible: z.boolean().nullable(),
  backupState: z.boolean().nullable(),
  createdAt: z.number().int(),
  lastUsedAt: z.number().int().nullable(),
});
export type CredentialDescriptor = z.infer<typeof CredentialDescriptorSchema>;

export const CredentialListResponseSchema = z.object({
  sub: z.string(),
  credentials: z.array(CredentialDescriptorSchema),
});
export type CredentialListResponse = z.infer<typeof CredentialListResponseSchema>;

export const TokenResponseSchema = z.object({
  id_token: z.string(),
  assertion: z.string(),
  token_type: z.literal("Bearer"),
  expires_in: z.number().int().positive(),
});
export type TokenResponse = z.infer<typeof TokenResponseSchema>;

export const RegistrationModeSchema = z.enum(["open", "invite", "closed"]);
export type RegistrationMode = z.infer<typeof RegistrationModeSchema>;

export const RpIdModeSchema = z.enum(["origin", "configured"]);
export type RpIdMode = z.infer<typeof RpIdModeSchema>;

export const SortOrderSchema = z.enum(["asc", "desc"]);
export type SortOrder = z.infer<typeof SortOrderSchema>;

export const InviteCreateRequestSchema = z.object({
  expires_in_seconds: z.number().int().positive().max(31_536_000).optional(),
  label: z.string().min(1).max(128).optional(),
});
export type InviteCreateRequest = z.infer<typeof InviteCreateRequestSchema>;

export const InviteCreateResponseSchema = z.object({
  inviteId: z.string(),
  inviteToken: z.string(),
  expiresAt: z.number().int(),
});
export type InviteCreateResponse = z.infer<typeof InviteCreateResponseSchema>;

/** Safe public metadata for a registration invite; raw token material is never exposed. */
export const InviteDescriptorSchema = z.object({
  inviteId: z.string(),
  label: z.string().nullable(),
  status: z.enum(["active", "expired", "consumed"]),
  createdAt: z.number().int(),
  expiresAt: z.number().int(),
  consumedAt: z.number().int().nullable(),
});
export type InviteDescriptor = z.infer<typeof InviteDescriptorSchema>;

export const InviteListResponseSchema = z.object({
  invites: z.array(InviteDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type InviteListResponse = z.infer<typeof InviteListResponseSchema>;

/** Public descriptor of a single-use proof-of-work challenge. */
export const PowChallengeSchema = z.object({
  challengeId: z.string(),
  challenge: z.string(),
  difficulty: z.number().int().min(8).max(28),
  expiresAt: z.number().int(),
});
export type PowChallenge = z.infer<typeof PowChallengeSchema>;

export const PowChallengeResponseSchema = PowChallengeSchema;
export type PowChallengeResponse = z.infer<typeof PowChallengeResponseSchema>;

export const RbacNameSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_.:-]{0,63}$/, "name must be a canonical lowercase RBAC slug");
export type RbacName = z.infer<typeof RbacNameSchema>;

export const RoleDescriptorSchema = z.object({
  name: RbacNameSchema,
  description: z.string().nullable(),
  createdAt: z.number().int(),
});
export type RoleDescriptor = z.infer<typeof RoleDescriptorSchema>;

export const RoleCreateRequestSchema = z.object({
  name: RbacNameSchema,
  description: z.string().min(1).max(512).optional(),
});
export type RoleCreateRequest = z.infer<typeof RoleCreateRequestSchema>;

export const RoleListResponseSchema = z.object({
  roles: z.array(RoleDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type RoleListResponse = z.infer<typeof RoleListResponseSchema>;

export const UserRolesResponseSchema = z.object({
  sub: z.string(),
  roles: z.array(RbacNameSchema),
  directRoles: z.array(RbacNameSchema),
});
export type UserRolesResponse = z.infer<typeof UserRolesResponseSchema>;

export const GroupDescriptorSchema = z.object({
  name: RbacNameSchema,
  description: z.string().nullable(),
  createdAt: z.number().int(),
});
export type GroupDescriptor = z.infer<typeof GroupDescriptorSchema>;

export const GroupCreateRequestSchema = z.object({
  name: RbacNameSchema,
  description: z.string().min(1).max(512).optional(),
});
export type GroupCreateRequest = z.infer<typeof GroupCreateRequestSchema>;

export const GroupListResponseSchema = z.object({
  groups: z.array(GroupDescriptorSchema),
  nextCursor: z.string().nullable().optional(),
});
export type GroupListResponse = z.infer<typeof GroupListResponseSchema>;

export const GroupRolesResponseSchema = z.object({
  group: RbacNameSchema,
  roles: z.array(RbacNameSchema),
});
export type GroupRolesResponse = z.infer<typeof GroupRolesResponseSchema>;

export const UserGroupsResponseSchema = z.object({
  sub: z.string(),
  groups: z.array(RbacNameSchema),
});
export type UserGroupsResponse = z.infer<typeof UserGroupsResponseSchema>;

export const UserResolveResponseSchema = z.object({
  sub: z.string(),
  username: z.string().nullable(),
  email: z.string().nullable(),
  emailVerified: z.boolean(),
});
export type UserResolveResponse = z.infer<typeof UserResolveResponseSchema>;

/** Safe RP-facing user metadata; internal ids and password hashes are never exposed. */
export const UserDescriptorSchema = z.object({
  sub: z.string(),
  username: z.string().nullable(),
  email: z.string().nullable(),
  emailVerified: z.boolean(),
  status: z.string(),
  createdAt: z.number().int(),
  hasPassword: z.boolean(),
  passkeyCount: z.number().int().nonnegative(),
});
export type UserDescriptor = z.infer<typeof UserDescriptorSchema>;

export const UserListResponseSchema = z.object({
  users: z.array(UserDescriptorSchema),
  nextCursor: z.string().nullable(),
});
export type UserListResponse = z.infer<typeof UserListResponseSchema>;

/** Safe operational audit metadata for RP-authenticated inspection. */
export const AuditEventDescriptorSchema = z.object({
  id: z.string(),
  actor: z.string(),
  action: z.string(),
  target: z.string().nullable(),
  ip: z.string().nullable(),
  ua: z.string().nullable(),
  createdAt: z.number().int(),
});
export type AuditEventDescriptor = z.infer<typeof AuditEventDescriptorSchema>;

export const AuditListResponseSchema = z.object({
  events: z.array(AuditEventDescriptorSchema),
  nextCursor: z.string().nullable(),
});
export type AuditListResponse = z.infer<typeof AuditListResponseSchema>;

export const TableCountsSchema = z.object({
  users: z.number().int().nonnegative(),
  credentials: z.number().int().nonnegative(),
  auth_requests_24h: z.number().int().nonnegative(),
  authorization_codes_active: z.number().int().nonnegative(),
  assertions_24h: z.number().int().nonnegative(),
  active_jwks_keys: z.number().int().nonnegative(),
  email_verifications_pending: z.number().int().nonnegative(),
  audit_events: z.number().int().nonnegative(),
});
export type TableCountsSnapshot = z.infer<typeof TableCountsSchema>;

export const StatsResponseSchema = z.object({
  counts: TableCountsSchema,
});
export type StatsResponse = z.infer<typeof StatsResponseSchema>;

// ── email verification and password authentication (opt-in surface) ───────

export const UsernameSchema = z
  .string()
  .regex(/^[a-z0-9_.-]{3,32}$/, "username must be 3-32 lowercase letters, digits, dots, underscores, or hyphens");
export type Username = z.infer<typeof UsernameSchema>;

export const PasswordSecretSchema = z.string().min(1).max(128);
export const EmailAddressSchema = z.email().max(320);
export const EmailVerificationTokenSchema = z.string().min(6).max(128);

export const EmailVerificationStartRequestSchema = z.object({
  email: EmailAddressSchema,
  sub: z.string().min(1).max(256).optional(),
  client_id: z.string().min(1).max(256).optional(),
  client_secret: z.string().min(8).max(512).optional(),
  pow: z.string().max(256).optional(),
});
export type EmailVerificationStartRequest = z.infer<typeof EmailVerificationStartRequestSchema>;

export const EmailVerificationStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type EmailVerificationStartResponse = z.infer<typeof EmailVerificationStartResponseSchema>;

export const EmailVerificationConfirmRequestSchema = z.object({
  email: EmailAddressSchema,
  token: EmailVerificationTokenSchema,
});
export type EmailVerificationConfirmRequest = z.infer<typeof EmailVerificationConfirmRequestSchema>;

export const EmailVerificationConfirmResponseSchema = z.object({
  ok: z.literal(true),
  email: EmailAddressSchema,
  email_verified: z.literal(true),
});
export type EmailVerificationConfirmResponse = z.infer<typeof EmailVerificationConfirmResponseSchema>;

const inlinePasswordBase = {
  client_id: z.string().min(1).max(256).optional(),
  redirect_uri: z.url(),
  code_challenge: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43,128}$/, "code_challenge must be base64url S256"),
  state: z.string().max(512).optional(),
  nonce: z.string().max(512).optional(),
  pow: z.string().max(256).optional(),
};

export const InlinePasswordRegisterRequestSchema = z.object({
  ...inlinePasswordBase,
  username: UsernameSchema.optional(),
  email: EmailAddressSchema.optional(),
  password: PasswordSecretSchema,
  invite_token: z.string().min(1).max(256).optional(),
}).refine(
  (value) => value.username !== undefined || value.email !== undefined,
  { message: "username or email is required", path: ["username"] },
);
export type InlinePasswordRegisterRequest = z.infer<typeof InlinePasswordRegisterRequestSchema>;

export const InlinePasswordRegisterResponseSchema = z.object({
  ok: z.literal(true),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
  email_verification_required: z.boolean(),
});
export type InlinePasswordRegisterResponse = z.infer<typeof InlinePasswordRegisterResponseSchema>;

export const InlinePasswordLoginRequestSchema = z.object({
  ...inlinePasswordBase,
  identifier: z.string().min(1).max(320),
  password: PasswordSecretSchema,
});
export type InlinePasswordLoginRequest = z.infer<typeof InlinePasswordLoginRequestSchema>;

export const InlinePasswordLoginResponseSchema = z.object({
  ok: z.literal(true),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
});
export type InlinePasswordLoginResponse = z.infer<typeof InlinePasswordLoginResponseSchema>;

export const InlinePasswordSetRequestSchema = z.object({
  sub: z.string().min(1).max(256).optional(),
  username: UsernameSchema.optional(),
  password: PasswordSecretSchema,
  client_id: z.string().min(1).max(256).optional(),
  client_secret: z.string().min(8).max(512).optional(),
});
export type InlinePasswordSetRequest = z.infer<typeof InlinePasswordSetRequestSchema>;

export const InlinePasswordSetResponseSchema = z.object({
  ok: z.literal(true),
  sub: z.string(),
  username: z.string().nullable(),
  password_set: z.literal(true),
});
export type InlinePasswordSetResponse = z.infer<typeof InlinePasswordSetResponseSchema>;

export const PasswordResetStartRequestSchema = z.object({
  email: EmailAddressSchema,
  pow: z.string().max(256).optional(),
});
export type PasswordResetStartRequest = z.infer<typeof PasswordResetStartRequestSchema>;

export const PasswordResetStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type PasswordResetStartResponse = z.infer<typeof PasswordResetStartResponseSchema>;

export const PasswordResetConfirmRequestSchema = z.object({
  email: EmailAddressSchema,
  token: EmailVerificationTokenSchema,
  password: PasswordSecretSchema,
});
export type PasswordResetConfirmRequest = z.infer<typeof PasswordResetConfirmRequestSchema>;

export const PasswordResetConfirmResponseSchema = z.object({
  ok: z.literal(true),
  password_reset: z.literal(true),
});
export type PasswordResetConfirmResponse = z.infer<typeof PasswordResetConfirmResponseSchema>;

const inlineEmailLoginBase = {
  redirect_uri: z.url(),
  code_challenge: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43,128}$/, "code_challenge must be base64url S256"),
  state: z.string().max(512).optional(),
  nonce: z.string().max(512).optional(),
  pow: z.string().max(256).optional(),
};

export const InlineEmailLoginStartRequestSchema = z.object({
  email: EmailAddressSchema,
  ...inlineEmailLoginBase,
});
export type InlineEmailLoginStartRequest = z.infer<typeof InlineEmailLoginStartRequestSchema>;

export const InlineEmailLoginStartResponseSchema = z.object({
  ok: z.literal(true),
});
export type InlineEmailLoginStartResponse = z.infer<typeof InlineEmailLoginStartResponseSchema>;

export const InlineEmailLoginConfirmRequestSchema = z.object({
  token: EmailVerificationTokenSchema,
  ...inlineEmailLoginBase,
});
export type InlineEmailLoginConfirmRequest = z.infer<typeof InlineEmailLoginConfirmRequestSchema>;

export const InlineEmailLoginConfirmResponseSchema = z.object({
  ok: z.literal(true),
  acr: z.literal(ACR_EMAIL),
  code: z.string(),
  state: z.string().optional(),
  redirect: z.string(),
  redirect_uri: z.string(),
});
export type InlineEmailLoginConfirmResponse = z.infer<typeof InlineEmailLoginConfirmResponseSchema>;

/** Claims minted into the service's short-lived ES256 id_token. */
export const IdTokenClaimsSchema = z.object({
  iss: z.string(),
  aud: z.string(),
  sub: z.string(),
  jti: z.string(),
  iat: z.number().int(),
  exp: z.number().int(),
  auth_time: z.number().int(),
  acr: z.string(),
  amr: z.array(z.string()).optional(),
  rid: z.string(),
  nonce: z.string().optional(),
  ctx_hash: z.string().optional(),
  act: z.object({ sub: z.string() }).optional(),
  preferred_username: z.string().optional(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
  roles: z.array(z.string()).optional(),
  groups: z.array(z.string()).optional(),
});
export type IdTokenClaims = z.infer<typeof IdTokenClaimsSchema>;

export const DiscoveryDocumentSchema = z.object({
  issuer: z.string(),
  token_endpoint: z.string(),
  jwks_uri: z.string(),
  inline_authorization_endpoint: z.string(),
  inline_registration_endpoint: z.string(),
  inline_recovery_endpoint: z.string(),
  inline_credential_add_endpoint: z.string().optional(),
  inline_password_register_endpoint: z.string().optional(),
  inline_password_login_endpoint: z.string().optional(),
  inline_password_set_endpoint: z.string().optional(),
  inline_password_reset_endpoint: z.string().optional(),
  inline_email_verify_endpoint: z.string().optional(),
  inline_email_login_endpoint: z.string().optional(),
  registration_mode: RegistrationModeSchema,
  rp_id_mode: RpIdModeSchema.optional(),
  response_types_supported: z.array(z.string()),
  grant_types_supported: z.array(z.string()),
  subject_types_supported: z.array(z.string()),
  id_token_signing_alg_values_supported: z.array(z.string()),
  token_endpoint_auth_methods_supported: z.array(z.string()),
  code_challenge_methods_supported: z.array(z.string()),
  scopes_supported: z.array(z.string()),
  acr_values_supported: z.array(z.string()),
  claims_supported: z.array(z.string()),
});
export type DiscoveryDocument = z.infer<typeof DiscoveryDocumentSchema>;
