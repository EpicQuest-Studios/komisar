export interface UserRow {
  id: string;
  username: string | null;
  pairwise_sub: string | null;
  email: string | null;
  email_verified_at: number | null;
  status: string;
  created_at: number;
}

export interface RoleRow {
  id: string;
  name: string;
  description: string | null;
  created_at: number;
}

export interface GroupRow {
  id: string;
  name: string;
  description: string | null;
  created_at: number;
}

export interface PasswordCredentialRow {
  id: string;
  user_id: string;
  password_hash: string;
  algorithm: string;
  updated_at: number;
  created_at: number;
}

export interface WebauthnCredentialRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: Uint8Array;
  counter: number;
  transports: string;
  aaguid: string | null;
  backup_eligible: number | null;
  backup_state: number | null;
  device_name: string | null;
  last_used_at: number | null;
  created_at: number;
}

export interface RecoveryCodeRow {
  id: string;
  user_id: string;
  code_hmac: Uint8Array;
  consumed_at: number | null;
  created_at: number;
}

export interface RegistrationInviteRow {
  id: string;
  token_hash: Uint8Array;
  label: string | null;
  created_at: number;
  expires_at: number;
  consumed_at: number | null;
  consumed_by_user_id: string | null;
}

export interface AuthRequestRow {
  id: string;
  user_id: string | null;
  kind: string;
  challenge: Uint8Array;
  origin: string;
  session_binding: string | null;
  context: string;
  status: string;
  expires_at: number;
  created_at: number;
}

export interface AuthorizationCodeRow {
  id: string;
  auth_request_id: string;
  code_hash: Uint8Array;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface AssertionRow {
  id: string;
  auth_request_id: string;
  jti: string;
  issued_at: number;
}

export interface JwksKeyRow {
  id: string;
  kid: string;
  private_jwk: string;
  public_jwk: string;
  status: string;
  created_at: number;
}

export interface EmailVerificationRow {
  id: string;
  user_id: string | null;
  email: string;
  purpose: string;
  token_hash: Uint8Array;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface PowChallengeRow {
  id: string;
  challenge: string;
  difficulty: number;
  expires_at: number;
  consumed_at: number | null;
  created_at: number;
}

export interface AuditEventRow {
  id: string;
  actor: string;
  action: string;
  target: string | null;
  ip: string | null;
  ua: string | null;
  created_at: number;
}

export interface TableCounts {
  users: number;
  credentials: number;
  auth_requests_24h: number;
  authorization_codes_active: number;
  assertions_24h: number;
  active_jwks_keys: number;
  email_verifications_pending: number;
  audit_events: number;
}
