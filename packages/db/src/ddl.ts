/**
 * SQLite desired-state DDL. Keep byte-for-byte in sync with ../schema.sql;
 * the API test-suite enforces the parity so runtime bootstrap and the checked-in
 * schema document can never drift.
 */
export const SQLITE_SCHEMA_DDL = `CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE,
  pairwise_sub TEXT UNIQUE,
  email TEXT UNIQUE,
  email_verified_at INTEGER,
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  assigned_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, role_id)
);
CREATE INDEX IF NOT EXISTS user_roles_role_idx
  ON user_roles (role_id);

CREATE TABLE IF NOT EXISTS user_groups (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  assigned_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, group_id)
);
CREATE INDEX IF NOT EXISTS user_groups_group_idx
  ON user_groups (group_id);

CREATE TABLE IF NOT EXISTS group_roles (
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  assigned_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, role_id)
);
CREATE INDEX IF NOT EXISTS group_roles_role_idx
  ON group_roles (role_id);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  aaguid TEXT,
  backup_eligible INTEGER,
  backup_state INTEGER,
  device_name TEXT,
  last_used_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS webauthn_credentials_user_idx
  ON webauthn_credentials (user_id);

CREATE TABLE IF NOT EXISTS password_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'argon2id',
  updated_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS password_credentials_user_idx
  ON password_credentials (user_id);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hmac BLOB NOT NULL UNIQUE,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_idx
  ON recovery_codes (user_id);

CREATE TABLE IF NOT EXISTS registration_invites (
  id TEXT PRIMARY KEY,
  token_hash BLOB NOT NULL UNIQUE,
  label TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  consumed_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS registration_invites_expiry_idx
  ON registration_invites (expires_at);
CREATE INDEX IF NOT EXISTS registration_invites_consumed_user_idx
  ON registration_invites (consumed_by_user_id);

CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  challenge BLOB NOT NULL,
  origin TEXT NOT NULL,
  session_binding TEXT,
  context TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_requests_expiry_idx
  ON auth_requests (expires_at);
CREATE INDEX IF NOT EXISTS auth_requests_user_idx
  ON auth_requests (user_id, created_at);

CREATE TABLE IF NOT EXISTS authorization_codes (
  id TEXT PRIMARY KEY,
  auth_request_id TEXT NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  code_hash BLOB NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS authorization_codes_request_idx
  ON authorization_codes (auth_request_id);
CREATE INDEX IF NOT EXISTS authorization_codes_expiry_idx
  ON authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS assertions (
  id TEXT PRIMARY KEY,
  auth_request_id TEXT NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  jti TEXT NOT NULL UNIQUE,
  issued_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS assertions_request_idx
  ON assertions (auth_request_id);
CREATE INDEX IF NOT EXISTS assertions_issued_idx
  ON assertions (issued_at);

CREATE TABLE IF NOT EXISTS jwks_keys (
  id TEXT PRIMARY KEY,
  kid TEXT NOT NULL UNIQUE,
  private_jwk TEXT NOT NULL,
  public_jwk TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS jwks_keys_status_idx
  ON jwks_keys (status, created_at);

CREATE TABLE IF NOT EXISTS email_verifications (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL,
  token_hash BLOB NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verifications_user_idx
  ON email_verifications (user_id, purpose);
CREATE INDEX IF NOT EXISTS email_verifications_expiry_idx
  ON email_verifications (expires_at);

CREATE TABLE IF NOT EXISTS pow_challenges (
  id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL UNIQUE,
  difficulty INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pow_challenges_expiry_idx
  ON pow_challenges (expires_at);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT,
  ua TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_created_idx
  ON audit_events (created_at);
`;

export const POSTGRES_SCHEMA_DDL = `CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  username TEXT UNIQUE,
  pairwise_sub TEXT UNIQUE,
  email TEXT UNIQUE,
  email_verified_at BIGINT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  assigned_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, role_id)
);
CREATE INDEX IF NOT EXISTS user_roles_role_idx
  ON user_roles (role_id);

CREATE TABLE IF NOT EXISTS user_groups (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  assigned_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, group_id)
);
CREATE INDEX IF NOT EXISTS user_groups_group_idx
  ON user_groups (group_id);

CREATE TABLE IF NOT EXISTS group_roles (
  group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  assigned_at BIGINT NOT NULL,
  PRIMARY KEY (group_id, role_id)
);
CREATE INDEX IF NOT EXISTS group_roles_role_idx
  ON group_roles (role_id);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BYTEA NOT NULL,
  counter BIGINT NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  aaguid TEXT,
  backup_eligible INTEGER,
  backup_state INTEGER,
  device_name TEXT,
  last_used_at BIGINT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS webauthn_credentials_user_idx
  ON webauthn_credentials (user_id);

CREATE TABLE IF NOT EXISTS password_credentials (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'argon2id',
  updated_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS password_credentials_user_idx
  ON password_credentials (user_id);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hmac BYTEA NOT NULL UNIQUE,
  consumed_at BIGINT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_idx
  ON recovery_codes (user_id);

CREATE TABLE IF NOT EXISTS registration_invites (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  token_hash BYTEA NOT NULL UNIQUE,
  label TEXT,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT,
  consumed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS registration_invites_expiry_idx
  ON registration_invites (expires_at);
CREATE INDEX IF NOT EXISTS registration_invites_consumed_user_idx
  ON registration_invites (consumed_by_user_id);

CREATE TABLE IF NOT EXISTS auth_requests (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL,
  challenge BYTEA NOT NULL,
  origin TEXT NOT NULL,
  session_binding TEXT,
  context TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_requests_expiry_idx
  ON auth_requests (expires_at);
CREATE INDEX IF NOT EXISTS auth_requests_user_idx
  ON auth_requests (user_id, created_at);

CREATE TABLE IF NOT EXISTS authorization_codes (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  auth_request_id UUID NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  code_hash BYTEA NOT NULL UNIQUE,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS authorization_codes_request_idx
  ON authorization_codes (auth_request_id);
CREATE INDEX IF NOT EXISTS authorization_codes_expiry_idx
  ON authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS assertions (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  auth_request_id UUID NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  jti TEXT NOT NULL UNIQUE,
  issued_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS assertions_request_idx
  ON assertions (auth_request_id);
CREATE INDEX IF NOT EXISTS assertions_issued_idx
  ON assertions (issued_at);

CREATE TABLE IF NOT EXISTS jwks_keys (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  kid TEXT NOT NULL UNIQUE,
  private_jwk TEXT NOT NULL,
  public_jwk TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS jwks_keys_status_idx
  ON jwks_keys (status, created_at);

CREATE TABLE IF NOT EXISTS email_verifications (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL,
  token_hash BYTEA NOT NULL UNIQUE,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS email_verifications_user_idx
  ON email_verifications (user_id, purpose);
CREATE INDEX IF NOT EXISTS email_verifications_expiry_idx
  ON email_verifications (expires_at);

CREATE TABLE IF NOT EXISTS pow_challenges (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  challenge TEXT NOT NULL UNIQUE,
  difficulty INTEGER NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS pow_challenges_expiry_idx
  ON pow_challenges (expires_at);

CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT,
  ua TEXT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_created_idx
  ON audit_events (created_at);

CREATE UNLOGGED TABLE IF NOT EXISTS ratelimit_counters (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS ratelimit_counters_expiry_idx
  ON ratelimit_counters (expires_at);
`;
