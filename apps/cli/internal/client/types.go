package client

// Health is the public liveness payload returned by GET /healthz.
type Health struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
	Now     string `json:"now"`
}

// Readiness is the public readiness payload returned by GET /readyz. The API
// uses HTTP 503 for degraded/draining states; StatusCode preserves that state
// without treating a successfully received readiness document as a transport failure.
type Readiness struct {
	Status     string `json:"status"`
	Service    string `json:"service"`
	Version    string `json:"version"`
	DB         string `json:"db"`
	Now        string `json:"now"`
	StatusCode int    `json:"-"`
}

// Discovery is the OIDC-shaped inline-service discovery document. Extension
// fields are snake_case because that is the public API representation.
type Discovery struct {
	Issuer                         string   `json:"issuer"`
	TokenEndpoint                  string   `json:"token_endpoint"`
	JwksURI                        string   `json:"jwks_uri"`
	InlineAuthorizationEndpoint    string   `json:"inline_authorization_endpoint,omitempty"`
	InlineRegistrationEndpoint     string   `json:"inline_registration_endpoint,omitempty"`
	InlineRecoveryEndpoint         string   `json:"inline_recovery_endpoint,omitempty"`
	InlineCredentialAddEndpoint    string   `json:"inline_credential_add_endpoint,omitempty"`
	InlinePasswordRegisterEndpoint string   `json:"inline_password_register_endpoint,omitempty"`
	InlinePasswordLoginEndpoint    string   `json:"inline_password_login_endpoint,omitempty"`
	InlinePasswordSetEndpoint      string   `json:"inline_password_set_endpoint,omitempty"`
	InlinePasswordResetEndpoint    string   `json:"inline_password_reset_endpoint,omitempty"`
	InlineEmailVerifyEndpoint      string   `json:"inline_email_verify_endpoint,omitempty"`
	InlineEmailLoginEndpoint       string   `json:"inline_email_login_endpoint,omitempty"`
	RegistrationMode               string   `json:"registration_mode,omitempty"`
	RPIDMode                       string   `json:"rp_id_mode,omitempty"`
	ACRValuesSupported             []string `json:"acr_values_supported,omitempty"`
	ClaimsSupported                []string `json:"claims_supported,omitempty"`
}

// JWK is intentionally permissive: public key parameters evolve with the
// service, and komisarctl must never require private key material.
type JWK map[string]any

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type TableCounts struct {
	Users                     int `json:"users"`
	Credentials               int `json:"credentials"`
	AuthRequests24h           int `json:"auth_requests_24h"`
	AuthorizationCodesActive  int `json:"authorization_codes_active"`
	Assertions24h             int `json:"assertions_24h"`
	ActiveJWKSKeys            int `json:"active_jwks_keys"`
	EmailVerificationsPending int `json:"email_verifications_pending"`
	AuditEvents               int `json:"audit_events"`
}

type StatsResponse struct {
	Counts TableCounts `json:"counts"`
}

// PageOptions is shared by keyset-paginated list endpoints. Zero/empty values
// are omitted from the query string.
type PageOptions struct {
	Limit  int
	Cursor string
	Sort   string
	Order  string
	Q      string
	Status string
}

type User struct {
	Sub           string  `json:"sub"`
	Username      *string `json:"username"`
	Email         *string `json:"email"`
	EmailVerified bool    `json:"emailVerified"`
	Status        string  `json:"status"`
	CreatedAt     int64   `json:"createdAt"`
	HasPassword   bool    `json:"hasPassword"`
	PasskeyCount  int     `json:"passkeyCount"`
}

type UserList struct {
	Users      []User  `json:"users"`
	NextCursor *string `json:"nextCursor"`
}

type UserResolve struct {
	Sub           string  `json:"sub"`
	Username      *string `json:"username"`
	Email         *string `json:"email"`
	EmailVerified bool    `json:"emailVerified"`
}

type Credential struct {
	CredentialID   string   `json:"credentialId"`
	DeviceName     *string  `json:"deviceName"`
	Transports     []string `json:"transports"`
	AAGUID         *string  `json:"aaguid"`
	BackupEligible *bool    `json:"backupEligible"`
	BackupState    *bool    `json:"backupState"`
	CreatedAt      int64    `json:"createdAt"`
	LastUsedAt     *int64   `json:"lastUsedAt"`
}

type CredentialList struct {
	Sub         string       `json:"sub"`
	Credentials []Credential `json:"credentials"`
}

type CredentialRevokeResponse struct {
	OK                   bool `json:"ok"`
	RemainingCredentials int  `json:"remainingCredentials"`
}

type PasswordSetRequest struct {
	Sub      string `json:"sub,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password"`
}

type PasswordSetResponse struct {
	OK          bool    `json:"ok"`
	Sub         string  `json:"sub"`
	Username    *string `json:"username"`
	PasswordSet bool    `json:"password_set"`
}

// EmailVerifyStartRequest is the POST /v1/inline/email/verify/start body. The
// CLI normally relies on HTTP Basic RP credentials (added by the transport for
// every /v1/inline/* path); ClientID/ClientSecret exist for body-auth callers.
type EmailVerifyStartRequest struct {
	Email        string `json:"email"`
	Sub          string `json:"sub,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// AccountCredentials is the GET /v1/inline/account/credentials self-service
// inventory for the bearer id_token's subject.
type AccountCredentials struct {
	Sub           string       `json:"sub"`
	Username      *string      `json:"username"`
	Email         *string      `json:"email"`
	EmailVerified bool         `json:"emailVerified"`
	HasPassword   bool         `json:"hasPassword"`
	Credentials   []Credential `json:"credentials"`
}

// RecoveryCodeRotation carries the ten fresh pkr-… codes returned exactly once
// by POST /v1/inline/account/recovery-codes/rotate.
type RecoveryCodeRotation struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

type Role struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	CreatedAt   int64   `json:"createdAt"`
}

type RoleList struct {
	Roles      []Role  `json:"roles"`
	NextCursor *string `json:"nextCursor"`
}

type Group struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	CreatedAt   int64   `json:"createdAt"`
}

type GroupList struct {
	Groups     []Group `json:"groups"`
	NextCursor *string `json:"nextCursor"`
}

type GroupRoles struct {
	Group string   `json:"group"`
	Roles []string `json:"roles"`
}

type UserRoles struct {
	Sub         string   `json:"sub"`
	Roles       []string `json:"roles"`
	DirectRoles []string `json:"directRoles"`
}

type UserGroups struct {
	Sub    string   `json:"sub"`
	Groups []string `json:"groups"`
}

type Invite struct {
	InviteID   string  `json:"inviteId"`
	Label      *string `json:"label"`
	Status     string  `json:"status"`
	CreatedAt  int64   `json:"createdAt"`
	ExpiresAt  int64   `json:"expiresAt"`
	ConsumedAt *int64  `json:"consumedAt"`
}

type InviteList struct {
	Invites    []Invite `json:"invites"`
	NextCursor *string  `json:"nextCursor"`
}

type InviteCreateRequest struct {
	ExpiresInSeconds int    `json:"expires_in_seconds,omitempty"`
	Label            string `json:"label,omitempty"`
}

type InviteCreateResponse struct {
	InviteID    string `json:"inviteId"`
	InviteToken string `json:"inviteToken"`
	ExpiresAt   int64  `json:"expiresAt"`
}

type AuditEvent struct {
	ID        string  `json:"id"`
	Actor     string  `json:"actor"`
	Action    string  `json:"action"`
	Target    *string `json:"target"`
	IP        *string `json:"ip"`
	UA        *string `json:"ua"`
	CreatedAt int64   `json:"createdAt"`
}

type AuditList struct {
	Events     []AuditEvent `json:"events"`
	NextCursor *string      `json:"nextCursor"`
}

type AuditListOptions struct {
	Limit   int
	Cursor  string
	Order   string
	Action  string
	Actor   string
	Target  string
	From    int64
	To      int64
	HasFrom bool
	HasTo   bool
}

type okResponse struct {
	OK bool `json:"ok"`
}
