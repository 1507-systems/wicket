// Package protocol defines the JSON request/response types for the wicket
// Unix socket protocol. All communication is newline-delimited JSON;
// each connection handles exactly one request-response pair.
package protocol

import "time"

// Request represents a client request sent over the Unix socket.
type Request struct {
	Action   string         `json:"action"`             // "get", "status", "providers", "audit", "lock", "unlock", "reload", "retire", "revoke", "tokens"
	Provider string         `json:"provider,omitempty"` // required for "get"
	Scope    string         `json:"scope,omitempty"`    // required for "get"
	Options  map[string]any `json:"options,omitempty"`  // provider-specific overrides
}

// Response represents a successful token response.
type Response struct {
	Token     string     `json:"token,omitempty"`
	ExpiresAt *time.Time `json:"expires_at"` // nil for passthrough tokens
	Provider  string     `json:"provider,omitempty"`
	Scope     string     `json:"scope,omitempty"`
	Type      string     `json:"type,omitempty"` // "short-lived" or "passthrough"
}

// RevokeRequestID and RevokeRequestName are the Options keys for "revoke":
// the Cloudflare token id and its exact current name.
const (
	RevokeRequestID   = "id"
	RevokeRequestName = "name"
)

// RevokeResponse is returned by a successful "revoke".
type RevokeResponse struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Revoked bool   `json:"revoked"`
}

// RetireRequestConsumer is the Options key naming the consumer for "retire".
const RetireRequestConsumer = "consumer"

// RetiredToken is one long-lived token a "retire" retired (id and name only,
// never a value). Revoked is false when the delete has not succeeded yet; the
// daemon's hourly groom retries it.
type RetiredToken struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Revoked bool   `json:"revoked"`
}

// RetireResponse is returned by the "retire" action.
type RetireResponse struct {
	Retired []RetiredToken `json:"retired"`
}

// TokenMeta is one Cloudflare user token's metadata for the "tokens" action.
// It never carries a token value.
type TokenMeta struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ExpiresOn string `json:"expires_on,omitempty"`
	// IssuedOn, ModifiedOn and LastUsedOn come from Cloudflare's token list.
	// LastUsedOn is omitted when the token has never been used (or when the
	// daemon is older than these fields; then IssuedOn is empty too).
	// Cloudflare updates last_used_on lazily: treat it as a hint, not proof.
	IssuedOn   string `json:"issued_on,omitempty"`
	ModifiedOn string `json:"modified_on,omitempty"`
	LastUsedOn string `json:"last_used_on,omitempty"`
	Ledgered   bool   `json:"ledgered,omitempty"`
	Consumer   string `json:"consumer,omitempty"`
	Retired    bool   `json:"retired,omitempty"`
}

// TokensResponse is returned by the "tokens" action.
type TokensResponse struct {
	Tokens   []TokenMeta `json:"tokens"`
	Complete bool        `json:"complete"`
}

// ErrorResponse represents an error from the daemon.
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// Error codes returned by the daemon.
const (
	ErrProviderNotFound    = "PROVIDER_NOT_FOUND"
	ErrScopeNotFound       = "SCOPE_NOT_FOUND"
	ErrTokenExchangeFailed = "TOKEN_EXCHANGE_FAILED"
	ErrLocked              = "LOCKED"
	ErrUnauthorized        = "UNAUTHORIZED"
	ErrInternalError       = "INTERNAL_ERROR"
	ErrInvalidRequest      = "INVALID_REQUEST"
)

// StatusResponse is returned by the "status" action.
type StatusResponse struct {
	Status          string     `json:"status"` // "running" or "locked"
	Locked          bool       `json:"locked"`
	UptimeSeconds   int64      `json:"uptime_seconds"`
	ProvidersLoaded int        `json:"providers_loaded"`
	TokensIssued    int64      `json:"tokens_issued"`
	LastRequest     *time.Time `json:"last_request"`
}

// ProviderInfo describes a loaded provider for the "providers" action.
type ProviderInfo struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Scopes  []string `json:"scopes"`
	Healthy bool     `json:"healthy"`
}

// ProvidersResponse is returned by the "providers" action.
type ProvidersResponse struct {
	Providers []ProviderInfo `json:"providers"`
}

// AuditResponse is returned by the "audit" action.
type AuditResponse struct {
	Entries []AuditEntry `json:"entries"`
}

// AuditEntry represents a single audit log entry.
type AuditEntry struct {
	Timestamp    time.Time  `json:"timestamp"`
	Action       string     `json:"action"`
	Provider     string     `json:"provider,omitempty"`
	Scope        string     `json:"scope,omitempty"`
	CallerPID    int32      `json:"caller_pid"`
	CallerUID    uint32     `json:"caller_uid"`
	CallerBinary string     `json:"caller_binary,omitempty"`
	TokenType    string     `json:"token_type,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Success      bool       `json:"success"`
	Error        string     `json:"error,omitempty"`
	Consumer     string     `json:"consumer,omitempty"`
	TokenIDs     []string   `json:"token_ids,omitempty"`
}

// LockResponse is returned by the "lock" action.
type LockResponse struct {
	Status string `json:"status"` // "locked"
}

// UnlockResponse is returned by the "unlock" action.
type UnlockResponse struct {
	Status          string `json:"status"` // "unlocked"
	ProvidersLoaded int    `json:"providers_loaded"`
}

// ReloadResponse is returned by the "reload" action.
type ReloadResponse struct {
	Status           string   `json:"status"` // "reloaded"
	ProvidersLoaded  int      `json:"providers_loaded"`
	ProvidersAdded   []string `json:"providers_added,omitempty"`   // new in config.yaml since the last load
	ProvidersRemoved []string `json:"providers_removed,omitempty"` // gone from config.yaml
	// ProvidersChanged: still served, but their config.yaml entry changed
	// (scopes, account IDs, credential path...) and the new one now applies.
	ProvidersChanged []string            `json:"providers_changed,omitempty"`
	ScopesAdded      map[string][]string `json:"scopes_added,omitempty"`   // provider -> scope names new in config.yaml
	ScopesRemoved    map[string][]string `json:"scopes_removed,omitempty"` // provider -> scope names gone from config.yaml
	ScopesEdited     map[string][]string `json:"scopes_edited,omitempty"`  // provider -> scope names kept but with a changed definition
	// ConfigDiff is always true from a daemon that computes the change lists
	// above. A daemon built before them never sends it, so the CLI can tell
	// "nothing changed" from "this daemon does not report changes" (e.g. the
	// binary was swapped but the old daemon is still running).
	ConfigDiff       bool     `json:"config_diff"`
	ProvidersSkipped []string `json:"providers_skipped,omitempty"` // configured, credential not in coffer yet
}
