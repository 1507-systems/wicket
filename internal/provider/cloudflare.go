// Cloudflare provider exchanges a root meta-token for short-lived,
// scoped API tokens using the Cloudflare API. The meta-token must have
// "Create Additional Tokens" permission.
//
// Token exchange: POST https://api.cloudflare.com/client/v4/user/tokens
// with a policies array defining permission groups + resource scoping,
// and an expires_on field set to now + configured TTL (default 15min).
//
// Long-lived tokens (TTL over cfLongLivedThreshold) exist only to be handed
// into a standing secret a consumer cannot refresh through wicket (a GitHub
// Actions secret, a Worker secret, Caddy's ACME token). Because of that:
//   - minting one needs the explicit "long_lived" option (`wicket get
//     --long-lived`); a plain get on such a scope is refused, so an ad-hoc
//     read can no longer mint a long-lived token on every call;
//   - no TTL exceeds cfMaxTTL (90 days), whatever config.yaml says;
//   - each one is minted for a named consumer (the "consumer" option,
//     `--consumer`) and recorded in the Ledger;
//   - minting never revokes anything. Once the operator has pushed the new
//     value, `wicket retire <provider>/<scope> --consumer X` retires the older
//     tokens for that consumer and Groom revokes them. A token is only revoked
//     after someone confirms its consumer has the replacement.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	cfAPIBase    = "https://api.cloudflare.com/client/v4"
	cfDefaultTTL = 15 * time.Minute

	// cfMaxTTL caps every Cloudflare token wicket mints (operator directive
	// 2026-11-30: no year-long wicket tokens except the minter). A configured
	// default_ttl above it is clamped, with a warning, rather than rejected,
	// so an old config.yaml still loads.
	cfMaxTTL = 90 * 24 * time.Hour

	// cfLongLivedThreshold separates routine tokens (cached, expire on their
	// own within a day) from long-lived handoff tokens (explicit opt-in,
	// ledgered per consumer, retired ones revoked).
	cfLongLivedThreshold = 24 * time.Hour

	// cfUnretiredWarnAfter: when a consumer has more than one unretired
	// long-lived token and the newest is older than this, grooming warns that
	// `wicket retire` was probably forgotten.
	cfUnretiredWarnAfter = 24 * time.Hour

	// OptLongLived is the request option that authorizes a long-lived mint.
	OptLongLived = "long_lived"
	// OptConsumer names the consumer a long-lived token is minted for.
	OptConsumer = "consumer"
)

// consumerRE is what a consumer name may look like: short, printable, no
// spaces, e.g. "gh:1507-systems/hk-site" or "worker:infra-watchdog".
var consumerRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)

// ValidConsumer reports whether s is an acceptable consumer name.
func ValidConsumer(s string) bool { return consumerRE.MatchString(s) }

// IsLongLivedTTL reports whether a Cloudflare TTL counts as long-lived.
func IsLongLivedTTL(ttl time.Duration) bool { return ttl > cfLongLivedThreshold }

// CloudflareConfig holds the scope configuration for the Cloudflare provider.
type CloudflareConfig struct {
	Scopes map[string]CloudflareScope
}

// CloudflareScope defines the permissions and resource constraints for a
// single Cloudflare token scope.
type CloudflareScope struct {
	Permissions []string // e.g., "zone:dns_records:edit"
	ZoneIDs     []string // zone resource scoping
	AccountIDs  []string // account resource scoping
	// R2Buckets scopes the token to single R2 buckets, each written
	// "<ACCOUNT_ID>_<JURISDICTION>_<BUCKET>" (jurisdiction "default" for a
	// bucket without one). Use it with the bucket-level permission groups
	// ("Workers R2 Storage Bucket Item Read/Write"). A scope with R2Buckets
	// may not also carry ZoneIDs or AccountIDs (see ValidateCloudflareScope).
	R2Buckets []string
}

// r2BucketRE matches one R2 bucket resource reference:
// a 32-hex-digit account id, a jurisdiction, and an R2 bucket name (3-63
// characters, lowercase letters, digits and hyphens, starting and ending
// with a letter or digit).
var r2BucketRE = regexp.MustCompile(`^[0-9a-f]{32}_(default|eu|fedramp)_[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

// ValidR2Bucket reports whether s is a well-formed R2 bucket reference,
// "<ACCOUNT_ID>_<JURISDICTION>_<BUCKET>".
func ValidR2Bucket(s string) bool { return r2BucketRE.MatchString(s) }

// ValidateCloudflareScope checks a scope's resource scoping. Today it only
// constrains R2Buckets: every entry must be a valid bucket reference, there
// must be no duplicates, and the scope may not mix bucket resources with zone
// or account resources. Mixing is refused because a policy grants each of its
// permission groups on every resource it lists: a bucket-only token must not
// pick up a zone or an account by accident.
func ValidateCloudflareScope(scope CloudflareScope) error {
	if len(scope.R2Buckets) == 0 {
		return nil
	}
	if len(scope.ZoneIDs) > 0 || len(scope.AccountIDs) > 0 {
		return fmt.Errorf("r2_buckets cannot be combined with zone_ids or account_ids in one scope; use a separate scope")
	}
	seen := make(map[string]bool, len(scope.R2Buckets))
	for _, b := range scope.R2Buckets {
		if !ValidR2Bucket(b) {
			return fmt.Errorf("r2_buckets entry %q is not <ACCOUNT_ID>_<JURISDICTION>_<BUCKET> "+
				"(32 lowercase hex digits, default|eu|fedramp, a 3-63 character bucket name)", b)
		}
		if seen[b] {
			return fmt.Errorf("r2_buckets entry %q is listed twice", b)
		}
		seen[b] = true
	}
	return nil
}

// Cloudflare exchanges a root meta-token for short-lived scoped tokens.
type Cloudflare struct {
	name      string
	metaToken string
	ttl       time.Duration
	config    CloudflareConfig
	client    *http.Client
	healthy   bool
	mu        sync.RWMutex
	// apiBase is the Cloudflare API root. Overridable so tests can point at a
	// stub server without mutating package state.
	apiBase string
	// ledger records the long-lived tokens this daemon minted. Nil means
	// long-lived mints are refused (they could not be tracked or revoked).
	ledger *Ledger
	// now is the clock; overridable in tests.
	now func() time.Time
	// llMu is the long-lived lock used only when there is no ledger. With a
	// ledger, llLock returns the ledger's per-provider-name lock instead, so
	// it outlives this instance: after a config reload the old instance's
	// in-flight groom and the new instance's mints still share one lock. See
	// llLock.
	llMu sync.Mutex
}

// NewCloudflare creates a Cloudflare provider.
func NewCloudflare(name, metaToken string, ttl time.Duration, config CloudflareConfig) *Cloudflare {
	if ttl <= 0 {
		ttl = cfDefaultTTL
	}
	if ttl > cfMaxTTL {
		slog.Warn("cloudflare default_ttl above the maximum, clamping",
			"provider", name, "configured", ttl.String(), "max", cfMaxTTL.String())
		ttl = cfMaxTTL
	}
	return &Cloudflare{
		now:       time.Now,
		apiBase:   cfAPIBase,
		name:      name,
		metaToken: metaToken,
		ttl:       ttl,
		config:    config,
		client:    &http.Client{Timeout: 30 * time.Second},
		healthy:   metaToken != "",
	}
}

// llLock returns the lock that serializes long-lived mints, retires and
// grooms for this provider name, so two concurrent mints cannot interleave
// with a retire (review D3), and a groom cannot read the ledger after a mint
// recorded inside its list-then-read window and drop that entry as "already
// gone". It is keyed by provider name on the shared ledger, not held per
// instance, so a reload does not reopen that window.
func (c *Cloudflare) llLock(ledger *Ledger) *sync.Mutex {
	if ledger == nil {
		return &c.llMu
	}
	return ledger.ProviderLock(c.name)
}

// SetLedger attaches the long-lived token ledger. Without one, the provider
// refuses to mint long-lived tokens.
func (c *Cloudflare) SetLedger(l *Ledger) {
	c.mu.Lock()
	c.ledger = l
	c.mu.Unlock()
}

// TTL returns the provider's effective default TTL (after clamping).
func (c *Cloudflare) TTL() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ttl
}

func (c *Cloudflare) Name() string { return c.name }
func (c *Cloudflare) Type() string { return "cloudflare" }

func (c *Cloudflare) Scopes() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	scopes := make([]string, 0, len(c.config.Scopes))
	for s := range c.config.Scopes {
		scopes = append(scopes, s)
	}
	return scopes
}

func (c *Cloudflare) Healthy() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.healthy
}

// GetToken creates a short-lived Cloudflare API token scoped to the
// requested permissions. The token auto-expires after the configured TTL.
func (c *Cloudflare) GetToken(ctx context.Context, scope string, opts map[string]any) (*Token, error) {
	c.mu.RLock()
	scopeCfg, ok := c.config.Scopes[scope]
	metaToken := c.metaToken
	ttl := c.ttl
	ledger := c.ledger
	c.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("scope %q not configured for cloudflare provider %q", scope, c.name)
	}
	// Config validation already refuses a bad scope; this keeps a provider
	// built without config.Validate (tests, future callers) from minting a
	// token whose resources are not what the scope says.
	if err := ValidateCloudflareScope(scopeCfg); err != nil {
		return nil, fmt.Errorf("scope %q of cloudflare provider %q: %w", scope, c.name, err)
	}

	// Allow TTL override via options, but only to SHORTEN the lifetime.
	// A caller-supplied ttl must be positive and no greater than the
	// configured default; anything larger (or non-positive) is rejected so a
	// client cannot extend a token's lifetime beyond the configured policy.
	if opts != nil {
		if ttlStr, ok := opts["ttl"].(string); ok {
			parsed, err := time.ParseDuration(ttlStr)
			if err != nil {
				return nil, fmt.Errorf("invalid ttl option %q: %w", ttlStr, err)
			}
			if parsed <= 0 || parsed > ttl {
				return nil, fmt.Errorf("ttl option %s out of range: must be > 0 and <= configured default %s", parsed, ttl)
			}
			ttl = parsed
		}
	}

	longLived := IsLongLivedTTL(ttl)
	var consumer string
	if longLived {
		if !optionTrue(opts, OptLongLived) {
			return nil, fmt.Errorf("scope %q of provider %q issues %s tokens, which are only for handing into a standing secret; "+
				"pass --long-lived --consumer <name> to mint one deliberately, or use a short-TTL scope "+
				"(or --ttl of %s or less) for ad-hoc work",
				scope, c.name, ttl, cfLongLivedThreshold)
		}
		consumer, _ = opts[OptConsumer].(string)
		if !ValidConsumer(consumer) {
			return nil, fmt.Errorf("a long-lived token must name the one consumer it is for: --consumer <name> "+
				"(e.g. gh:OWNER/REPO, worker:NAME; letters, digits and ._:/@+- only, max 128), got %q", consumer)
		}
		ll := c.llLock(ledger)
		ll.Lock()
		defer ll.Unlock()
		if ledger == nil {
			return nil, fmt.Errorf("provider %q has no long-lived token ledger; refusing to mint an untracked %s token", c.name, ttl)
		}
		if err := ledger.Check(); err != nil {
			return nil, fmt.Errorf("long-lived token ledger unusable, refusing to mint: %w", err)
		}
	}

	issuedAt := c.now().UTC()
	expiresOn := issuedAt.Add(ttl)

	// Build the token creation request body
	// Cloudflare API expects policies with permission groups and resources
	policies := buildCFPolicies(scopeCfg)
	// Fail closed on a policy with no resources. Every configured scope names
	// zones, accounts or R2 buckets; one that names none (a typo in a key, an
	// empty list) must not reach Cloudflare, whose handling of an empty
	// resource set is not ours to guess.
	if res, _ := policies[0]["resources"].(map[string]string); len(res) == 0 {
		return nil, fmt.Errorf("scope %q of cloudflare provider %q names no resources "+
			"(zone_ids, account_ids or r2_buckets); refusing to mint", scope, c.name)
	}

	name := fmt.Sprintf("wicket-%s-%s-%d", c.name, scope, issuedAt.Unix())
	body := map[string]any{
		"name":       name,
		"policies":   policies,
		"expires_on": expiresOn.Format(time.RFC3339),
	}

	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal token request: %w", err)
	}

	// Mint, and if it fails, groom this machine's own dead and retired
	// tokens and try ONCE more. Cloudflare caps user API tokens (~50) and
	// EXPIRED tokens still count against that cap, so a mint-only client
	// eventually wedges itself: every subsequent mint fails, and
	// already-issued tokens start returning code 10000 "Authentication error"
	// — indistinguishable from the normal fresh-token propagation delay,
	// which sends operators into retry loops that can never succeed. This has
	// bitten repeatedly (see Cortex ext:reference_cf_api_token_cap_exhaustion).
	// The daemon also grooms on a timer (see Groom), so this is the backstop.
	value, id, err := c.mintToken(ctx, metaToken, bodyJSON)
	if err != nil {
		if !longLived {
			// A long-lived mint already holds the long-lived lock; a short
			// one takes it so this groom is serialized with mints, retires
			// and the timer.
			ll := c.llLock(ledger)
			ll.Lock()
			defer ll.Unlock()
		}
		pruned, gErr := c.groom(ctx, metaToken, ledger)
		if gErr != nil {
			slog.Warn("cloudflare token grooming failed after a failed mint",
				"provider", c.name, "mint_error", err, "groom_error", gErr)
			return nil, err
		}
		if pruned == 0 {
			// Nothing was reclaimable, so the cap is not the problem. Return
			// the original error rather than pretending a retry would help.
			return nil, err
		}
		slog.Info("groomed cloudflare tokens after a failed mint, retrying",
			"provider", c.name, "pruned", pruned)
		value, id, err = c.mintToken(ctx, metaToken, bodyJSON)
		if err != nil {
			return nil, err
		}
	}

	tokType := "short-lived"
	if longLived {
		tokType = "long-lived"
		// No id means the token can be neither tracked nor revoked: do not
		// hand it out, and do not touch the ledger (review D2).
		if id == "" {
			slog.Error("cloudflare returned no id for a long-lived token; revoke it by hand",
				"provider", c.name, "token_name", name)
			return nil, errors.New("could not record long-lived token in ledger: cloudflare returned no token id")
		}
		if lErr := ledger.Record(LedgerEntry{
			Provider: c.name, Scope: scope, Consumer: consumer, ID: id, Name: name,
			IssuedAt: issuedAt, ExpiresAt: expiresOn, RecordedAt: c.now().UTC(),
		}); lErr != nil {
			// An untracked long-lived token is exactly the leak this ledger
			// closes, so do not hand it out: revoke it and fail.
			if dErr := c.deleteToken(ctx, metaToken, id); dErr != nil {
				slog.Error("could not revoke an unledgered long-lived token; revoke it by hand",
					"provider", c.name, "token_name", name, "token_id", id, "error", dErr)
			}
			return nil, fmt.Errorf("could not record long-lived token in ledger: %w", lErr)
		}
		slog.Info("minted long-lived cloudflare token",
			"provider", c.name, "scope", scope, "consumer", consumer, "token_name", name, "token_id", id)
	}

	c.mu.Lock()
	c.healthy = true
	c.mu.Unlock()

	return &Token{
		Value:     value,
		ExpiresAt: &expiresOn,
		Provider:  c.name,
		Scope:     scope,
		Type:      tokType,
	}, nil
}

// optionTrue reports whether opts[key] is a boolean true (or the string "true").
func optionTrue(opts map[string]any, key string) bool {
	if opts == nil {
		return false
	}
	switch v := opts[key].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// RetiredToken identifies a token Retire retired (never its value).
type RetiredToken struct {
	ID      string
	Name    string
	Revoked bool // false: retired, but the delete has not succeeded yet (the hourly groom retries)
}

// Retire retires every long-lived token this daemon minted for
// scope/consumer except the newest, then grooms so they are revoked now. Call
// it only after the newest token's value is in the consumer.
func (c *Cloudflare) Retire(ctx context.Context, scope, consumer string) ([]RetiredToken, error) {
	c.mu.RLock()
	_, ok := c.config.Scopes[scope]
	metaToken := c.metaToken
	ledger := c.ledger
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("scope %q not configured for cloudflare provider %q", scope, c.name)
	}
	if !ValidConsumer(consumer) {
		return nil, fmt.Errorf("invalid consumer %q", consumer)
	}
	if ledger == nil {
		return nil, fmt.Errorf("provider %q has no long-lived token ledger", c.name)
	}
	if metaToken == "" {
		return nil, errors.New("provider is closed (daemon locked?)")
	}
	ll := c.llLock(ledger)
	ll.Lock()
	defer ll.Unlock()
	retired, err := ledger.Retire(c.name, scope, consumer, c.now().UTC())
	if err != nil {
		return nil, err
	}
	if len(retired) == 0 {
		return nil, nil
	}
	for _, e := range retired {
		slog.Info("long-lived cloudflare token retired by operator",
			"provider", c.name, "scope", scope, "consumer", consumer, "token_name", e.Name, "token_id", e.ID)
	}
	if _, gErr := c.groom(ctx, metaToken, ledger); gErr != nil {
		slog.Warn("groom after retire failed; the hourly groom will retry", "provider", c.name, "error", gErr)
	}
	// Whatever is still in the ledger was not revoked yet. If the ledger
	// cannot be read back, nothing is known to be revoked: report every token
	// as retired-but-not-revoked (the hourly groom retries) rather than
	// claiming success.
	es, lErr := ledger.Entries(c.name)
	remaining := map[string]bool{}
	for _, e := range es {
		remaining[e.ID] = true
	}
	if lErr != nil {
		slog.Warn("ledger unreadable after retire; reporting retired tokens as not yet revoked",
			"provider", c.name, "error", lErr)
	}
	out := make([]RetiredToken, 0, len(retired))
	for _, e := range retired {
		out = append(out, RetiredToken{ID: e.ID, Name: e.Name, Revoked: lErr == nil && !remaining[e.ID]})
	}
	return out, nil
}

// TokenInfo is a token's metadata from Cloudflare's list (never a value).
type TokenInfo struct {
	ID, Name, Status, ExpiresOn string
	// IssuedOn, ModifiedOn and LastUsedOn are Cloudflare's own timestamps
	// (RFC 3339, empty when Cloudflare omits them). LastUsedOn is empty for a
	// token that has never been used. Used to find idle tokens before cleanup.
	IssuedOn, ModifiedOn, LastUsedOn string
	// Consumer is set when this daemon's ledger holds the token.
	Consumer string
	Ledgered bool
	Retired  bool
}

// ListTokens returns the metadata of every user token the root credential's
// owner holds (the ~50-token cap counts all of them), marking the ones in
// this daemon's ledger. Read-only. complete is false when Cloudflare reported
// more tokens than one page returned.
func (c *Cloudflare) ListTokens(ctx context.Context) ([]TokenInfo, bool, error) {
	c.mu.RLock()
	metaToken := c.metaToken
	ledger := c.ledger
	c.mu.RUnlock()
	if metaToken == "" {
		return nil, false, errors.New("provider is closed (daemon locked?)")
	}
	tokens, complete, err := c.listTokens(ctx, metaToken)
	if err != nil {
		return nil, false, err
	}
	byID := map[string]LedgerEntry{}
	if ledger != nil {
		if es, err := ledger.Entries(""); err == nil {
			for _, e := range es {
				byID[e.ID] = e
			}
		}
	}
	out := make([]TokenInfo, 0, len(tokens))
	for _, t := range tokens {
		ti := TokenInfo{ID: t.ID, Name: t.Name, Status: t.Status, ExpiresOn: t.ExpiresOn,
			IssuedOn: t.IssuedOn, ModifiedOn: t.ModifiedOn, LastUsedOn: t.LastUsedOn}
		if e, ok := byID[t.ID]; ok && e.Name == t.Name {
			ti.Ledgered, ti.Consumer, ti.Retired = true, e.Consumer, e.RevokeAfter != nil
		}
		out = append(out, ti)
	}
	return out, complete, nil
}

// mintToken performs the raw token-creation call and returns the token value
// and its Cloudflare id. Split out of GetToken so a failed mint can be retried
// after grooming.
func (c *Cloudflare) mintToken(ctx context.Context, metaToken string, bodyJSON []byte) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", c.apiBase+"/user/tokens", bytes.NewReader(bodyJSON))
	if err != nil {
		return "", "", fmt.Errorf("failed to create HTTP request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+metaToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		c.mu.Lock()
		c.healthy = false
		c.mu.Unlock()
		return "", "", fmt.Errorf("cloudflare API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read cloudflare response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		c.mu.Lock()
		c.healthy = false
		c.mu.Unlock()
		// Log the full upstream body to the daemon's own log only; do not
		// echo it back to the client (it may contain sensitive detail).
		slog.Error("cloudflare API error", "provider", c.name, "status", resp.StatusCode, "body", string(respBody))
		return "", "", fmt.Errorf("cloudflare API returned status %d", resp.StatusCode)
	}

	var cfResp struct {
		Success bool `json:"success"`
		Result  struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"result"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(respBody, &cfResp); err != nil {
		return "", "", fmt.Errorf("failed to parse cloudflare response: %w", err)
	}
	if !cfResp.Success || cfResp.Result.Value == "" {
		errMsg := "unknown error"
		if len(cfResp.Errors) > 0 {
			errMsg = cfResp.Errors[0].Message
		}
		return "", "", fmt.Errorf("cloudflare token creation failed: %s", errMsg)
	}
	return cfResp.Result.Value, cfResp.Result.ID, nil
}

// deleteToken revokes one token by id. A 404 counts as success (already gone).
func (c *Cloudflare) deleteToken(ctx context.Context, metaToken, id string) error {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return fmt.Errorf("refusing to delete token with id %q", id)
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", c.apiBase+"/user/tokens/"+id, nil)
	if err != nil {
		return fmt.Errorf("could not build token delete request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+metaToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("token delete request failed: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("token delete returned status %d", resp.StatusCode)
	}
	return nil
}

// cfTokenMeta is the metadata Cloudflare's token list returns (no values).
type cfTokenMeta struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ExpiresOn string `json:"expires_on"`
	// Metadata timestamps, passed through by ListTokens only.
	IssuedOn   string `json:"issued_on"`
	ModifiedOn string `json:"modified_on"`
	LastUsedOn string `json:"last_used_on"`
	// Policies is read only by RevokeByID, to recognise a minter on any host.
	Policies []cfPolicyMeta `json:"policies,omitempty"`
}

// cfPolicyMeta is the part of a listed token's policy RevokeByID inspects.
type cfPolicyMeta struct {
	PermissionGroups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"permission_groups"`
}

// listTokens returns the meta-token owner's tokens and whether the list is
// complete (every token fit on the page).
func (c *Cloudflare) listTokens(ctx context.Context, metaToken string) ([]cfTokenMeta, bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.apiBase+"/user/tokens?per_page=100", nil)
	if err != nil {
		return nil, false, fmt.Errorf("failed to build token list request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+metaToken)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("failed to list cloudflare tokens: %w", err)
	}
	defer resp.Body.Close()

	listBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("failed to read token list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("cloudflare token list returned status %d", resp.StatusCode)
	}

	var listResp struct {
		Success    bool          `json:"success"`
		Result     []cfTokenMeta `json:"result"`
		ResultInfo *struct {
			TotalCount int `json:"total_count"`
		} `json:"result_info"`
	}
	if err := json.Unmarshal(listBody, &listResp); err != nil {
		return nil, false, fmt.Errorf("failed to parse token list: %w", err)
	}
	if !listResp.Success {
		return nil, false, fmt.Errorf("cloudflare token list was unsuccessful")
	}
	// Complete only when Cloudflare says every token is on this page; absent
	// result_info, trust a page that is not full.
	complete := len(listResp.Result) < 100
	if listResp.ResultInfo != nil {
		complete = listResp.ResultInfo.TotalCount <= len(listResp.Result)
	}
	return listResp.Result, complete, nil
}

// Groom reclaims Cloudflare token slots: it deletes wicket's own dead tokens
// and revokes the long-lived tokens this daemon minted and has since
// retired. It returns how many tokens it removed. The daemon runs it on a
// timer and after load; GetToken also runs it after a failed mint.
//
// If a long-lived mint or retire holds the long-lived lock, Groom skips this
// run (returns 0, nil) rather than queueing behind it: the timer runs again
// within the hour, and a retire grooms on its own.
func (c *Cloudflare) Groom(ctx context.Context) (int, error) {
	c.mu.RLock()
	metaToken := c.metaToken
	ledger := c.ledger
	c.mu.RUnlock()
	if metaToken == "" {
		return 0, nil // closed (locked/shut down): nothing to groom with
	}
	ll := c.llLock(ledger)
	if !ll.TryLock() {
		slog.Debug("long-lived mint or retire in progress; skipping this groom", "provider", c.name)
		return 0, nil
	}
	defer ll.Unlock()
	return c.groom(ctx, metaToken, ledger)
}

// groom is Groom with the credentials already read.
//
// WHAT IT MAY DELETE — THE PREDICATES ARE THE WHOLE POINT.
//
// 1. Dead tokens. Cloudflare does NOT set status to "expired" when a token's
// expires_on passes — it leaves status "active" and flips the field lazily,
// much later (postmortem 2026-06-03 observed a token still "active" 9 days 23
// hours past expiry). Every previous cleaner in this fleet filtered on
// status=="expired" alone, so none of them ever saw the
// time-expired-but-status-active tokens that actually fill the quota. So a
// token is dead when EITHER status == "expired" OR expires_on is in the past
// by more than groomGracePeriod. Only names with the "wicket-" prefix; an
// unparseable or absent expires_on is left alone unless Cloudflare itself says
// expired.
//
// 2. Retired long-lived tokens. ONLY ids recorded in this daemon's ledger
// (proof that this wicket minted them), ONLY once `wicket retire` has set
// their RevokeAfter and it has passed,
// and ONLY when the live token with that id still carries the "wicket-" name
// the ledger recorded. A token wicket did not mint is never in the ledger; the
// root minter is never named "wicket-" and never in the ledger. Tokens a ledger
// entry no longer matches live (deleted by hand, expired) are dropped from the
// ledger, but only when the token list was complete AND the entry was issued
// and recorded more than groomGracePeriod ago: an entry recorded after the
// list was taken (a mint racing this sweep) is legitimately absent from it,
// and dropping it would leave a pushed token untracked. Callers hold the
// long-lived lock (llLock), so this is a second line of defence.
//
// A delete failure is logged and skipped rather than aborting the sweep: one
// stubborn token must not prevent reclaiming the rest.
func (c *Cloudflare) groom(ctx context.Context, metaToken string, ledger *Ledger) (int, error) {
	tokens, complete, err := c.listTokens(ctx, metaToken)
	if err != nil {
		return 0, err
	}
	now := c.now().UTC()

	live := make(map[string]cfTokenMeta, len(tokens))
	for _, t := range tokens {
		live[t.ID] = t
	}

	pruned := 0
	gone := map[string]bool{} // token ids no longer live after this sweep

	// 1. dead wicket-* tokens
	for _, t := range tokens {
		if !strings.HasPrefix(t.Name, "wicket-") {
			continue
		}
		if !tokenIsDead(t.Status, t.ExpiresOn, now) {
			continue
		}
		if err := c.deleteToken(ctx, metaToken, t.ID); err != nil {
			slog.Warn("failed to delete expired token", "provider", c.name, "token", t.Name, "error", err)
			continue
		}
		gone[t.ID] = true
		pruned++
	}

	// 2. retired long-lived tokens this daemon minted
	if ledger == nil {
		return pruned, nil
	}
	entries, err := ledger.Entries(c.name)
	if err != nil {
		slog.Warn("long-lived token ledger unreadable; skipping retired-token revocation",
			"provider", c.name, "error", err)
		return pruned, nil
	}
	var drop []string
	for _, e := range entries {
		if gone[e.ID] {
			drop = append(drop, e.ID)
			continue
		}
		t, ok := live[e.ID]
		if !ok {
			if complete && !recentlyLedgered(e, now) {
				drop = append(drop, e.ID) // already gone (revoked by hand, or expired and reaped)
			}
			continue
		}
		if e.RevokeAfter == nil || now.Before(*e.RevokeAfter) {
			continue
		}
		if !strings.HasPrefix(t.Name, "wicket-") || t.Name != e.Name {
			slog.Warn("ledger entry does not match the live token; not revoking",
				"provider", c.name, "token_id", e.ID, "ledger_name", e.Name, "live_name", t.Name)
			continue
		}
		if err := c.deleteToken(ctx, metaToken, e.ID); err != nil {
			slog.Warn("failed to revoke retired long-lived token", "provider", c.name, "token", e.Name, "error", err)
			continue
		}
		slog.Info("revoked retired long-lived cloudflare token",
			"provider", c.name, "scope", e.Scope, "token_name", e.Name, "token_id", e.ID)
		drop = append(drop, e.ID)
		pruned++
	}
	if err := ledger.Remove(drop...); err != nil {
		slog.Warn("could not update long-lived token ledger", "provider", c.name, "error", err)
	}
	warnUnretired(c.name, entries, drop, now)
	return pruned, nil
}

// warnUnretired logs each provider/scope/consumer that still holds more than
// one unretired long-lived token a day after the newest was minted: the
// operator probably pushed the new value and forgot `wicket retire`. It only
// warns; revoking without confirmation could kill a token still in use.
func warnUnretired(providerName string, entries []LedgerEntry, dropped []string, now time.Time) {
	gone := map[string]bool{}
	for _, id := range dropped {
		gone[id] = true
	}
	type key struct{ scope, consumer string }
	count := map[key]int{}
	newest := map[key]time.Time{}
	for _, e := range entries {
		if gone[e.ID] || e.RevokeAfter != nil {
			continue
		}
		k := key{e.Scope, e.Consumer}
		count[k]++
		if e.IssuedAt.After(newest[k]) {
			newest[k] = e.IssuedAt
		}
	}
	for k, n := range count {
		if n > 1 && now.Sub(newest[k]) > cfUnretiredWarnAfter {
			slog.Warn("consumer holds several unretired long-lived tokens; after confirming the newest is in use, run wicket retire",
				"provider", providerName, "scope", k.scope, "consumer", k.consumer, "tokens", n)
		}
	}
}

// recentlyLedgered reports whether e was issued or recorded within
// groomGracePeriod of now (or after it, under clock skew). RecordedAt matters
// because IssuedAt is taken before the mint and its retry, which can be
// longer ago than the grace period by the time the entry is written.
func recentlyLedgered(e LedgerEntry, now time.Time) bool {
	latest := e.IssuedAt
	if e.RecordedAt.After(latest) {
		latest = e.RecordedAt
	}
	return !latest.Before(now.Add(-groomGracePeriod))
}

// groomGracePeriod keeps a just-minted token from being reaped by a concurrent
// groom before its requester has used it.
const groomGracePeriod = 60 * time.Second

// tokenIsDead reports whether a token can be safely deleted: either Cloudflare
// has marked it expired, or its expires_on is comfortably in the past. An
// unparseable or empty expires_on is treated as NOT dead — deleting a token we
// cannot reason about risks killing a live credential.
func tokenIsDead(status, expiresOn string, now time.Time) bool {
	if status == "expired" {
		return true
	}
	if expiresOn == "" {
		return false
	}
	exp, err := time.Parse(time.RFC3339, expiresOn)
	if err != nil {
		return false
	}
	return exp.Add(groomGracePeriod).Before(now)
}

// Close zeros the meta-token from memory.
func (c *Cloudflare) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	zeroString(&c.metaToken)
	c.healthy = false
	return nil
}

// buildCFPolicies converts scope config into Cloudflare policy format.
func buildCFPolicies(scope CloudflareScope) []map[string]any {
	// Build permission groups from the scope's permissions list
	permGroups := make([]map[string]any, 0, len(scope.Permissions))
	for _, perm := range scope.Permissions {
		permGroups = append(permGroups, map[string]any{
			"id": perm, // The actual permission group ID would be resolved from config
		})
	}

	// Build resource scoping
	resources := make(map[string]string)
	for _, zoneID := range scope.ZoneIDs {
		if zoneID == "*" {
			resources["com.cloudflare.api.account.zone.*"] = "*"
		} else {
			resources["com.cloudflare.api.account.zone."+zoneID] = "*"
		}
	}
	for _, accountID := range scope.AccountIDs {
		resources["com.cloudflare.api.account."+accountID] = "*"
	}
	// One bucket each: com.cloudflare.edge.r2.bucket.<ACCOUNT>_<JURISDICTION>_<BUCKET>.
	// See https://developers.cloudflare.com/r2/api/tokens/ ("Permission groups
	// and resources"). ValidateCloudflareScope has already checked the format.
	for _, bucket := range scope.R2Buckets {
		resources["com.cloudflare.edge.r2.bucket."+bucket] = "*"
	}

	return []map[string]any{
		{
			"effect":            "allow",
			"permission_groups": permGroups,
			"resources":         resources,
		},
	}
}
