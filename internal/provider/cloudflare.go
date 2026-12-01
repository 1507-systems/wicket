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
//   - each one is recorded in the Ledger, and minting a new one for the same
//     provider/scope supersedes the previous one, which Groom revokes after
//     cfSupersedeGrace.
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
	// ledgered, superseded ones revoked).
	cfLongLivedThreshold = 24 * time.Hour

	// cfSupersedeGrace is how long a superseded long-lived token stays valid
	// after its replacement is minted, so the caller can push the new value
	// into the consumer (GitHub secret, Worker secret) before the old one dies.
	cfSupersedeGrace = 24 * time.Hour

	// OptLongLived is the request option that authorizes a long-lived mint.
	OptLongLived = "long_lived"
)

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
	if longLived {
		if !optionTrue(opts, OptLongLived) {
			return nil, fmt.Errorf("scope %q of provider %q issues %s tokens, which are only for handing into a standing secret; "+
				"pass --long-lived to mint one deliberately (it supersedes the previous one this host minted for the scope, "+
				"which is revoked after %s), or use a short-TTL scope (or --ttl of %s or less) for ad-hoc work",
				scope, c.name, ttl, cfSupersedeGrace, cfLongLivedThreshold)
		}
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

	// Mint, and if it fails, groom this machine's own dead and superseded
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
		superseded, lErr := ledger.Record(LedgerEntry{
			Provider: c.name, Scope: scope, ID: id, Name: name,
			IssuedAt: issuedAt, ExpiresAt: expiresOn,
		}, cfSupersedeGrace)
		if lErr != nil || id == "" {
			// An untracked long-lived token is exactly the leak this ledger
			// closes, so do not hand it out: revoke it and fail.
			if id != "" {
				if dErr := c.deleteToken(ctx, metaToken, id); dErr != nil {
					slog.Error("could not revoke an unledgered long-lived token; revoke it by hand",
						"provider", c.name, "token_name", name, "token_id", id, "error", dErr)
				}
			} else {
				slog.Error("cloudflare returned no id for a long-lived token; revoke it by hand",
					"provider", c.name, "token_name", name)
			}
			if lErr == nil {
				lErr = errors.New("cloudflare returned no token id")
			}
			return nil, fmt.Errorf("could not record long-lived token in ledger: %w", lErr)
		}
		for _, old := range superseded {
			slog.Info("long-lived cloudflare token superseded; it will be revoked after the grace period",
				"provider", c.name, "scope", scope, "token_name", old.Name, "token_id", old.ID,
				"revoke_after", old.RevokeAfter.Format(time.RFC3339))
		}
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
// superseded. It returns how many tokens it removed. The daemon runs it on a
// timer and after load; GetToken also runs it after a failed mint.
func (c *Cloudflare) Groom(ctx context.Context) (int, error) {
	c.mu.RLock()
	metaToken := c.metaToken
	ledger := c.ledger
	c.mu.RUnlock()
	if metaToken == "" {
		return 0, nil // closed (locked/shut down): nothing to groom with
	}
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
// 2. Superseded long-lived tokens. ONLY ids recorded in this daemon's ledger
// (proof that this wicket minted them), ONLY once their RevokeAfter has passed,
// and ONLY when the live token with that id still carries the "wicket-" name
// the ledger recorded. A token wicket did not mint is never in the ledger; the
// root minter is never named "wicket-" and never in the ledger. Tokens a ledger
// entry no longer matches live (deleted by hand, expired) are dropped from the
// ledger, but only when the token list was complete.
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

	// 2. superseded long-lived tokens this daemon minted
	if ledger == nil {
		return pruned, nil
	}
	entries, err := ledger.Entries(c.name)
	if err != nil {
		slog.Warn("long-lived token ledger unreadable; skipping superseded-token revocation",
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
			if complete {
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
			slog.Warn("failed to revoke superseded long-lived token", "provider", c.name, "token", e.Name, "error", err)
			continue
		}
		slog.Info("revoked superseded long-lived cloudflare token",
			"provider", c.name, "scope", e.Scope, "token_name", e.Name, "token_id", e.ID)
		drop = append(drop, e.ID)
		pruned++
	}
	if err := ledger.Remove(drop...); err != nil {
		slog.Warn("could not update long-lived token ledger", "provider", c.name, "error", err)
	}
	return pruned, nil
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

	return []map[string]any{
		{
			"effect":            "allow",
			"permission_groups": permGroups,
			"resources":         resources,
		},
	}
}
