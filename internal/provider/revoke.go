package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"
)

// RevokeRecentUseWindow is how recently a token may have been used and still
// be revoked by id. A token Cloudflare saw in use inside this window is
// refused: something still holds it, so its consumers must be found first.
const RevokeRecentUseWindow = 24 * time.Hour

// tokenIDRE is the shape of a Cloudflare API token id (32 lowercase hex).
var tokenIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidTokenID reports whether s looks like a Cloudflare token id.
func ValidTokenID(s string) bool { return tokenIDRE.MatchString(s) }

// RevokeByID revokes one Cloudflare user token, chosen by id, after the
// operator has proven it has no consumers. It is the escape hatch for tokens
// that predate the long-lived ledger (those are never groomed or retired).
//
// Guards, all fail closed:
//   - id must be a 32-hex token id and name must equal the token's current
//     Cloudflare name exactly (an id typo cannot hit a different token);
//   - the root credential's own token (the minter) is refused, checked with
//     /user/tokens/verify;
//   - a token in this daemon's ledger that is not retired is refused (use
//     'wicket retire');
//   - a token Cloudflare reports as used inside RevokeRecentUseWindow is
//     refused.
//
// After the delete the list is read again; the token must be gone.
func (c *Cloudflare) RevokeByID(ctx context.Context, id, name string) error {
	if !ValidTokenID(id) {
		return fmt.Errorf("invalid token id %q (want 32 lowercase hex)", id)
	}
	if name == "" {
		return errors.New("the token's exact name is required")
	}
	c.mu.RLock()
	metaToken := c.metaToken
	ledger := c.ledger
	c.mu.RUnlock()
	if metaToken == "" {
		return errors.New("provider is closed (daemon locked?)")
	}

	rootID, err := c.verifyTokenID(ctx, metaToken)
	if err != nil {
		return fmt.Errorf("could not identify the root credential's token, refusing: %w", err)
	}
	if rootID == id {
		return errors.New("refusing to revoke the root credential's own token (the minter)")
	}

	tokens, _, err := c.listTokens(ctx, metaToken)
	if err != nil {
		return fmt.Errorf("could not list tokens, refusing: %w", err)
	}
	var target *cfTokenMeta
	for i := range tokens {
		if tokens[i].ID == id {
			target = &tokens[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("token %s not found in the root credential's token list (already revoked, or another owner)", id)
	}
	if target.Name != name {
		return fmt.Errorf("token %s is named %q, not %q: refusing", id, target.Name, name)
	}
	if target.LastUsedOn != "" {
		used, perr := time.Parse(time.RFC3339, target.LastUsedOn)
		if perr != nil {
			return fmt.Errorf("token %s has an unreadable last_used_on %q, refusing", id, target.LastUsedOn)
		}
		if c.now().Sub(used) < RevokeRecentUseWindow {
			return fmt.Errorf("token %s was used at %s (inside %s): something still holds it, refusing",
				id, target.LastUsedOn, RevokeRecentUseWindow)
		}
	}
	if ledger != nil {
		es, lerr := ledger.Entries("")
		if lerr != nil {
			return fmt.Errorf("could not read the long-lived ledger, refusing: %w", lerr)
		}
		for _, e := range es {
			if e.ID == id && e.RevokeAfter == nil {
				return fmt.Errorf("token %s is in the long-lived ledger for consumer %q and not retired: use 'wicket retire'", id, e.Consumer)
			}
		}
	}

	if err := c.deleteToken(ctx, metaToken, id); err != nil {
		return err
	}
	after, _, err := c.listTokens(ctx, metaToken)
	if err != nil {
		return fmt.Errorf("token delete sent but the list could not be read back: %w", err)
	}
	for _, t := range after {
		if t.ID == id {
			return fmt.Errorf("token %s is still listed after the delete", id)
		}
	}
	slog.Info("cloudflare token revoked by id", "provider", c.name, "token_id", id, "token_name", name)
	return nil
}

// verifyTokenID returns the id of the token itself via /user/tokens/verify.
func (c *Cloudflare) verifyTokenID(ctx context.Context, token string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.apiBase+"/user/tokens/verify", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("verify request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("verify returned status %d", resp.StatusCode)
	}
	var v struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", fmt.Errorf("could not parse verify response: %w", err)
	}
	if !v.Success || v.Result.ID == "" {
		return "", errors.New("verify returned no token id")
	}
	return v.Result.ID, nil
}
