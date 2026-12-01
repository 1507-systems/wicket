package provider

// Long-lived token ledger.
//
// WHY THIS EXISTS
// The daemon's token cache is in memory only, so before this ledger every
// `get` on a long-TTL Cloudflare scope after a daemon restart (or a config
// reload, or a lock) minted a brand-new year-long token and forgot the old
// one. Grooming only ever removed EXPIRED tokens, so the superseded ones sat
// against Cloudflare's ~50-token cap for a year each: 38 of them by
// 2026-12-01 (Cortex ext:reference_cf_api_token_cap_exhaustion, fact
// recurrence_root_cause_2026-12-01).
//
// The ledger records, on disk, every long-lived token THIS daemon minted:
// provider, scope, Cloudflare token id and name, and expiry. NEVER the token
// value: a credential at rest in a plain file is exactly what wicket exists to
// avoid. Because the value is not kept, wicket cannot hand an old long-lived
// token back out; what the ledger buys is (1) proof of which tokens this host
// minted, so grooming can revoke superseded ones without ever touching a token
// wicket did not mint, and (2) a record of what is outstanding.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// LedgerEntry is one long-lived token this daemon minted.
type LedgerEntry struct {
	Provider  string    `json:"provider"`
	Scope     string    `json:"scope"`
	ID        string    `json:"id"`   // Cloudflare token id (not secret)
	Name      string    `json:"name"` // wicket-<provider>-<scope>-<unix>
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// RevokeAfter is set when a newer token for the same provider/scope
	// supersedes this one. Grooming revokes the token once this time passes;
	// the gap lets the caller push the new value into its consumer first.
	RevokeAfter *time.Time `json:"revoke_after,omitempty"`
}

// Ledger is a small JSON file of LedgerEntry, safe for concurrent use by every
// Cloudflare provider in one daemon. All writes are atomic (temp file + rename)
// and the file is mode 0600.
type Ledger struct {
	path string
	mu   sync.Mutex
}

// NewLedger returns a ledger stored at path. The file is created on first write.
func NewLedger(path string) *Ledger { return &Ledger{path: path} }

// Path returns the ledger's file path.
func (l *Ledger) Path() string { return l.path }

func (l *Ledger) load() ([]LedgerEntry, error) {
	b, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	var entries []LedgerEntry
	if len(b) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(b, &entries); err != nil {
		// Fail closed: a corrupt ledger must not be silently replaced, or the
		// record of outstanding tokens is lost.
		return nil, fmt.Errorf("parse ledger %s: %w", l.path, err)
	}
	return entries, nil
}

func (l *Ledger) save(entries []LedgerEntry) error {
	sort.Slice(entries, func(i, j int) bool { return entries[i].IssuedAt.Before(entries[j].IssuedAt) })
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0700); err != nil {
		return fmt.Errorf("create ledger dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".ledger-*")
	if err != nil {
		return fmt.Errorf("create ledger temp: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), l.path)
}

// Check verifies the ledger is readable. Long-lived mints refuse to run when it
// is not, so a token is never minted that the ledger cannot record.
func (l *Ledger) Check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.load()
	return err
}

// Record adds a freshly minted token and marks every earlier, not yet
// superseded entry for the same provider/scope as superseded, to be revoked
// after grace. It returns the superseded entries.
func (l *Ledger) Record(e LedgerEntry, grace time.Duration) ([]LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.load()
	if err != nil {
		return nil, err
	}
	revokeAt := e.IssuedAt.Add(grace)
	var superseded []LedgerEntry
	for i := range entries {
		if entries[i].Provider == e.Provider && entries[i].Scope == e.Scope && entries[i].RevokeAfter == nil {
			t := revokeAt
			entries[i].RevokeAfter = &t
			superseded = append(superseded, entries[i])
		}
	}
	entries = append(entries, e)
	if err := l.save(entries); err != nil {
		return nil, err
	}
	return superseded, nil
}

// Entries returns a copy of every entry for providerName ("" for all).
func (l *Ledger) Entries(providerName string) ([]LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.load()
	if err != nil {
		return nil, err
	}
	var out []LedgerEntry
	for _, e := range entries {
		if providerName == "" || e.Provider == providerName {
			out = append(out, e)
		}
	}
	return out, nil
}

// Remove drops the entries with the given token ids.
func (l *Ledger) Remove(ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[id] = true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.load()
	if err != nil {
		return err
	}
	kept := entries[:0]
	for _, e := range entries {
		if !drop[e.ID] {
			kept = append(kept, e)
		}
	}
	return l.save(kept)
}
