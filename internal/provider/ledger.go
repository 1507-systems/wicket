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
// minted, so grooming can revoke retired ones without ever touching a token
// wicket did not mint, and (2) a record of what is outstanding.
//
// WHO DECIDES A TOKEN IS DEAD
// Minting never revokes anything. Each long-lived token is minted FOR a named
// consumer (`--consumer gh:1507-systems/hk-site`), and an older token for that
// same provider/scope/consumer is only retired when the operator says the new
// value has reached the consumer (`wicket retire ... --consumer X`). One scope
// commonly serves several consumers (cloudflare-hk-ci/deploy feeds the HK
// site, POS and email repos), and a mint whose value is never pushed must not
// kill the token production still uses (review of wicket#36, D1).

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
	Provider string `json:"provider"`
	Scope    string `json:"scope"`
	// Consumer names the one place this token's value was handed to
	// (e.g. "gh:1507-systems/hk-site", "worker:infra-watchdog").
	Consumer  string    `json:"consumer,omitempty"`
	ID        string    `json:"id"`   // Cloudflare token id (not secret)
	Name      string    `json:"name"` // wicket-<provider>-<scope>-<unix>
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// RecordedAt is when the entry was written (after the mint returned);
	// grooming will not drop an entry recorded within its grace period.
	RecordedAt time.Time `json:"recorded_at,omitzero"`
	// RevokeAfter is set when `wicket retire` retires this token (a newer one
	// for the same provider/scope/consumer was confirmed pushed). Grooming
	// revokes the token once this time passes.
	RevokeAfter *time.Time `json:"revoke_after,omitempty"`
}

// Ledger is a small JSON file of LedgerEntry, safe for concurrent use by every
// Cloudflare provider in one daemon. All writes are atomic (temp file + rename)
// and the file is mode 0600.
type Ledger struct {
	path string
	mu   sync.Mutex
	// locks holds one long-lived lock per provider name (see ProviderLock).
	locks map[string]*sync.Mutex
}

// ProviderLock returns the lock that serializes long-lived mints, retires and
// grooms for one provider name. It lives on the ledger, which the daemon
// keeps across config reloads, so a reloaded provider instance shares it with
// the instance it replaced.
func (l *Ledger) ProviderLock(name string) *sync.Mutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = map[string]*sync.Mutex{}
	}
	m, ok := l.locks[name]
	if !ok {
		m = &sync.Mutex{}
		l.locks[name] = m
	}
	return m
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

// Record adds a freshly minted token. It never supersedes or revokes anything:
// retiring older tokens is a separate, explicit step (Retire).
func (l *Ledger) Record(e LedgerEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.load()
	if err != nil {
		return err
	}
	entries = append(entries, e)
	return l.save(entries)
}

// Retire marks every not-yet-retired entry for provider/scope/consumer EXCEPT
// the newest one to be revoked at `at`, and returns the entries it marked.
// The newest entry is the token the operator just confirmed is in the
// consumer, so it is never retired by this call. With fewer than two entries
// for the consumer it marks nothing.
func (l *Ledger) Retire(providerName, scope, consumer string, at time.Time) ([]LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.load()
	if err != nil {
		return nil, err
	}
	newest := -1
	for i, e := range entries {
		if e.Provider == providerName && e.Scope == scope && e.Consumer == consumer {
			if newest < 0 || e.IssuedAt.After(entries[newest].IssuedAt) {
				newest = i
			}
		}
	}
	var retired []LedgerEntry
	for i := range entries {
		e := &entries[i]
		if i == newest || e.Provider != providerName || e.Scope != scope || e.Consumer != consumer || e.RevokeAfter != nil {
			continue
		}
		t := at
		e.RevokeAfter = &t
		retired = append(retired, *e)
	}
	if len(retired) == 0 {
		return nil, nil
	}
	if err := l.save(entries); err != nil {
		return nil, err
	}
	return retired, nil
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
