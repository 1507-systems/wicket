package provider

import (
	"context"
	"strings"
	"testing"
	"time"
)

const (
	idA    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idRoot = "cccccccccccccccccccccccccccccccc"
)

// newRevokeFixture: idA idle (used 10 days before the clock), idB used one
// hour before the clock, idRoot is the minter itself.
func newRevokeFixture(t *testing.T) (*Cloudflare, *fakeCF, *Ledger) {
	t.Helper()
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	f.mu.Lock()
	f.verifyID = idRoot
	f.live = append(f.live,
		cfTokenMeta{ID: idA, Name: "old-a", Status: "active", LastUsedOn: clock.Add(-240 * time.Hour).Format(time.RFC3339)},
		cfTokenMeta{ID: idB, Name: "busy-b", Status: "active", LastUsedOn: clock.Add(-time.Hour).Format(time.RFC3339)},
		cfTokenMeta{ID: idRoot, Name: "Create Additional Tokens", Status: "active"})
	f.mu.Unlock()
	return c, f, l
}

func TestRevokeByIDRevokesIdleNamedToken(t *testing.T) {
	c, f, _ := newRevokeFixture(t)
	if err := c.RevokeByID(context.Background(), idA, "old-a"); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != idA {
		t.Fatalf("deleted = %v, want [%s]", f.deleted, idA)
	}
}

func TestRevokeByIDGuards(t *testing.T) {
	cases := []struct {
		name, id, tokName, want string
		setup                   func(f *fakeCF, l *Ledger, t *testing.T)
	}{
		{name: "bad id", id: "ABC", tokName: "x", want: "invalid token id"},
		{name: "empty name", id: idA, tokName: "", want: "exact name"},
		{name: "name mismatch", id: idA, tokName: "old-b", want: "not \"old-b\""},
		{name: "minter", id: idRoot, tokName: "Create Additional Tokens", want: "root credential's own token"},
		{name: "recently used", id: idB, tokName: "busy-b", want: "something still holds it"},
		{name: "unknown id", id: strings.Repeat("d", 32), tokName: "x", want: "not found"},
		{name: "verify fails", id: idA, tokName: "old-a", want: "could not identify",
			setup: func(f *fakeCF, _ *Ledger, _ *testing.T) { f.verifyID = "" }},
		{name: "ledgered not retired", id: idA, tokName: "old-a", want: "wicket retire",
			setup: func(_ *fakeCF, l *Ledger, t *testing.T) {
				rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", Consumer: "gh:o/r", ID: idA, Name: "old-a",
					IssuedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}, nil)
			}},
		{name: "bad last_used", id: idA, tokName: "old-a", want: "unreadable last_used_on",
			setup: func(f *fakeCF, _ *Ledger, _ *testing.T) { f.live[0].LastUsedOn = "yesterday" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, f, l := newRevokeFixture(t)
			if tc.setup != nil {
				f.mu.Lock()
				tc.setup(f, l, t)
				f.mu.Unlock()
			}
			err := c.RevokeByID(context.Background(), tc.id, tc.tokName)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
			if len(f.deleted) != 0 {
				t.Fatalf("a refused revoke deleted %v", f.deleted)
			}
		})
	}
}

func TestRevokeByIDNeverUsedIsAllowed(t *testing.T) {
	c, f, _ := newRevokeFixture(t)
	f.mu.Lock()
	f.live[0].LastUsedOn = ""
	f.mu.Unlock()
	if err := c.RevokeByID(context.Background(), idA, "old-a"); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 {
		t.Fatalf("deleted = %v", f.deleted)
	}
}
