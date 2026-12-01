package provider

// Tests for long-lived Cloudflare tokens: opt-in only, capped at 90 days,
// ledgered per consumer, and only revoked after an explicit retire. The incident these pin:
// 38 year-long wicket tokens filled the ~50-token cap because every get after
// a daemon restart minted a new one and nothing revoked the old (Cortex
// ext:reference_cf_api_token_cap_exhaustion, 2026-12-01).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCF is a stub of the Cloudflare token API: it mints tokens with ids
// "id-1", "id-2", ..., lists the live set, and records deletes.
type fakeCF struct {
	mu       sync.Mutex
	next     int
	live     []cfTokenMeta
	mints    int
	deleted  []string
	failMint bool
	noID     bool
	// partial makes the list report more tokens than it returns.
	partial bool
	// lists counts list (GET) requests.
	lists int
	// onList, when set, runs after the list response is built, i.e. inside
	// a groom's list-then-read-ledger window.
	onList func()
	// verifyID is what /user/tokens/verify reports as the root token's id
	// ("" makes verify fail).
	verifyID string
	// failList makes the list return 500; ignoreDelete accepts a delete
	// without removing the token.
	failList, ignoreDelete bool
}

func (f *fakeCF) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/user/tokens", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodGet && f.failList {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodGet {
			total := len(f.live)
			if f.partial {
				total += 100
			}
			b, _ := json.Marshal(map[string]any{"success": true, "result": f.live,
				"result_info": map[string]any{"total_count": total}})
			f.lists++
			if f.onList != nil {
				f.onList()
			}
			w.Write(b)
			return
		}
		f.mints++
		if f.failMint {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"success":false}`)
			return
		}
		var body struct {
			Name      string `json:"name"`
			ExpiresOn string `json:"expires_on"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		f.next++
		id := fmt.Sprintf("id-%d", f.next)
		f.live = append(f.live, cfTokenMeta{ID: id, Name: body.Name, Status: "active", ExpiresOn: body.ExpiresOn})
		if f.noID {
			id = ""
		}
		fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"value":"secret-%d"}}`, id, f.next)
	})
	mux.HandleFunc("/user/tokens/verify", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.verifyID == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"success":false}`)
			return
		}
		fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"status":"active"}}`, f.verifyID)
	})
	mux.HandleFunc("/user/tokens/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/user/tokens/")
		if f.ignoreDelete {
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		f.deleted = append(f.deleted, id)
		kept := f.live[:0]
		for _, t := range f.live {
			if t.ID != id {
				kept = append(kept, t)
			}
		}
		f.live = kept
		fmt.Fprint(w, `{"success":true}`)
	})
	return mux
}

// newLongLived builds a provider with one scope and the given TTL against a
// fakeCF, with a ledger in a temp dir and a controllable clock.
func newLongLived(t *testing.T, ttl time.Duration) (*Cloudflare, *fakeCF, *Ledger, *time.Time) {
	t.Helper()
	f := &fakeCF{}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	c := NewCloudflare("cf-ci", "meta-token", ttl, CloudflareConfig{Scopes: map[string]CloudflareScope{
		"deploy": {Permissions: []string{"p"}, AccountIDs: []string{"a"}},
	}})
	c.client = srv.Client()
	c.apiBase = srv.URL
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	l := NewLedger(filepath.Join(t.TempDir(), "ledger.json"))
	c.SetLedger(l)
	return c, f, l, &clock
}

func longOpt() map[string]any { return longFor("gh:o/r") }

func longFor(consumer string) map[string]any {
	return map[string]any{OptLongLived: true, OptConsumer: consumer}
}

// rec writes a ledger entry directly, optionally already retired.
func rec(t *testing.T, l *Ledger, e LedgerEntry, revokeAfter *time.Time) {
	t.Helper()
	e.RevokeAfter = revokeAfter
	if err := l.Record(e); err != nil {
		t.Fatal(err)
	}
}

func TestLongLivedRequiresConsumer(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	for _, opts := range []map[string]any{
		{OptLongLived: true},
		{OptLongLived: true, OptConsumer: ""},
		{OptLongLived: true, OptConsumer: "has space"},
		{OptLongLived: true, OptConsumer: "-leading-dash"},
		{OptLongLived: true, OptConsumer: 7},
	} {
		if _, err := c.GetToken(context.Background(), "deploy", opts); err == nil || !strings.Contains(err.Error(), "--consumer") {
			t.Errorf("opts %v: err = %v, want a refusal naming --consumer", opts, err)
		}
	}
	if f.mints != 0 {
		t.Fatalf("mints = %d, want 0", f.mints)
	}
}

func TestConfiguredTTLAboveMaxIsClamped(t *testing.T) {
	c := NewCloudflare("cf", "m", 8760*time.Hour, CloudflareConfig{})
	if c.TTL() != cfMaxTTL {
		t.Fatalf("TTL = %s, want clamp to %s: no wicket token may live a year", c.TTL(), cfMaxTTL)
	}
}

func TestLongLivedScopeRefusesPlainGet(t *testing.T) {
	c, f, _, _ := newLongLived(t, 8760*time.Hour)
	_, err := c.GetToken(context.Background(), "deploy", nil)
	if err == nil || !strings.Contains(err.Error(), "--long-lived") {
		t.Fatalf("plain get on a long-TTL scope: err = %v, want a refusal naming --long-lived", err)
	}
	if f.mints != 0 {
		t.Fatalf("mints = %d, want 0: a refused get must not mint", f.mints)
	}
}

func TestLongLivedScopeAllowsShortTTLWithoutFlag(t *testing.T) {
	c, f, l, _ := newLongLived(t, 2160*time.Hour)
	tok, err := c.GetToken(context.Background(), "deploy", map[string]any{"ttl": "15m"})
	if err != nil {
		t.Fatalf("short ttl on long scope: %v", err)
	}
	if tok.Type != "short-lived" || f.mints != 1 {
		t.Fatalf("type=%s mints=%d, want short-lived and one mint", tok.Type, f.mints)
	}
	if es, _ := l.Entries(""); len(es) != 0 {
		t.Fatalf("ledger = %v, want empty: short tokens are not ledgered", es)
	}
}

func TestLongLivedRefusedWithoutLedger(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	c.SetLedger(nil)
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err == nil {
		t.Fatal("want refusal without a ledger")
	}
	if f.mints != 0 {
		t.Fatalf("mints = %d, want 0", f.mints)
	}
}

func TestLongLivedRefusedWhenLedgerUnreadable(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, nil, 0600)
	c.SetLedger(NewLedger(filepath.Join(blocker, "ledger.json")))
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err == nil {
		t.Fatal("want refusal when the ledger path cannot be read")
	}
	if f.mints != 0 {
		t.Fatalf("mints = %d, want 0", f.mints)
	}
}

func TestLongLivedRefusedWhenLedgerCorrupt(t *testing.T) {
	c, f, l, _ := newLongLived(t, 2160*time.Hour)
	if err := os.WriteFile(l.Path(), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err == nil {
		t.Fatal("want refusal with a corrupt ledger")
	}
	if f.mints != 0 {
		t.Fatalf("mints = %d, want 0", f.mints)
	}
}

// Review D1: a mint must never schedule any other token for revocation. One
// scope feeds several consumers, and a mint whose value is never pushed must
// not kill the token production uses.
func TestLongLivedMintIsLedgeredAndRevokesNothing(t *testing.T) {
	c, f, l, clock := newLongLived(t, 8760*time.Hour)

	tok1, err := c.GetToken(context.Background(), "deploy", longFor("gh:o/site"))
	if err != nil {
		t.Fatalf("first long-lived mint: %v", err)
	}
	if tok1.Type != "long-lived" {
		t.Errorf("type = %q, want long-lived", tok1.Type)
	}
	if got := tok1.ExpiresAt.Sub(*clock); got != cfMaxTTL {
		t.Errorf("lifetime = %s, want %s (clamped)", got, cfMaxTTL)
	}

	*clock = clock.Add(time.Hour)
	if _, err := c.GetToken(context.Background(), "deploy", longFor("gh:o/site")); err != nil {
		t.Fatalf("second long-lived mint: %v", err)
	}
	if _, err := c.GetToken(context.Background(), "deploy", longFor("gh:o/pos")); err != nil {
		t.Fatalf("third long-lived mint: %v", err)
	}

	es, err := l.Entries("cf-ci")
	if err != nil || len(es) != 3 {
		t.Fatalf("ledger entries = %v (err %v), want 3", es, err)
	}
	for _, e := range es {
		if e.RevokeAfter != nil {
			t.Errorf("entry %+v marked for revocation at mint time; minting must revoke nothing", e)
		}
	}
	if es[0].Consumer != "gh:o/site" || es[2].Consumer != "gh:o/pos" || !strings.HasPrefix(es[1].Name, "wicket-cf-ci-deploy-") {
		t.Errorf("entries = %+v, want consumers recorded", es)
	}
	b, _ := os.ReadFile(l.Path())
	if strings.Contains(string(b), "secret-") {
		t.Fatal("ledger contains a token value; it must hold ids and names only")
	}
	if fi, _ := os.Stat(l.Path()); fi.Mode().Perm() != 0600 {
		t.Errorf("ledger mode = %v, want 0600", fi.Mode().Perm())
	}

	// However long we wait, grooming alone never revokes an unretired token.
	*clock = clock.Add(60 * 24 * time.Hour)
	if n, err := c.Groom(context.Background()); err != nil || n != 0 || len(f.deleted) != 0 {
		t.Fatalf("groom: n=%d err=%v deleted=%v, want nothing revoked without a retire", n, err, f.deleted)
	}
}

func TestRetireRevokesOnlyOlderTokensOfThatConsumer(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	c.GetToken(context.Background(), "deploy", longFor("gh:o/site")) // id-1
	*clock = clock.Add(time.Minute)
	c.GetToken(context.Background(), "deploy", longFor("gh:o/pos")) // id-2
	*clock = clock.Add(time.Minute)
	c.GetToken(context.Background(), "deploy", longFor("gh:o/site")) // id-3

	// Foreign tokens that must always survive: a valid wicket token not in
	// the ledger (another host's, or minted before the ledger existed), a
	// human-named token, and the root minter.
	f.mu.Lock()
	far := clock.Add(300 * 24 * time.Hour).Format(time.RFC3339)
	f.live = append(f.live,
		cfTokenMeta{ID: "other-host", Name: "wicket-cf-ci-deploy-1700000000", Status: "active", ExpiresOn: far},
		cfTokenMeta{ID: "human", Name: "cortex-backup-ci", Status: "active"},
		cfTokenMeta{ID: "minter", Name: "token-creator", Status: "active"},
	)
	f.mu.Unlock()

	got, err := c.Retire(context.Background(), "deploy", "gh:o/site")
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if len(got) != 1 || got[0].ID != "id-1" || !got[0].Revoked {
		t.Fatalf("retired = %+v, want id-1 revoked", got)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "id-1" {
		t.Fatalf("deleted = %v, want [id-1] only", f.deleted)
	}
	es, _ := l.Entries("")
	if len(es) != 2 || es[0].ID != "id-2" || es[1].ID != "id-3" {
		t.Fatalf("ledger after retire = %+v, want id-2 (other consumer) and id-3 (newest)", es)
	}

	// Retiring again, or a consumer with one token, revokes nothing.
	for _, cons := range []string{"gh:o/site", "gh:o/pos", "gh:o/unknown"} {
		if got, err := c.Retire(context.Background(), "deploy", cons); err != nil || len(got) != 0 {
			t.Fatalf("retire %s: %+v, %v; want nothing", cons, got, err)
		}
	}
	if len(f.deleted) != 1 {
		t.Fatalf("deleted = %v, want still only id-1", f.deleted)
	}
}

func TestRetireValidates(t *testing.T) {
	c, _, _, _ := newLongLived(t, 2160*time.Hour)
	if _, err := c.Retire(context.Background(), "nope", "gh:o/r"); err == nil {
		t.Error("want error for unknown scope")
	}
	if _, err := c.Retire(context.Background(), "deploy", "bad consumer"); err == nil {
		t.Error("want error for invalid consumer")
	}
}

func TestGroomDropsRetiredEntryAlreadyGone(t *testing.T) {
	c, _, l, clock := newLongLived(t, 2160*time.Hour)
	past := clock.Add(-time.Hour)
	rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", ID: "id-a", Name: "wicket-cf-ci-deploy-1", IssuedAt: past}, &past)
	// Not live and list complete: dropped (already gone).
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 0 {
		t.Fatalf("ledger = %+v, want the gone entry dropped", es)
	}
}

func TestGroomNeverRevokesLedgerIDWhoseLiveNameDiffers(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	past := clock.Add(-time.Hour)
	// A retired ledger entry whose id now belongs to a token that is not the
	// one wicket minted (renamed, or a forged ledger): never delete it.
	rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", ID: "minter", Name: "wicket-cf-ci-deploy-1", IssuedAt: past.Add(-time.Hour)}, &past)
	rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", ID: "x", Name: "wicket-cf-ci-deploy-2", IssuedAt: past}, nil)
	f.live = []cfTokenMeta{{ID: "minter", Name: "token-creator", Status: "active"}}

	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted = %v, want none", f.deleted)
	}
	// "x" is not live and the list was complete, so it is dropped from the
	// ledger; "minter" stays recorded (not revoked, not forgotten).
	es, _ := l.Entries("")
	if len(es) != 1 || es[0].ID != "minter" {
		t.Fatalf("ledger = %+v, want only the mismatched entry kept", es)
	}
}

func TestGroomKeepsLedgerEntriesWhenListIncomplete(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", ID: "unseen", Name: "wicket-cf-ci-deploy-1", IssuedAt: clock.Add(-48 * time.Hour)}, nil)
	f.partial = true
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 1 {
		t.Fatalf("ledger = %+v, want entry kept when the token list was partial", es)
	}
}

func TestGroomOnlyTouchesItsOwnProvidersLedgerEntries(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	name := "wicket-other-deploy-1"
	past := clock.Add(-time.Hour)
	rec(t, l, LedgerEntry{Provider: "other", Scope: "deploy", ID: "o1", Name: name, IssuedAt: clock.Add(-48 * time.Hour)}, &past)
	rec(t, l, LedgerEntry{Provider: "other", Scope: "deploy", ID: "o2", Name: "wicket-other-deploy-2", IssuedAt: clock.Add(-47 * time.Hour)}, nil)
	f.live = []cfTokenMeta{{ID: "o1", Name: name, Status: "active", ExpiresOn: clock.Add(time.Hour * 1000).Format(time.RFC3339)}}
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted = %v, want none: provider cf-ci must leave provider other's tokens to it", f.deleted)
	}
}

func TestLongLivedMintRevokedWhenLedgerWriteFails(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	// A ledger in a read-only directory: reads see "not found" (so Check
	// passes) but every write fails.
	ro := t.TempDir()
	if err := os.Chmod(ro, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0700) })
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	c.SetLedger(NewLedger(filepath.Join(ro, "ledger.json")))

	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err == nil {
		t.Fatal("want an error when the ledger cannot record the token")
	}
	if f.mints != 1 || len(f.deleted) != 1 || f.deleted[0] != "id-1" {
		t.Fatalf("mints=%d deleted=%v, want the unrecorded token revoked", f.mints, f.deleted)
	}
}

// Review D2: a mint with no id must not be handed out and must leave the
// ledger exactly as it was (no "" entry, the earlier token untouched).
func TestLongLivedMintWithoutIDIsNotHandedOut(t *testing.T) {
	c, f, l, _ := newLongLived(t, 2160*time.Hour)
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err != nil {
		t.Fatal(err)
	}
	f.noID = true
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err == nil {
		t.Fatal("want an error when Cloudflare returns no token id")
	}
	es, _ := l.Entries("")
	if len(es) != 1 || es[0].ID != "id-1" || es[0].RevokeAfter != nil {
		t.Fatalf("ledger = %+v, want only id-1, not retired", es)
	}
}

// Review D3: concurrent long-lived mints are serialized and each recorded.
func TestConcurrentLongLivedMintsAreAllRecorded(t *testing.T) {
	c, _, l, _ := newLongLived(t, 2160*time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	es, _ := l.Entries("")
	if len(es) != 8 {
		t.Fatalf("ledger has %d entries, want 8", len(es))
	}
	for _, e := range es {
		if e.RevokeAfter != nil {
			t.Fatalf("entry %+v retired by a concurrent mint", e)
		}
	}
}

func TestShortTokensAreNotLedgered(t *testing.T) {
	c, _, l, _ := newLongLived(t, 15*time.Minute)
	if _, err := c.GetToken(context.Background(), "deploy", nil); err != nil {
		t.Fatal(err)
	}
	// The long-lived flag on a short scope is harmless and still not ledgered.
	if _, err := c.GetToken(context.Background(), "deploy", longOpt()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 0 {
		t.Fatalf("ledger = %+v, want empty", es)
	}
}

func TestListTokensMarksLedgeredAndMintsNothing(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	c.GetToken(context.Background(), "deploy", longFor("gh:o/site")) // id-1
	f.mu.Lock()
	f.live = append(f.live, cfTokenMeta{ID: "minter", Name: "token-creator", Status: "active"})
	mintsBefore := f.mints
	f.mu.Unlock()

	list, complete, err := c.ListTokens(context.Background())
	if err != nil || !complete || len(list) != 2 {
		t.Fatalf("list = %+v complete=%v err=%v", list, complete, err)
	}
	if !list[0].Ledgered || list[0].Consumer != "gh:o/site" || list[1].Ledgered {
		t.Fatalf("ledger marks wrong: %+v", list)
	}
	if f.mints != mintsBefore || len(f.deleted) != 0 {
		t.Fatalf("listing minted or deleted: mints %d->%d deleted %v", mintsBefore, f.mints, f.deleted)
	}
}

// ListTokens passes Cloudflare's issued/modified/last-used timestamps through
// so idle tokens can be found before a cleanup; a never-used token keeps an
// empty LastUsedOn.
func TestListTokensPassesTimestamps(t *testing.T) {
	c, f, _, _ := newLongLived(t, 2160*time.Hour)
	f.mu.Lock()
	f.live = append(f.live,
		cfTokenMeta{ID: "used", Name: "a", Status: "active", IssuedOn: "2026-01-01T00:00:00Z",
			ModifiedOn: "2026-01-02T00:00:00Z", LastUsedOn: "2026-11-30T12:00:00Z"},
		cfTokenMeta{ID: "idle", Name: "b", Status: "active", IssuedOn: "2026-02-01T00:00:00Z"})
	f.mu.Unlock()
	list, _, err := c.ListTokens(context.Background())
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if list[0].LastUsedOn != "2026-11-30T12:00:00Z" || list[0].IssuedOn != "2026-01-01T00:00:00Z" ||
		list[0].ModifiedOn != "2026-01-02T00:00:00Z" {
		t.Fatalf("timestamps not passed through: %+v", list[0])
	}
	if list[1].LastUsedOn != "" || list[1].IssuedOn != "2026-02-01T00:00:00Z" {
		t.Fatalf("never-used token wrong: %+v", list[1])
	}
}

// A long-lived mint recorded after a groom took its token list (so the new
// token is absent from that list) must not be dropped from the ledger as
// "already gone": the pushed token would become untracked and a later retire
// would keep the wrong one (post-merge review of wicket#36, defect 1).
func TestGroomKeepsEntryRecordedDuringSweep(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	f.onList = func() {
		rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", Consumer: "gh:o/r",
			ID: "racing", Name: "wicket-cf-ci-deploy-2", IssuedAt: *clock}, nil)
	}
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 1 || es[0].ID != "racing" {
		t.Fatalf("ledger = %+v, want the entry recorded mid-sweep kept", es)
	}
	// Once it is older than the grace period and still absent from a
	// complete list, it really is gone and is dropped.
	f.onList = nil
	*clock = clock.Add(groomGracePeriod + time.Second)
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 0 {
		t.Fatalf("ledger = %+v, want the stale absent entry dropped", es)
	}
}

// Groom is serialized with long-lived mints and retires: while one holds the
// long-lived lock, Groom skips rather than listing tokens. The lock lives on
// the shared ledger, so a reloaded instance with the same name honours it too.
func TestGroomSkipsWhileLongLivedLockHeld(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	ll := c.llLock(l)
	ll.Lock()
	// A second instance of the same provider (as after a config reload).
	c2 := NewCloudflare("cf-ci", "meta-token", 2160*time.Hour, c.config)
	c2.client, c2.apiBase, c2.now = c.client, c.apiBase, func() time.Time { return *clock }
	c2.SetLedger(l)
	for _, p := range []*Cloudflare{c, c2} {
		if n, err := p.Groom(context.Background()); n != 0 || err != nil {
			t.Fatalf("groom while locked: n=%d err=%v, want a skip", n, err)
		}
	}
	f.mu.Lock()
	lists := f.lists
	f.mu.Unlock()
	if lists != 0 {
		t.Fatalf("groom listed %d times while the long-lived lock was held, want 0", lists)
	}
	ll.Unlock()
	if _, err := c2.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	lists = f.lists
	f.mu.Unlock()
	if lists != 1 {
		t.Fatalf("lists = %d after unlock, want 1", lists)
	}
}

// The grace period also counts from when an entry was recorded, not only
// from IssuedAt (taken before the mint and its possible retry).
func TestGroomKeepsEntryRecordedRecentlyButIssuedEarlier(t *testing.T) {
	c, _, l, clock := newLongLived(t, 2160*time.Hour)
	rec(t, l, LedgerEntry{Provider: "cf-ci", Scope: "deploy", Consumer: "gh:o/r", ID: "slow",
		Name: "wicket-cf-ci-deploy-3", IssuedAt: clock.Add(-2 * time.Minute), RecordedAt: *clock}, nil)
	if _, err := c.Groom(context.Background()); err != nil {
		t.Fatal(err)
	}
	if es, _ := l.Entries(""); len(es) != 1 {
		t.Fatalf("ledger = %+v, want the just-recorded entry kept", es)
	}
}

// If the ledger cannot be read back after the groom, Retire must not claim
// the tokens were revoked (post-merge review of wicket#36, defect 3).
func TestRetireReportsNotRevokedWhenLedgerUnreadable(t *testing.T) {
	c, f, l, clock := newLongLived(t, 2160*time.Hour)
	c.GetToken(context.Background(), "deploy", longOpt()) // id-1
	*clock = clock.Add(time.Minute)
	c.GetToken(context.Background(), "deploy", longOpt()) // id-2
	f.onList = func() {
		if err := os.WriteFile(l.Path(), []byte("{corrupt"), 0600); err != nil {
			t.Error(err)
		}
	}
	got, err := c.Retire(context.Background(), "deploy", "gh:o/r")
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if len(got) != 1 || got[0].ID != "id-1" || got[0].Revoked {
		t.Fatalf("retired = %+v, want id-1 reported not revoked", got)
	}
}
