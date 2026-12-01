package daemon

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/1507-systems/wicket/internal/protocol"
	"github.com/1507-systems/wicket/internal/provider"
)

// groomingProvider is a fakeProvider that also implements groomer.
type groomingProvider struct {
	fakeProvider
	gmu    sync.Mutex
	grooms int
}

func (g *groomingProvider) Groom(ctx context.Context) (int, error) {
	g.gmu.Lock()
	defer g.gmu.Unlock()
	g.grooms++
	return 1, nil
}

func (g *groomingProvider) groomCount() int {
	g.gmu.Lock()
	defer g.gmu.Unlock()
	return g.grooms
}

func TestGroomAllGroomsGroomersAndSkipsWhenLocked(t *testing.T) {
	d := newTestDaemon(t)
	g := &groomingProvider{}
	d.providers["fake"] = g
	d.providers["plain"] = &fakeProvider{ttl: time.Hour}

	if n := d.GroomAll(); n != 1 || g.groomCount() != 1 {
		t.Fatalf("GroomAll = %d, grooms = %d; want 1 and 1", n, g.groomCount())
	}
	d.locked.Store(true)
	if n := d.GroomAll(); n != 0 || g.groomCount() != 1 {
		t.Fatalf("locked GroomAll = %d, grooms = %d; want no grooming while locked", n, g.groomCount())
	}
}

func TestGroomLoopRunsPeriodically(t *testing.T) {
	d := newTestDaemon(t)
	g := &groomingProvider{}
	d.providers["fake"] = g
	d.groomEvery = 20 * time.Millisecond
	d.markReady(nil)
	done := make(chan struct{})
	go func() { d.groomLoop(); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for g.groomCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	d.cancel()
	<-done
	if g.groomCount() < 2 {
		t.Fatalf("grooms = %d, want at least 2 periodic runs", g.groomCount())
	}
}

func TestDaemonLedgerLivesNextToAuditLog(t *testing.T) {
	d := newTestDaemon(t)
	want := filepath.Join(filepath.Dir(d.cfg.AuditLog), LedgerFileName)
	if d.ledger == nil || d.ledger.Path() != want {
		t.Fatalf("ledger path = %v, want %s", d.ledger, want)
	}
}

// A long-lived request carries options, so the daemon must never cache it:
// a cached long-lived value would be handed to every later plain get.
func TestLongLivedOptionBypassesCache(t *testing.T) {
	d := newTestDaemon(t)
	fp := &fakeProvider{ttl: 48 * time.Hour}
	d.providers["fake"] = fp
	callHandleGetOpts(t, d, "fake", "s", map[string]any{provider.OptLongLived: true, provider.OptConsumer: "gh:o/r"})
	if d.cache.get("fake", "s", time.Now()) != nil {
		t.Fatal("a long-lived token was cached")
	}
}

// retiringProvider is a fakeProvider that also implements retirer.
type retiringProvider struct {
	fakeProvider
	gotScope, gotConsumer string
}

func (r *retiringProvider) Retire(ctx context.Context, scope, consumer string) ([]provider.RetiredToken, error) {
	r.gotScope, r.gotConsumer = scope, consumer
	return []provider.RetiredToken{{ID: "id-1", Name: "wicket-x-s-1", Revoked: true}}, nil
}

func callHandleRetire(t *testing.T, d *Daemon, providerName, scope, consumer string) map[string]any {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		opts := map[string]any{}
		if consumer != "" {
			opts[protocol.RetireRequestConsumer] = consumer
		}
		d.handleRetire(server, &protocol.Request{Action: "retire", Provider: providerName, Scope: scope, Options: opts}, testPeer())
	}()
	var raw map[string]any
	if err := json.NewDecoder(client).Decode(&raw); err != nil {
		t.Fatalf("decode retire response: %v", err)
	}
	return raw
}

func TestHandleRetire(t *testing.T) {
	d := newTestDaemon(t)
	r := &retiringProvider{}
	d.providers["cf"] = r
	d.providers["plain"] = &fakeProvider{ttl: time.Hour}

	raw := callHandleRetire(t, d, "cf", "deploy", "gh:o/r")
	if raw["error"] != nil || r.gotScope != "deploy" || r.gotConsumer != "gh:o/r" {
		t.Fatalf("retire: %v (scope %q consumer %q)", raw, r.gotScope, r.gotConsumer)
	}
	if ret, _ := raw["retired"].([]any); len(ret) != 1 {
		t.Fatalf("retired = %v, want one", raw["retired"])
	}
	// The audit entry names the consumer and the retired token ids (ids
	// only, never values).
	if es, err := d.auditor.ReadLast(1); err != nil || len(es) != 1 || es[0].Action != "retire" ||
		es[0].Consumer != "gh:o/r" || len(es[0].TokenIDs) != 1 || es[0].TokenIDs[0] != "id-1" {
		t.Fatalf("retire audit = %+v (err %v), want consumer gh:o/r and token_ids [id-1]", es, err)
	}
	// A malformed caller-supplied consumer is not written to the audit log.
	callHandleRetire(t, d, "plain", "s", "bad consumer\nforged")
	if es, _ := d.auditor.ReadLast(1); len(es) != 1 || es[0].Success || es[0].Consumer != "" {
		t.Fatalf("failed retire audit = %+v, want no consumer recorded", es)
	}
	if raw := callHandleRetire(t, d, "cf", "deploy", ""); raw["code"] != protocol.ErrInvalidRequest {
		t.Errorf("missing consumer: %v, want INVALID_REQUEST", raw)
	}
	if raw := callHandleRetire(t, d, "plain", "s", "gh:o/r"); raw["code"] != protocol.ErrInvalidRequest {
		t.Errorf("non-retirer: %v, want INVALID_REQUEST", raw)
	}
	if raw := callHandleRetire(t, d, "nope", "s", "gh:o/r"); raw["code"] != protocol.ErrProviderNotFound {
		t.Errorf("unknown provider: %v, want PROVIDER_NOT_FOUND", raw)
	}
	d.locked.Store(true)
	if raw := callHandleRetire(t, d, "cf", "deploy", "gh:o/r"); raw["code"] != protocol.ErrLocked {
		t.Errorf("locked: %v, want LOCKED", raw)
	}
}

type listingProvider struct{ fakeProvider }

func (l *listingProvider) ListTokens(ctx context.Context) ([]provider.TokenInfo, bool, error) {
	return []provider.TokenInfo{{ID: "a", Name: "wicket-x", Status: "active",
		IssuedOn: "2026-01-01T00:00:00Z", LastUsedOn: "2026-11-30T00:00:00Z"}}, true, nil
}

func TestHandleTokens(t *testing.T) {
	d := newTestDaemon(t)
	d.providers["cf"] = &listingProvider{}
	d.providers["plain"] = &fakeProvider{ttl: time.Hour}
	call := func(name string) map[string]any {
		server, client := net.Pipe()
		defer client.Close()
		go func() {
			defer server.Close()
			d.handleTokens(server, &protocol.Request{Action: "tokens", Provider: name}, testPeer())
		}()
		var raw map[string]any
		if err := json.NewDecoder(client).Decode(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if raw := call("cf"); raw["complete"] != true || len(raw["tokens"].([]any)) != 1 {
		t.Fatalf("tokens: %v", raw)
	} else if tok := raw["tokens"].([]any)[0].(map[string]any); tok["last_used_on"] != "2026-11-30T00:00:00Z" ||
		tok["issued_on"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("timestamps not passed through: %v", tok)
	}
	if raw := call("plain"); raw["code"] != protocol.ErrInvalidRequest {
		t.Fatalf("non-lister: %v", raw)
	}
	d.locked.Store(true)
	if raw := call("cf"); raw["code"] != protocol.ErrLocked {
		t.Fatalf("locked: %v", raw)
	}
}
