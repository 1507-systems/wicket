package daemon

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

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
	callHandleGetOpts(t, d, "fake", "s", map[string]any{provider.OptLongLived: true})
	if d.cache.get("fake", "s", time.Now()) != nil {
		t.Fatal("a long-lived token was cached")
	}
}
