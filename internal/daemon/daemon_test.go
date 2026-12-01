package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1507-systems/wicket/internal/config"
	"github.com/1507-systems/wicket/internal/protocol"
	"github.com/1507-systems/wicket/internal/provider"
)

// fakeProvider is a TokenProvider that mints deterministic tokens and counts
// how many times GetToken was called, so tests can observe cache hits.
type fakeProvider struct {
	mu    sync.Mutex
	calls int
	ttl   time.Duration
}

func (f *fakeProvider) Name() string     { return "fake" }
func (f *fakeProvider) Type() string     { return "fake" }
func (f *fakeProvider) Scopes() []string { return []string{"s"} }
func (f *fakeProvider) Healthy() bool    { return true }
func (f *fakeProvider) Close() error     { return nil }

func (f *fakeProvider) GetToken(ctx context.Context, scope string, opts map[string]any) (*provider.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	exp := time.Now().Add(f.ttl)
	return &provider.Token{
		Value:     fmt.Sprintf("tok-%d", f.calls),
		ExpiresAt: &exp,
		Provider:  "fake",
		Scope:     scope,
		Type:      "short-lived",
	}, nil
}

func (f *fakeProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// newTestDaemon builds a daemon with no configured providers (so unlock's
// LoadProviders never shells out to coffer) and throwaway state paths.
func newTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		SocketPath: filepath.Join(dir, "wicket.sock"),
		CofferPath: dir,
		AuditLog:   filepath.Join(dir, "audit.log"),
		PIDFile:    filepath.Join(dir, "wicket.pid"),
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	t.Cleanup(func() { d.auditor.Close() })
	return d
}

func testPeer() *PeerInfo {
	return &PeerInfo{UID: uint32(os.Getuid()), PID: int32(os.Getpid())}
}

// callHandleGet invokes handleGet over an in-memory pipe and decodes the
// single JSON response the daemon writes.
func callHandleGet(t *testing.T, d *Daemon, providerName, scope string) map[string]any {
	t.Helper()
	return callHandleGetOpts(t, d, providerName, scope, nil)
}

// callHandleGetOpts is callHandleGet with provider-specific request options.
func callHandleGetOpts(t *testing.T, d *Daemon, providerName, scope string, opts map[string]any) map[string]any {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		d.handleGet(server, &protocol.Request{Action: "get", Provider: providerName, Scope: scope, Options: opts}, testPeer())
	}()

	var raw map[string]any
	if err := json.NewDecoder(client).Decode(&raw); err != nil {
		t.Fatalf("failed to decode handleGet response: %v", err)
	}
	return raw
}

// callHandleUnlock invokes handleUnlock over an in-memory pipe.
func callHandleUnlock(t *testing.T, d *Daemon) map[string]any {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		d.handleUnlock(server)
	}()

	var raw map[string]any
	if err := json.NewDecoder(client).Decode(&raw); err != nil {
		t.Fatalf("failed to decode handleUnlock response: %v", err)
	}
	return raw
}

// callHandleReload invokes handleReload over an in-memory pipe.
func callHandleReload(t *testing.T, d *Daemon) map[string]any {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()

	go func() {
		defer server.Close()
		d.handleReload(server)
	}()

	var raw map[string]any
	if err := json.NewDecoder(client).Decode(&raw); err != nil {
		t.Fatalf("failed to decode handleReload response: %v", err)
	}
	return raw
}

// installFakeCoffer puts a fake `coffer` executable on PATH for the
// remainder of the test (t.Setenv auto-restores it). The fake stores each
// vault value as a flat file, named by replacing "/" with "_", inside
// whatever directory the caller (coffer.Reader) sets as the command's
// working directory -- i.e. the real CofferPath. This lets tests drive the
// actual production code path (coffer.Reader shelling out to a binary named
// "coffer") without a real SOPS+age vault, so Reload's coffer round-trip is
// exercised for real rather than mocked at the Go level.
func installFakeCoffer(t *testing.T, binDir string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"set -e\n" +
		"case \"$1\" in\n" +
		"  get)\n" +
		"    if [ -n \"$FAKE_COFFER_SLEEP\" ]; then sleep \"$FAKE_COFFER_SLEEP\"; fi\n" +
		"    key=$(printf '%s' \"$2\" | tr '/' '_')\n" +
		"    if [ ! -f \"$key\" ]; then\n" +
		"      echo \"fake coffer: component ['$2'] not found\" >&2\n" + // real coffer (sops) wording, so ErrNotFound maps
		"      exit 1\n" +
		"    fi\n" +
		"    cat \"$key\"\n" +
		"    ;;\n" +
		"  set)\n" +
		"    key=$(printf '%s' \"$2\" | tr '/' '_')\n" +
		"    cat > \"$key\"\n" +
		"    ;;\n" +
		"  *)\n" +
		"    echo \"fake coffer: unsupported args: $*\" >&2\n" +
		"    exit 1\n" +
		"    ;;\n" +
		"esac\n"

	path := filepath.Join(binDir, "coffer")
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write fake coffer script: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// setFakeCofferValue seeds/rotates a value in the fake vault at vaultDir,
// simulating `coffer set <path> --stdin`.
func setFakeCofferValue(t *testing.T, vaultDir, path, value string) {
	t.Helper()
	key := strings.ReplaceAll(path, "/", "_")
	if err := os.WriteFile(filepath.Join(vaultDir, key), []byte(value), 0600); err != nil {
		t.Fatalf("failed to seed fake coffer value: %v", err)
	}
}

// newCofferBackedDaemon builds a daemon wired to a fake coffer vault at
// vaultDir with the given passthrough providers (name -> coffer path),
// suitable for tests that need a real (faked) coffer round-trip rather than
// the empty-provider-set shortcut newTestDaemon uses.
func newCofferBackedDaemon(t *testing.T, vaultDir string, passthroughProviders map[string]string) *Daemon {
	t.Helper()
	stateDir := t.TempDir()

	providers := make(map[string]config.ProviderConfig, len(passthroughProviders))
	for name, cofferPath := range passthroughProviders {
		providers[name] = config.ProviderConfig{Type: "passthrough", Credential: cofferPath}
	}

	cfg := &config.Config{
		SocketPath: filepath.Join(stateDir, "wicket.sock"),
		CofferPath: vaultDir,
		AuditLog:   filepath.Join(stateDir, "audit.log"),
		PIDFile:    filepath.Join(stateDir, "wicket.pid"),
		Providers:  providers,
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	t.Cleanup(func() { d.auditor.Close() })
	return d
}

func TestLockUnlockStateMachine(t *testing.T) {
	d := newTestDaemon(t)

	if d.locked.Load() {
		t.Fatal("daemon should start unlocked")
	}

	d.Lock()
	if !d.locked.Load() {
		t.Fatal("daemon should be locked after Lock()")
	}
	d.Lock() // idempotent

	if err := d.Unlock(); err != nil {
		t.Fatalf("Unlock() error: %v", err)
	}
	if d.locked.Load() {
		t.Fatal("daemon should be unlocked after Unlock()")
	}
	if err := d.Unlock(); err != nil { // idempotent
		t.Fatalf("Unlock() on unlocked daemon error: %v", err)
	}
}

func TestHandleUnlockResponse(t *testing.T) {
	d := newTestDaemon(t)
	d.Lock()

	resp := callHandleUnlock(t, d)
	if resp["status"] != "unlocked" {
		t.Errorf("status = %v, want unlocked", resp["status"])
	}
	if d.locked.Load() {
		t.Error("daemon should be unlocked after handleUnlock")
	}
}

func TestHandleGetLockedReturnsLockedCode(t *testing.T) {
	d := newTestDaemon(t)
	d.providers["fake"] = &fakeProvider{ttl: time.Hour}
	d.Lock()

	resp := callHandleGet(t, d, "fake", "s")
	if resp["code"] != protocol.ErrLocked {
		t.Errorf("code = %v, want %s", resp["code"], protocol.ErrLocked)
	}
}

func TestHandleGetServesCachedToken(t *testing.T) {
	d := newTestDaemon(t)
	fp := &fakeProvider{ttl: time.Hour}
	d.providers["fake"] = fp

	first := callHandleGet(t, d, "fake", "s")
	second := callHandleGet(t, d, "fake", "s")

	if first["token"] != "tok-1" || second["token"] != "tok-1" {
		t.Errorf("tokens = %v, %v; want tok-1 twice (cache hit)", first["token"], second["token"])
	}
	if got := fp.callCount(); got != 1 {
		t.Errorf("provider called %d times, want 1", got)
	}
	if got := d.tokensIssued.Load(); got != 2 {
		t.Errorf("tokensIssued = %d, want 2 (cache hits still count)", got)
	}
}

func TestHandleGetRefreshesNearlyExpiredToken(t *testing.T) {
	d := newTestDaemon(t)
	// 1ns TTL: by the time the second request arrives the cached token has
	// (far) less than 30% of its TTL remaining, forcing a fresh mint.
	fp := &fakeProvider{ttl: time.Nanosecond}
	d.providers["fake"] = fp

	callHandleGet(t, d, "fake", "s")
	second := callHandleGet(t, d, "fake", "s")

	if second["token"] != "tok-2" {
		t.Errorf("second token = %v, want tok-2 (fresh mint)", second["token"])
	}
	if got := fp.callCount(); got != 2 {
		t.Errorf("provider called %d times, want 2", got)
	}
}

func TestHandleGetOptionsBypassCache(t *testing.T) {
	d := newTestDaemon(t)
	fp := &fakeProvider{ttl: time.Hour}
	d.providers["fake"] = fp

	// Prime the cache with a default-shaped token.
	callHandleGet(t, d, "fake", "s")

	// A request carrying provider-specific overrides must not be served the
	// cached default token...
	withOpts := callHandleGetOpts(t, d, "fake", "s", map[string]any{"ttl": "5m"})
	if withOpts["token"] != "tok-2" {
		t.Errorf("options request token = %v, want tok-2 (fresh mint)", withOpts["token"])
	}

	// ...and its options-shaped token must not overwrite the cached one.
	third := callHandleGet(t, d, "fake", "s")
	if third["token"] != "tok-1" {
		t.Errorf("default request token = %v, want tok-1 (cache intact)", third["token"])
	}
	if got := fp.callCount(); got != 2 {
		t.Errorf("provider called %d times, want 2", got)
	}
}

func TestLockClearsTokenCache(t *testing.T) {
	d := newTestDaemon(t)
	fp := &fakeProvider{ttl: time.Hour}
	d.providers["fake"] = fp

	callHandleGet(t, d, "fake", "s")
	d.Lock()
	if err := d.Unlock(); err != nil {
		t.Fatalf("Unlock() error: %v", err)
	}
	// Unlock rebuilt the (empty) provider registry; re-inject the fake the
	// way LoadProviders would for a configured provider.
	d.pmu.Lock()
	d.providers["fake"] = fp
	d.pmu.Unlock()

	resp := callHandleGet(t, d, "fake", "s")
	if resp["token"] != "tok-2" {
		t.Errorf("post-lock token = %v, want tok-2 (cache was cleared)", resp["token"])
	}
	if got := fp.callCount(); got != 2 {
		t.Errorf("provider called %d times, want 2", got)
	}
}

// --- Reload ---
//
// These cover the actual bug fixed tonight: `wicket unlock` on an
// already-unlocked daemon is a documented no-op (see
// TestLockUnlockStateMachine) and never re-reads coffer, so a `coffer set`
// rotating a credential wicket already has a provider for was never picked
// up without a full daemon restart. Reload is the dedicated fix: an
// operation that always re-reads coffer regardless of lock state (except
// while actually locked, see below), with no restart and no dropped socket.

func TestReloadPicksUpChangedVaultValue(t *testing.T) {
	binDir := t.TempDir()
	vaultDir := t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "tailscale/oauth-client-secret", "old-secret")

	d := newCofferBackedDaemon(t, vaultDir, map[string]string{
		"tailscale-oauth-client-secret": "tailscale/oauth-client-secret",
	})
	if err := d.LoadProviders(); err != nil {
		t.Fatalf("initial LoadProviders() error: %v", err)
	}

	before := callHandleGet(t, d, "tailscale-oauth-client-secret", "token")
	if before["token"] != "old-secret" {
		t.Fatalf("token before rotation = %v, want old-secret", before["token"])
	}

	// Simulate `coffer set tailscale/oauth-client-secret --stdin` rotating
	// the value on disk, exactly as happened tonight.
	setFakeCofferValue(t, vaultDir, "tailscale/oauth-client-secret", "new-secret")

	if err := d.Reload(); err != nil {
		t.Fatalf("Reload() error: %v", err)
	}

	after := callHandleGet(t, d, "tailscale-oauth-client-secret", "token")
	if after["token"] != "new-secret" {
		t.Errorf("token after Reload() = %v, want new-secret (stale value still served)", after["token"])
	}
}

func TestReloadLeavesUnrotatedProviderValueIntact(t *testing.T) {
	binDir := t.TempDir()
	vaultDir := t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/secret", "value-a")
	setFakeCofferValue(t, vaultDir, "b/secret", "value-b")

	d := newCofferBackedDaemon(t, vaultDir, map[string]string{
		"prov-a": "a/secret",
		"prov-b": "b/secret",
	})
	if err := d.LoadProviders(); err != nil {
		t.Fatalf("initial LoadProviders() error: %v", err)
	}

	// Rotate only prov-a's backing value.
	setFakeCofferValue(t, vaultDir, "a/secret", "value-a-rotated")

	if err := d.Reload(); err != nil {
		t.Fatalf("Reload() error: %v", err)
	}

	if got := callHandleGet(t, d, "prov-a", "token"); got["token"] != "value-a-rotated" {
		t.Errorf("prov-a token = %v, want value-a-rotated", got["token"])
	}
	if got := callHandleGet(t, d, "prov-b", "token"); got["token"] != "value-b" {
		t.Errorf("prov-b token = %v, want value-b (unrotated provider must survive reload unchanged)", got["token"])
	}
}

func TestReloadClosesSupersededProviderInstances(t *testing.T) {
	binDir := t.TempDir()
	vaultDir := t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/secret", "value-a")

	d := newCofferBackedDaemon(t, vaultDir, map[string]string{"prov-a": "a/secret"})
	if err := d.LoadProviders(); err != nil {
		t.Fatalf("initial LoadProviders() error: %v", err)
	}

	d.pmu.RLock()
	oldInstance := d.providers["prov-a"]
	d.pmu.RUnlock()

	setFakeCofferValue(t, vaultDir, "a/secret", "value-a-rotated")
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload() error: %v", err)
	}

	// The superseded instance must be Close()'d (credential zeroed, marked
	// unhealthy) so the old, now-invalid-for-rotation-purposes value doesn't
	// sit around reachable in memory via a stale reference.
	if _, err := oldInstance.GetToken(context.Background(), "token", nil); err == nil {
		t.Error("superseded provider instance should be closed by Reload and refuse to serve, want error")
	}
}

func TestReloadWhileLockedReturnsErrorWithoutUnlocking(t *testing.T) {
	d := newTestDaemon(t)
	d.providers["fake"] = &fakeProvider{ttl: time.Hour}
	d.Lock()

	err := d.Reload()
	if !errors.Is(err, ErrReloadRequiresUnlock) {
		t.Fatalf("Reload() while locked error = %v, want ErrReloadRequiresUnlock", err)
	}
	if !d.locked.Load() {
		t.Error("daemon should still be locked after a failed Reload() -- reload must not implicitly unlock")
	}
}

func TestHandleReloadWhileLockedReturnsLockedCode(t *testing.T) {
	d := newTestDaemon(t)
	d.Lock()

	resp := callHandleReload(t, d)
	if resp["code"] != protocol.ErrLocked {
		t.Errorf("code = %v, want %s", resp["code"], protocol.ErrLocked)
	}
	if !d.locked.Load() {
		t.Error("daemon should still be locked after a reload attempt while locked")
	}
}

func TestHandleReloadResponse(t *testing.T) {
	d := newTestDaemon(t)

	resp := callHandleReload(t, d)
	if resp["status"] != "reloaded" {
		t.Errorf("status = %v, want reloaded", resp["status"])
	}
	if d.locked.Load() {
		t.Error("reload must not lock the daemon")
	}
}

func TestReloadDoesNotClearTokenCache(t *testing.T) {
	d := newTestDaemon(t)
	fp := &fakeProvider{ttl: time.Hour}
	d.providers["fake"] = fp

	first := callHandleGet(t, d, "fake", "s")

	if err := d.Reload(); err != nil {
		t.Fatalf("Reload() error: %v", err)
	}
	// newTestDaemon has no providers in its config, so Reload's
	// LoadProviders rebuilds an empty registry -- re-inject "fake" the way a
	// real coffer-backed reload would leave an unrotated provider in place,
	// then confirm the cached token for it survived the reload untouched
	// (rotating a root credential doesn't revoke already-issued derived
	// tokens, so reload -- unlike Lock -- must not force-evict the cache).
	d.pmu.Lock()
	d.providers["fake"] = fp
	d.pmu.Unlock()

	second := callHandleGet(t, d, "fake", "s")
	if second["token"] != first["token"] {
		t.Errorf("token after Reload() = %v, want unchanged %v (cache should survive reload)", second["token"], first["token"])
	}
	if got := fp.callCount(); got != 1 {
		t.Errorf("provider called %d times, want 1 (cached token must not be re-minted by reload)", got)
	}
}

// Reload must re-read config.yaml, not just coffer: a provider added to the
// config after startup used to stay invisible until a full restart, a trap
// operators and agents kept falling into (2026-11-21).

// writeReloadConfig writes a config.yaml naming the given passthrough
// providers (name -> coffer path) and returns its path.
func writeReloadConfig(t *testing.T, dir, vaultDir string, provs map[string]string) string {
	t.Helper()
	stateDir := t.TempDir()
	var b strings.Builder
	fmt.Fprintf(&b, "coffer_path: %s\nsocket_path: %s\naudit_log: %s\npid_file: %s\nproviders:\n",
		vaultDir, filepath.Join(stateDir, "w.sock"), filepath.Join(stateDir, "audit.log"), filepath.Join(stateDir, "w.pid"))
	for name, path := range provs {
		fmt.Fprintf(&b, "  %s:\n    type: passthrough\n    credential: %s\n", name, path)
	}
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newConfigFileDaemon(t *testing.T, cfgPath string) *Daemon {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	t.Cleanup(func() { d.auditor.Close() })
	if err := d.LoadProviders(); err != nil {
		t.Fatalf("LoadProviders: %v", err)
	}
	return d
}

func TestReloadPicksUpProviderAddedToConfig(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "b/two", "v2")
	cfgPath := writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"})
	d := newConfigFileDaemon(t, cfgPath)

	if got := callHandleGet(t, d, "beta", "token"); got["token"] != nil {
		t.Fatalf("beta served before it was configured: %v", got)
	}

	writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one", "beta": "b/two"})
	res, err := d.reloadDetailed()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if fmt.Sprint(res.Added) != "[beta]" || len(res.Removed) != 0 || len(res.Skipped) != 0 {
		t.Errorf("result=%+v, want Added [beta] only", res)
	}
	if got := callHandleGet(t, d, "beta", "token"); got["token"] != "v2" {
		t.Errorf("beta after reload = %v, want v2", got)
	}
	if got := callHandleGet(t, d, "alpha", "token"); got["token"] != "v1" {
		t.Errorf("alpha after reload = %v, want v1", got)
	}
}

func TestReloadDropsProviderRemovedFromConfig(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "b/two", "v2")
	cfgPath := writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one", "beta": "b/two"})
	d := newConfigFileDaemon(t, cfgPath)
	if got := callHandleGet(t, d, "beta", "token"); got["token"] != "v2" {
		t.Fatalf("beta before = %v", got)
	}

	writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"})
	// Plant a cached token for beta: the registry check alone would hide it
	// (passthrough tokens are never cached), so assert eviction directly.
	exp := time.Now().Add(time.Hour)
	d.cache.put("beta", "token", &provider.Token{Value: "cached", ExpiresAt: &exp}, time.Now())

	res, err := d.reloadDetailed()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if fmt.Sprint(res.Removed) != "[beta]" {
		t.Errorf("removed=%v, want [beta]", res.Removed)
	}
	if got := callHandleGet(t, d, "beta", "token"); got["token"] != nil {
		t.Errorf("removed provider still served: %v", got)
	}
	if d.cache.get("beta", "token", time.Now()) != nil {
		t.Error("cached token for removed provider survived reload")
	}
}

func TestReloadKeepsProvidersWhenConfigIsBroken(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	cfgPath := writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"})
	d := newConfigFileDaemon(t, cfgPath)

	if err := os.WriteFile(cfgPath, []byte("providers: [this is: not valid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err == nil {
		t.Fatal("Reload() with a broken config returned nil error")
	}
	if got := callHandleGet(t, d, "alpha", "token"); got["token"] != "v1" {
		t.Errorf("alpha after failed reload = %v, want v1 (still served)", got)
	}
}

func TestReloadReportsProviderSkippedForMissingCredential(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	cfgPath := writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"})
	d := newConfigFileDaemon(t, cfgPath)

	// beta is configured before its coffer entry exists: skipped, not added.
	writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one", "beta": "b/two"})
	res, err := d.reloadDetailed()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(res.Added) != 0 || fmt.Sprint(res.Skipped) != "[beta]" {
		t.Errorf("result=%+v, want Skipped [beta], Added none", res)
	}

	// Once the credential lands, the next reload reports it as added.
	setFakeCofferValue(t, vaultDir, "b/two", "v2")
	res, err = d.reloadDetailed()
	if err != nil {
		t.Fatalf("second reload: %v", err)
	}
	if fmt.Sprint(res.Added) != "[beta]" || len(res.Skipped) != 0 {
		t.Errorf("second result=%+v, want Added [beta]", res)
	}
}

func TestReloadEvictsCacheForChangedProviderConfig(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "a/other", "v9")
	cfgPath := writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one", "keep": "a/one"})
	d := newConfigFileDaemon(t, cfgPath)
	exp := time.Now().Add(time.Hour)
	d.cache.put("alpha", "token", &provider.Token{Value: "old", ExpiresAt: &exp}, time.Now())
	d.cache.put("keep", "token", &provider.Token{Value: "kept", ExpiresAt: &exp}, time.Now())

	writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/other", "keep": "a/one"})
	if err := d.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if d.cache.get("alpha", "token", time.Now()) != nil {
		t.Error("cached token for a provider whose config changed survived reload")
	}
	if d.cache.get("keep", "token", time.Now()) == nil {
		t.Error("cached token for an unchanged provider was evicted")
	}
}

func TestReloadAfterLockIsRefused(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	d := newConfigFileDaemon(t, writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"}))
	d.Lock()
	if err := d.Reload(); !errors.Is(err, ErrReloadRequiresUnlock) {
		t.Fatalf("Reload() after Lock = %v, want ErrReloadRequiresUnlock", err)
	}
}

// A lock that lands while an unlock or reload is loading must win: the load
// discards what it loaded, and the daemon ends locked.
func TestLockDuringSlowLoadsWins(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	d := newConfigFileDaemon(t, writeReloadConfig(t, cfgDir, vaultDir, map[string]string{"alpha": "a/one"}))
	t.Setenv("FAKE_COFFER_SLEEP", "0.4")

	for _, op := range []struct {
		name string
		run  func() error
	}{
		{"unlock", d.Unlock},
		{"reload", d.Reload},
	} {
		if op.name == "unlock" {
			d.Lock()
		}
		done := make(chan error, 1)
		go func() { done <- op.run() }()
		time.Sleep(150 * time.Millisecond)
		d.Lock()
		if err := <-done; err == nil {
			t.Errorf("%s: returned nil after a racing lock", op.name)
		}
		if !d.locked.Load() {
			t.Errorf("%s: daemon unlocked after a racing lock", op.name)
		}
		if got := callHandleGet(t, d, "alpha", "token"); got["token"] != nil {
			t.Errorf("%s: token served after a racing lock: %v", op.name, got)
		}
		// Reset to unlocked for the next case.
		t.Setenv("FAKE_COFFER_SLEEP", "")
		if err := d.Unlock(); err != nil {
			t.Fatalf("reset unlock: %v", err)
		}
		t.Setenv("FAKE_COFFER_SLEEP", "0.4")
	}
}

// writeCloudflareReloadConfig writes a config.yaml with one cloudflare
// provider "cf" (root credential cf/meta) carrying the given scope names, plus
// a passthrough "alpha" (a/one), and returns its path.
func writeCloudflareReloadConfig(t *testing.T, dir, vaultDir string, accountID string, scopes ...string) string {
	t.Helper()
	stateDir := t.TempDir()
	var b strings.Builder
	fmt.Fprintf(&b, "coffer_path: %s\nsocket_path: %s\naudit_log: %s\npid_file: %s\nproviders:\n",
		vaultDir, filepath.Join(stateDir, "w.sock"), filepath.Join(stateDir, "audit.log"), filepath.Join(stateDir, "w.pid"))
	b.WriteString("  alpha:\n    type: passthrough\n    credential: a/one\n")
	b.WriteString("  cf:\n    type: cloudflare\n    root_credential: cf/meta\n    default_ttl: 15m\n    scopes:\n")
	for _, s := range scopes {
		fmt.Fprintf(&b, "      %s:\n        permissions: [\"Zone Read\"]\n        account_ids: [%q]\n", s, accountID)
	}
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func servedScopes(d *Daemon, name string) string {
	d.pmu.RLock()
	defer d.pmu.RUnlock()
	p, ok := d.providers[name]
	if !ok {
		return "<not served>"
	}
	s := p.Scopes()
	sort.Strings(s)
	return fmt.Sprint(s)
}

// Issue 204d4ea2: a scope added to (or removed from) an EXISTING provider in
// config.yaml must apply on `wicket reload`, and the reload must say so --
// before, it printed only a provider count, so a scope change looked like a
// no-op and people restarted the daemon.
func TestReloadAppliesAndReportsScopeChangesOnExistingProvider(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "cf/meta", "meta-token")
	cfgPath := writeCloudflareReloadConfig(t, cfgDir, vaultDir, "acct1", "read", "old-probe")
	d := newConfigFileDaemon(t, cfgPath)
	if got := servedScopes(d, "cf"); got != "[old-probe read]" {
		t.Fatalf("initial cf scopes = %s", got)
	}

	exp := time.Now().Add(time.Hour)
	d.cache.put("cf", "read", &provider.Token{Value: "minted-under-old-config", ExpiresAt: &exp}, time.Now())
	d.cache.put("alpha", "token", &provider.Token{Value: "kept", ExpiresAt: &exp}, time.Now())

	writeCloudflareReloadConfig(t, cfgDir, vaultDir, "acct1", "read", "new-probe")
	raw := callHandleReload(t, d)
	if raw["status"] != "reloaded" {
		t.Fatalf("reload response = %v", raw)
	}
	if raw["config_diff"] != true {
		t.Errorf("config_diff = %v, want true", raw["config_diff"])
	}
	if fmt.Sprint(raw["providers_changed"]) != "[cf]" {
		t.Errorf("providers_changed = %v, want [cf]", raw["providers_changed"])
	}
	added, _ := raw["scopes_added"].(map[string]any)
	removed, _ := raw["scopes_removed"].(map[string]any)
	if fmt.Sprint(added["cf"]) != "[new-probe]" || fmt.Sprint(removed["cf"]) != "[old-probe]" {
		t.Errorf("scopes_added=%v scopes_removed=%v, want cf:+new-probe -old-probe", raw["scopes_added"], raw["scopes_removed"])
	}
	if raw["providers_added"] != nil || raw["providers_removed"] != nil {
		t.Errorf("a scope edit reported providers added/removed: %v", raw)
	}

	// The new scope set is what is served now, with no restart.
	if got := servedScopes(d, "cf"); got != "[new-probe read]" {
		t.Errorf("cf scopes after reload = %s, want [new-probe read]", got)
	}
	if got := callHandleGet(t, d, "cf", "old-probe"); got["error"] == nil {
		t.Errorf("removed scope still served: %v", got)
	}
	// The changed provider's cached tokens are gone; the unchanged one's stay.
	if d.cache.get("cf", "read", time.Now()) != nil {
		t.Error("token minted under the old cf config survived the reload")
	}
	if d.cache.get("alpha", "token", time.Now()) == nil {
		t.Error("unchanged provider's cached token was evicted")
	}
}

// A non-scope edit (here an account ID) is reported as changed without a
// scope diff; an unchanged config reports nothing changed.
func TestReloadReportsSettingChangeAndNoChange(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "cf/meta", "meta-token")
	cfgPath := writeCloudflareReloadConfig(t, cfgDir, vaultDir, "acct1", "read")
	d := newConfigFileDaemon(t, cfgPath)

	res, err := d.reloadDetailed()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(res.Changed)+len(res.Added)+len(res.Removed) != 0 || res.ScopesAdded != nil || res.ScopesRemoved != nil || res.ScopesEdited != nil {
		t.Errorf("unchanged config reported changes: %+v", res)
	}

	writeCloudflareReloadConfig(t, cfgDir, vaultDir, "acct2", "read")
	res, err = d.reloadDetailed()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if fmt.Sprint(res.Changed) != "[cf]" || res.ScopesAdded != nil || res.ScopesRemoved != nil {
		t.Errorf("account_id edit: %+v, want Changed [cf] with no scopes added/removed", res)
	}
	// The scope kept its name but its account_ids changed: reported as edited.
	if fmt.Sprint(res.ScopesEdited) != "map[cf:[read]]" {
		t.Errorf("ScopesEdited = %v, want map[cf:[read]]", res.ScopesEdited)
	}
}

// A broken config.yaml leaves the running scopes in place (atomic: the old
// config keeps serving).
func TestReloadKeepsScopesWhenConfigIsBroken(t *testing.T) {
	binDir, vaultDir, cfgDir := t.TempDir(), t.TempDir(), t.TempDir()
	installFakeCoffer(t, binDir)
	setFakeCofferValue(t, vaultDir, "a/one", "v1")
	setFakeCofferValue(t, vaultDir, "cf/meta", "meta-token")
	cfgPath := writeCloudflareReloadConfig(t, cfgDir, vaultDir, "acct1", "read")
	d := newConfigFileDaemon(t, cfgPath)

	// Valid YAML, invalid config: a cloudflare provider with no scopes.
	bad := "coffer_path: " + vaultDir + "\nproviders:\n  cf:\n    type: cloudflare\n    root_credential: cf/meta\n"
	if err := os.WriteFile(cfgPath, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); !errors.Is(err, errReloadConfig) {
		t.Fatalf("Reload() with an invalid config = %v, want errReloadConfig", err)
	}
	if got := servedScopes(d, "cf"); got != "[read]" {
		t.Errorf("cf scopes after failed reload = %s, want [read]", got)
	}
	if got := servedScopes(d, "alpha"); got != "[token]" {
		t.Errorf("alpha after failed reload = %s, want served", got)
	}
}
