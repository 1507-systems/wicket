// Package daemon implements the wicket Unix socket server.
//
// The daemon listens on a Unix socket, authenticates connecting processes
// via kernel credentials (getpeereid), dispatches requests to the appropriate
// provider, and logs every operation to the audit log.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/1507-systems/wicket/internal/audit"
	"github.com/1507-systems/wicket/internal/coffer"
	"github.com/1507-systems/wicket/internal/config"
	"github.com/1507-systems/wicket/internal/notify"
	"github.com/1507-systems/wicket/internal/protocol"
	"github.com/1507-systems/wicket/internal/provider"
)

// ErrReloadRequiresUnlock is returned by Reload when the daemon is locked.
// Reload deliberately does NOT implicitly unlock: Lock is a real security
// boundary (an explicit `wicket lock`, or the idle timeout) that zeros
// credentials from memory on purpose, and "refresh my credentials" must not
// be a way to walk past that silently. Callers should run `wicket unlock`
// first, then `wicket reload` if they still want to force a re-read.
var ErrReloadRequiresUnlock = errors.New("daemon is locked; run 'wicket unlock' before reload")

// providerLoadWorkers bounds how many providers LoadProviders initializes at
// once. Each one is a `coffer get` subprocess doing a sops decrypt; run one at
// a time, ~93 of them took 54-93s on a cold boot (2026-10-17). A small pool
// cuts that several-fold without stampeding sops/age with ~93 processes.
const providerLoadWorkers = 4

// Token grooming cadence. Grooming used to run only after a Cloudflare mint
// failed at the account's ~50-token cap, so dead tokens piled up to the cap
// before anything reclaimed them, and retired long-lived tokens were never
// reclaimed at all. Now every provider that can groom is groomed shortly after
// the daemon is ready and then on this interval.
const (
	groomFirstDelay = time.Minute
	groomInterval   = time.Hour
	groomTimeout    = 2 * time.Minute
)

// groomer is implemented by providers that can reclaim their own stale tokens
// (Cloudflare). Groom must never touch credentials the provider did not mint.
type groomer interface {
	Groom(ctx context.Context) (int, error)
}

// retirer is implemented by providers that mint long-lived tokens per
// consumer (Cloudflare): Retire revokes every older token for scope/consumer,
// keeping the newest.
type retirer interface {
	Retire(ctx context.Context, scope, consumer string) ([]provider.RetiredToken, error)
}

// revoker is implemented by providers that can revoke one of their root
// credential's tokens by id (Cloudflare).
type revoker interface {
	RevokeByID(ctx context.Context, id, name string) error
}

// LedgerFileName is the long-lived Cloudflare token ledger, kept next to the
// audit log. It holds token ids and names only, never token values.
const LedgerFileName = "cloudflare-long-lived.json"

// Daemon is the main wicket daemon process. It manages the Unix socket
// listener, provider registry, audit logging, and lifecycle (lock/unlock/stop).
type Daemon struct {
	cfg      *config.Config
	listener net.Listener
	pmu      sync.RWMutex // guards providers (unlock swaps the map at runtime)
	// loadMu serializes provider loads (startup, unlock, reload) and guards
	// cfg.Providers, which reload replaces when config.yaml has changed.
	loadMu    sync.Mutex
	providers map[string]provider.TokenProvider
	coffer    *coffer.Reader
	auditor   *audit.Logger
	notifier  *notify.Notifier
	cache     *tokenCache
	// ledger records the long-lived Cloudflare tokens this daemon minted, so
	// retired ones can be revoked (see provider.Ledger).
	ledger *provider.Ledger
	// groomEvery overrides groomInterval (tests).
	groomEvery time.Duration

	// State tracking
	startTime    time.Time
	lastRequest  atomic.Value // *time.Time
	tokensIssued atomic.Int64
	locked       atomic.Bool
	// lockGen is bumped by every Lock call (even a redundant one). A load
	// (unlock or reload) records it first and, if it changed by the time the
	// new providers are in place, discards them: a lock that raced the load
	// wins, without Lock having to wait for a slow load to finish.
	lockGen atomic.Int64

	// Idle timeout
	idleTimer *time.Timer

	// Startup readiness. RunWithStartupLoad opens the socket BEFORE the
	// (slow) startup provider load, so a client arriving during it finds the
	// socket and waits for ready instead of getting "no such file" and giving
	// up. ready is closed exactly once (markReady) when the load finishes;
	// startupErr is written before the close, so reading it after <-ready is
	// race-free.
	ready      chan struct{}
	readyOnce  sync.Once
	startupErr error

	// Shutdown coordination
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New creates a new daemon from the given config. It does NOT start
// listening; call Run() for that.
func New(cfg *config.Config) (*Daemon, error) {
	auditor, err := audit.NewLogger(cfg.AuditLog)
	if err != nil {
		return nil, fmt.Errorf("failed to create audit logger: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	d := &Daemon{
		cfg:       cfg,
		providers: make(map[string]provider.TokenProvider),
		coffer:    coffer.NewReader(cfg.CofferPath),
		auditor:   auditor,
		notifier:  notify.NewNotifier(cfg.NtfyTopic),
		cache:     newTokenCache(),
		ledger:    provider.NewLedger(filepath.Join(filepath.Dir(cfg.AuditLog), LedgerFileName)),
		startTime: time.Now(),
		ready:     make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
	}

	return d, nil
}

// LoadProviders reads root credentials from coffer and initializes all
// configured providers. This is called on startup, after unlock, and on
// reload. Providers are built into a fresh map that replaces the old one
// atomically, so a partial failure never leaves a half-initialized registry.
//
// The map being replaced is closed after the swap (best-effort; errors are
// logged, not fatal). At startup that map is empty, so this is a no-op. On
// unlock the outgoing map was already closed by the preceding Lock(), so
// this is a harmless repeat (every provider's Close() is idempotent). On
// reload -- the only caller where a *live, in-use* provider set is being
// replaced by another live one -- this is what actually matters: it zeros
// the just-superseded credential (e.g. the pre-rotation secret) out of the
// old provider instance instead of leaving it as an orphaned, unreferenced,
// un-zeroed object for the GC to eventually reclaim on its own schedule.
//
// Providers are initialized by a pool of providerLoadWorkers goroutines (each
// is an independent, read-only `coffer get`), then applied in name order, so
// the outcome is the same as loading them one at a time: a missing credential
// skips that provider, any other error abandons the whole load.
func (d *Daemon) LoadProviders() error {
	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	_, err := d.loadProviderSet(d.cfg.Providers)
	return err
}

// loadProviderSet builds and swaps in providers for the given config map,
// returning the names skipped because their credential is not in coffer.
// Callers hold loadMu.
func (d *Daemon) loadProviderSet(provs map[string]config.ProviderConfig) (skipped []string, err error) {
	names := make([]string, 0, len(provs))
	for name := range provs {
		names = append(names, name)
	}
	sort.Strings(names)

	type loadResult struct {
		p   provider.TokenProvider
		err error
	}
	results := make([]loadResult, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(providerLoadWorkers, len(names)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				p, err := d.initProvider(names[i], provs[names[i]])
				results[i] = loadResult{p: p, err: err}
			}
		}()
	}
	for i := range names {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	fresh := make(map[string]provider.TokenProvider, len(names))
	for i, name := range names {
		pcfg := provs[name]
		p, err := results[i].p, results[i].err
		if errors.Is(err, coffer.ErrNotFound) {
			// A provider whose credential is not in the vault yet (e.g. a new
			// provider rendered before its operator-run setup) fails closed on
			// its own: it is left out, so a get for it returns unknown
			// provider. It must not take every other provider down with it.
			slog.Error("skipping provider: credential not in coffer", "name", name, "type", pcfg.Type, "error", err)
			skipped = append(skipped, name)
			continue
		}
		if err != nil {
			// Zero whatever credentials were already loaded before bailing
			// out: every successfully built provider, including those after
			// this one in name order (the pool built them all).
			for _, r := range results {
				if r.err == nil && r.p != nil {
					r.p.Close()
				}
			}
			return nil, fmt.Errorf("failed to initialize provider %q: %w", name, err)
		}
		fresh[name] = p
		slog.Info("loaded provider", "name", name, "type", pcfg.Type, "scopes", p.Scopes())
	}

	d.pmu.Lock()
	previous := d.providers
	d.providers = fresh
	d.pmu.Unlock()

	for _, p := range previous {
		if err := p.Close(); err != nil {
			slog.Error("failed to close superseded provider", "provider", p.Name(), "error", err)
		}
	}
	return skipped, nil
}

// initProvider creates a single provider instance by reading its credentials
// from coffer and constructing the appropriate provider type.
func (d *Daemon) initProvider(name string, pcfg config.ProviderConfig) (provider.TokenProvider, error) {
	switch pcfg.Type {
	case "cloudflare":
		metaToken, err := d.coffer.Get(pcfg.RootCredential)
		if err != nil {
			return nil, fmt.Errorf("failed to read root credential: %w", err)
		}
		cfConfig := provider.CloudflareConfig{Scopes: make(map[string]provider.CloudflareScope)}
		for scopeName, scopeCfg := range pcfg.Scopes {
			cfConfig.Scopes[scopeName] = provider.CloudflareScope{
				Permissions: scopeCfg.Permissions,
				ZoneIDs:     scopeCfg.ZoneIDs,
				AccountIDs:  scopeCfg.AccountIDs,
				R2Buckets:   scopeCfg.R2Buckets,
			}
		}
		cf := provider.NewCloudflare(name, metaToken, pcfg.DefaultTTL.Duration, cfConfig)
		cf.SetLedger(d.ledger)
		return cf, nil

	case "github":
		privateKey, err := d.coffer.Get(pcfg.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to read private key: %w", err)
		}
		ghConfig := provider.GitHubConfig{Scopes: make(map[string]provider.GitHubScope)}
		for scopeName, scopeCfg := range pcfg.Scopes {
			ghConfig.Scopes[scopeName] = provider.GitHubScope{
				Permissions:  scopeCfg.GHPermissions,
				Repositories: scopeCfg.Repositories,
			}
		}
		return provider.NewGitHub(name, pcfg.AppID, pcfg.InstallationID, []byte(privateKey), ghConfig)

	case "tailscale_oauth":
		clientID, err := d.coffer.Get(pcfg.ClientID)
		if err != nil {
			return nil, fmt.Errorf("failed to read client_id: %w", err)
		}
		clientSecret, err := d.coffer.Get(pcfg.ClientSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to read client_secret: %w", err)
		}
		tsConfig := provider.TailscaleConfig{Scopes: make(map[string]provider.TailscaleScope)}
		for scopeName, scopeCfg := range pcfg.Scopes {
			tsConfig.Scopes[scopeName] = provider.TailscaleScope{
				TailscaleScopes: scopeCfg.TailscaleScopes,
			}
		}
		return provider.NewTailscale(name, clientID, clientSecret, tsConfig), nil

	case "zoho_oauth":
		clientID, err := d.coffer.Get(pcfg.ClientID)
		if err != nil {
			return nil, fmt.Errorf("failed to read client_id: %w", err)
		}
		clientSecret, err := d.coffer.Get(pcfg.ClientSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to read client_secret: %w", err)
		}
		refreshToken, err := d.coffer.Get(pcfg.RefreshToken)
		if err != nil {
			return nil, fmt.Errorf("failed to read refresh_token: %w", err)
		}
		zohoConfig := provider.ZohoConfig{Scopes: make(map[string]provider.ZohoScope)}
		for scopeName, scopeCfg := range pcfg.Scopes {
			zohoConfig.Scopes[scopeName] = provider.ZohoScope{
				ZohoScopes: scopeCfg.ZohoScopes,
			}
		}
		return provider.NewZoho(name, clientID, clientSecret, refreshToken, pcfg.RefreshToken, pcfg.Domain, zohoConfig, d.coffer, d.notifier), nil

	case "passthrough":
		credential, err := d.coffer.Get(pcfg.Credential)
		if err != nil {
			return nil, fmt.Errorf("failed to read credential: %w", err)
		}
		scopes := make([]string, 0, len(pcfg.Scopes))
		for s := range pcfg.Scopes {
			scopes = append(scopes, s)
		}
		// If no scopes are configured, use "token" as default
		if len(scopes) == 0 {
			scopes = []string{"token"}
		}
		return provider.NewPassthrough(name, credential, scopes), nil

	default:
		return nil, fmt.Errorf("unknown provider type: %q", pcfg.Type)
	}
}

// Run starts the daemon with whatever providers are already loaded (callers
// that need them call LoadProviders first): creates the socket, writes the
// PID file, and begins accepting connections. It blocks until the context is
// cancelled or a shutdown signal is received.
func (d *Daemon) Run() error {
	return d.run(false)
}

// RunWithStartupLoad is Run with the startup provider load moved AFTER the
// socket is listening. This is what `wicket start` uses.
//
// Why: loading every provider takes a minute or more on a cold boot, and the
// socket used to appear only after it. A client that asked in that window
// (e.g. a Claude Code MCP headers helper at login) found no socket, treated
// wicket as down and gave up for the whole session. Now the socket exists
// within milliseconds of start; any request that arrives during the load
// waits for it (up to protocol.StartupWait) and is then served normally.
//
// A failed startup load is still fatal, as before: waiting clients get an
// INTERNAL_ERROR, the daemon shuts down, and Run returns the error so the
// process exits non-zero and launchd's KeepAlive retries it.
func (d *Daemon) RunWithStartupLoad() error {
	return d.run(true)
}

func (d *Daemon) run(loadAtStartup bool) error {
	// Check for stale socket/PID (indicates previous unclean exit)
	d.detectStaleState()

	// Remove any existing socket file
	if err := os.Remove(d.cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove existing socket: %w", err)
	}

	// Ensure socket directory exists
	socketDir := filepath.Dir(d.cfg.SocketPath)
	if err := os.MkdirAll(socketDir, 0700); err != nil {
		return fmt.Errorf("failed to create socket directory: %w", err)
	}

	// Create the Unix socket listener
	listener, err := net.Listen("unix", d.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on socket %s: %w", d.cfg.SocketPath, err)
	}
	d.listener = listener

	// Set socket permissions to 0700 (owner only)
	if err := os.Chmod(d.cfg.SocketPath, 0700); err != nil {
		listener.Close()
		return fmt.Errorf("failed to set socket permissions: %w", err)
	}

	// Write PID file
	if err := d.writePIDFile(); err != nil {
		listener.Close()
		return fmt.Errorf("failed to write PID file: %w", err)
	}

	// Set up idle timeout if configured. It is created stopped and only
	// armed once startup is ready, so it can never lock the daemon in the
	// middle of the startup load.
	if d.cfg.IdleTimeout.Duration > 0 {
		d.idleTimer = time.AfterFunc(d.cfg.IdleTimeout.Duration, func() {
			slog.Info("idle timeout reached, locking daemon")
			d.Lock()
		})
		d.idleTimer.Stop()
	}

	// Set up signal handling for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		select {
		case sig := <-sigCh:
			slog.Info("received signal, shutting down", "signal", sig)
			d.cancel()
		case <-d.ctx.Done():
		}
	}()

	if loadAtStartup {
		slog.Info("wicket daemon listening, loading providers",
			"socket", d.cfg.SocketPath,
			"pid", os.Getpid(),
			"providers_configured", len(d.cfg.Providers),
		)
		go func() {
			started := time.Now()
			if err := d.LoadProviders(); err != nil {
				slog.Error("startup provider load failed", "error", err)
				d.markReady(fmt.Errorf("failed to load providers: %w", err))
				d.cancel()
				return
			}
			if d.ctx.Err() != nil {
				// Stopped while loading: shutdown may already have zeroed
				// the (then empty) registry, so zero what was just loaded.
				d.pmu.RLock()
				for _, p := range d.providers {
					p.Close()
				}
				d.pmu.RUnlock()
				return
			}
			d.pmu.RLock()
			loaded := len(d.providers)
			d.pmu.RUnlock()
			slog.Info("wicket daemon ready",
				"providers", loaded,
				"load_seconds", time.Since(started).Seconds(),
			)
			d.markReady(nil)
		}()
	} else {
		d.pmu.RLock()
		loaded := len(d.providers)
		d.pmu.RUnlock()
		slog.Info("wicket daemon started",
			"socket", d.cfg.SocketPath,
			"pid", os.Getpid(),
			"providers", loaded,
		)
		d.markReady(nil)
	}

	// Periodic token grooming (see groomInterval).
	go d.groomLoop()

	// Accept loop
	go func() {
		for {
			conn, err := d.listener.Accept()
			if err != nil {
				select {
				case <-d.ctx.Done():
					return // Shutting down
				default:
					slog.Error("failed to accept connection", "error", err)
					continue
				}
			}

			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				d.handleConnection(conn)
			}()
		}
	}()

	// Wait for shutdown signal
	<-d.ctx.Done()
	if err := d.shutdown(); err != nil {
		return err
	}
	select {
	case <-d.ready:
		return d.startupErr
	default:
		return nil // stopped (signal) before the startup load finished
	}
}

// markReady records the outcome of startup and releases every request
// waiting in awaitReady. Only the first call has any effect.
func (d *Daemon) markReady(err error) {
	d.readyOnce.Do(func() {
		d.startupErr = err
		if err == nil {
			d.resetIdleTimer()
		}
		close(d.ready)
	})
}

// awaitReady blocks a request that arrived while the startup provider load
// is still running, until it finishes (or protocol.StartupWait passes, or the
// daemon shuts down). It reports whether the request may proceed; if not, it
// has already written the error response.
//
// While waiting it first writes protocol.LoadingMarker (a lone newline, which
// a JSON decoder skips as whitespace) so a current client knows to stretch
// its short default timeout to cover the wait. Clients that predate the
// marker simply ignore it.
func (d *Daemon) awaitReady(conn net.Conn) bool {
	select {
	case <-d.ready:
		return d.startupOK(conn)
	default:
	}

	conn.SetDeadline(time.Now().Add(protocol.StartupWait + 30*time.Second))
	if _, err := conn.Write([]byte(protocol.LoadingMarker)); err != nil {
		return false // client already gone
	}

	timer := time.NewTimer(protocol.StartupWait)
	defer timer.Stop()
	select {
	case <-d.ready:
	case <-timer.C:
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("daemon is still loading providers after %s", protocol.StartupWait),
			Code:  protocol.ErrInternalError,
		})
		return false
	case <-d.ctx.Done():
		writeJSON(conn, protocol.ErrorResponse{
			Error: "daemon is shutting down",
			Code:  protocol.ErrInternalError,
		})
		return false
	}

	if !d.startupOK(conn) {
		return false
	}
	// Give the request the normal budget from now, not from when it arrived.
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	return true
}

// startupOK reports whether startup succeeded, answering the request with
// an error if it did not. Only valid once ready is closed.
func (d *Daemon) startupOK(conn net.Conn) bool {
	if d.startupErr == nil {
		return true
	}
	writeJSON(conn, protocol.ErrorResponse{
		Error: fmt.Sprintf("daemon failed to start: %v", d.startupErr),
		Code:  protocol.ErrInternalError,
	})
	return false
}

// handleConnection processes a single client connection: authenticate,
// parse request, dispatch to handler, write response, close.
func (d *Daemon) handleConnection(conn net.Conn) {
	defer conn.Close()

	// Set a reasonable deadline for the entire request-response cycle
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Authenticate the peer (UID match) and, when allowed_binaries is
	// configured, enforce the executable allowlist. An empty allowlist keeps
	// the historical behavior of accepting any same-UID caller.
	peer, err := AuthenticatePeerWithBinaries(conn, d.cfg.AllowedBinaries)
	if err != nil {
		slog.Warn("peer authentication failed", "error", err)
		d.notifier.Send("unauthorized", "Wicket: Unauthorized Connection", fmt.Sprintf("Peer authentication failed: %v", err))

		writeJSON(conn, protocol.ErrorResponse{
			Error: "peer authentication failed",
			Code:  protocol.ErrUnauthorized,
		})
		return
	}

	// Parse the request
	var req protocol.Request
	decoder := json.NewDecoder(conn)
	if err := decoder.Decode(&req); err != nil {
		slog.Warn("failed to decode request", "error", err, "peer_uid", peer.UID, "peer_pid", peer.PID)
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("invalid request: %v", err),
			Code:  protocol.ErrInvalidRequest,
		})
		return
	}

	// A request that arrives during the startup provider load waits for it.
	if !d.awaitReady(conn) {
		return
	}

	// Reset idle timer on every request
	d.resetIdleTimer()

	// Update last request time
	now := time.Now()
	d.lastRequest.Store(&now)

	// Dispatch based on action
	switch req.Action {
	case "get":
		d.handleGet(conn, &req, peer)
	case "status":
		d.handleStatus(conn)
	case "providers":
		d.handleProviders(conn)
	case "audit":
		d.handleAudit(conn, &req)
	case "lock":
		d.handleLock(conn)
	case "unlock":
		d.handleUnlock(conn)
	case "reload":
		d.handleReload(conn)
	case "retire":
		d.handleRetire(conn, &req, peer)
	case "revoke":
		d.handleRevoke(conn, &req, peer)
	case "tokens":
		d.handleTokens(conn, &req, peer)
	default:
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("unknown action: %q", req.Action),
			Code:  protocol.ErrInvalidRequest,
		})
	}
}

// handleGet processes a token request.
func (d *Daemon) handleGet(conn net.Conn, req *protocol.Request, peer *PeerInfo) {
	// Check if daemon is locked
	if d.locked.Load() {
		d.auditor.Log(audit.Entry{
			Timestamp:    time.Now().UTC(),
			Action:       "get",
			Provider:     req.Provider,
			Scope:        req.Scope,
			CallerPID:    peer.PID,
			CallerUID:    peer.UID,
			CallerBinary: peer.Binary,
			Success:      false,
			Error:        "daemon locked",
		})
		writeJSON(conn, protocol.ErrorResponse{
			Error: "daemon locked",
			Code:  protocol.ErrLocked,
		})
		return
	}

	if req.Provider == "" || req.Scope == "" {
		writeJSON(conn, protocol.ErrorResponse{
			Error: "provider and scope are required for 'get' action",
			Code:  protocol.ErrInvalidRequest,
		})
		return
	}

	// Find the provider
	d.pmu.RLock()
	p, ok := d.providers[req.Provider]
	d.pmu.RUnlock()
	if !ok {
		d.auditor.Log(audit.Entry{
			Timestamp:    time.Now().UTC(),
			Action:       "get",
			Provider:     req.Provider,
			Scope:        req.Scope,
			CallerPID:    peer.PID,
			CallerUID:    peer.UID,
			CallerBinary: peer.Binary,
			Success:      false,
			Error:        "provider not found",
		})
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("provider %q not configured", req.Provider),
			Code:  protocol.ErrProviderNotFound,
		})
		return
	}

	// Validate scope
	validScope := false
	for _, s := range p.Scopes() {
		if s == req.Scope {
			validScope = true
			break
		}
	}
	if !validScope {
		d.auditor.Log(audit.Entry{
			Timestamp:    time.Now().UTC(),
			Action:       "get",
			Provider:     req.Provider,
			Scope:        req.Scope,
			CallerPID:    peer.PID,
			CallerUID:    peer.UID,
			CallerBinary: peer.Binary,
			Success:      false,
			Error:        "scope not found",
		})
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("scope %q not available for provider %q", req.Scope, req.Provider),
			Code:  protocol.ErrScopeNotFound,
		})
		return
	}

	// Serve from the cache when the token still has >30% of its TTL left
	// (SPEC "Token Caching"). Requests carrying provider-specific overrides
	// (custom TTL, zone filter, ...) bypass the cache entirely: a token
	// minted under different options must not be reused, and an
	// options-shaped token must not shadow the default one. Cache hits are
	// audited like fresh issuances: the caller still received a token.
	now := time.Now()
	cacheable := len(req.Options) == 0
	if cacheable {
		if cached := d.cache.get(req.Provider, req.Scope, now); cached != nil {
			d.tokensIssued.Add(1)
			d.auditor.Log(audit.Entry{
				Timestamp:    now.UTC(),
				Action:       "get",
				Provider:     req.Provider,
				Scope:        req.Scope,
				CallerPID:    peer.PID,
				CallerUID:    peer.UID,
				CallerBinary: peer.Binary,
				TokenType:    cached.Type,
				ExpiresAt:    cached.ExpiresAt,
				Success:      true,
			})
			writeJSON(conn, protocol.Response{
				Token:     cached.Value,
				ExpiresAt: cached.ExpiresAt,
				Provider:  cached.Provider,
				Scope:     cached.Scope,
				Type:      cached.Type,
			})
			return
		}
	}

	// Request the token
	token, err := p.GetToken(d.ctx, req.Scope, req.Options)
	if err != nil {
		slog.Error("token exchange failed", "provider", req.Provider, "scope", req.Scope, "error", err)

		d.auditor.Log(audit.Entry{
			Timestamp:    time.Now().UTC(),
			Action:       "get",
			Provider:     req.Provider,
			Scope:        req.Scope,
			CallerPID:    peer.PID,
			CallerUID:    peer.UID,
			CallerBinary: peer.Binary,
			Success:      false,
			Error:        err.Error(),
		})

		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("token exchange failed: %v", err),
			Code:  protocol.ErrTokenExchangeFailed,
		})
		return
	}

	// Cache for reuse while >30% of the TTL remains (no-op for passthrough
	// tokens, which have no expiry; options-shaped tokens are never cached)
	if cacheable {
		// Only if this provider instance is still the one being served: a
		// reload may have replaced it (and evicted its cache) while this
		// token was being minted. pmu is held across check and put so the
		// swap cannot land between them.
		d.pmu.RLock()
		if cur, ok := d.providers[req.Provider]; ok && cur == p {
			d.cache.put(req.Provider, req.Scope, token, now)
		}
		d.pmu.RUnlock()
	}

	// Log the successful issuance
	d.tokensIssued.Add(1)
	d.auditor.Log(audit.Entry{
		Timestamp:    time.Now().UTC(),
		Action:       "get",
		Provider:     req.Provider,
		Scope:        req.Scope,
		CallerPID:    peer.PID,
		CallerUID:    peer.UID,
		CallerBinary: peer.Binary,
		TokenType:    token.Type,
		ExpiresAt:    token.ExpiresAt,
		Success:      true,
	})

	writeJSON(conn, protocol.Response{
		Token:     token.Value,
		ExpiresAt: token.ExpiresAt,
		Provider:  token.Provider,
		Scope:     token.Scope,
		Type:      token.Type,
	})
}

// groomLoop grooms every groomer provider once groomFirstDelay after the
// daemon is ready, then every groomInterval, until shutdown.
func (d *Daemon) groomLoop() {
	select {
	case <-d.ready:
	case <-d.ctx.Done():
		return
	}
	if d.startupErr != nil {
		return
	}
	every := d.groomEvery
	if every <= 0 {
		every = groomInterval
	}
	first := groomFirstDelay
	if first > every {
		first = every
	}
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-timer.C:
		}
		d.GroomAll()
		timer.Reset(every)
	}
}

// GroomAll runs Groom on every loaded provider that supports it. It does
// nothing while the daemon is locked (credentials are zeroed then). Errors are
// logged per provider and never stop the sweep.
func (d *Daemon) GroomAll() int {
	if d.locked.Load() {
		return 0
	}
	d.pmu.RLock()
	var gs []groomer
	for _, p := range d.providers {
		if g, ok := p.(groomer); ok {
			gs = append(gs, g)
		}
	}
	d.pmu.RUnlock()

	total := 0
	for _, g := range gs {
		if d.ctx.Err() != nil {
			break
		}
		ctx, cancel := context.WithTimeout(d.ctx, groomTimeout)
		n, err := g.Groom(ctx)
		cancel()
		name := ""
		if p, ok := g.(provider.TokenProvider); ok {
			name = p.Name()
		}
		if err != nil {
			slog.Warn("token grooming failed", "provider", name, "error", err)
			continue
		}
		if n > 0 {
			slog.Info("groomed tokens", "provider", name, "removed", n)
		}
		total += n
	}
	d.warnOrphanLedgerEntries()
	return total
}

// handleRetire retires the older long-lived tokens for one
// provider/scope/consumer once the operator confirms the newest is in place.
// It is audited like a get.
func (d *Daemon) handleRetire(conn net.Conn, req *protocol.Request, peer *PeerInfo) {
	consumer, _ := req.Options[protocol.RetireRequestConsumer].(string)
	// The consumer is caller-supplied: only a well-formed one goes in the
	// audit log.
	auditConsumer := ""
	if provider.ValidConsumer(consumer) {
		auditConsumer = consumer
	}
	fail := func(code, msg string) {
		d.auditor.Log(audit.Entry{
			Timestamp: time.Now().UTC(), Action: "retire", Provider: req.Provider, Scope: req.Scope,
			CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary,
			Success: false, Error: msg, Consumer: auditConsumer,
		})
		writeJSON(conn, protocol.ErrorResponse{Error: msg, Code: code})
	}
	if d.locked.Load() {
		fail(protocol.ErrLocked, "daemon locked")
		return
	}
	if req.Provider == "" || req.Scope == "" || consumer == "" {
		fail(protocol.ErrInvalidRequest, "provider, scope and consumer are required for 'retire'")
		return
	}
	d.pmu.RLock()
	p, ok := d.providers[req.Provider]
	d.pmu.RUnlock()
	if !ok {
		fail(protocol.ErrProviderNotFound, fmt.Sprintf("provider %q not configured", req.Provider))
		return
	}
	r, ok := p.(retirer)
	if !ok {
		fail(protocol.ErrInvalidRequest, fmt.Sprintf("provider %q does not issue long-lived tokens", req.Provider))
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, 25*time.Second)
	defer cancel()
	retired, err := r.Retire(ctx, req.Scope, consumer)
	if err != nil {
		fail(protocol.ErrInternalError, fmt.Sprintf("retire failed: %v", err))
		return
	}
	resp := protocol.RetireResponse{Retired: []protocol.RetiredToken{}}
	var ids []string
	for _, t := range retired {
		resp.Retired = append(resp.Retired, protocol.RetiredToken{ID: t.ID, Name: t.Name, Revoked: t.Revoked})
		ids = append(ids, t.ID)
	}
	d.auditor.Log(audit.Entry{
		Timestamp: time.Now().UTC(), Action: "retire", Provider: req.Provider, Scope: req.Scope,
		CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary, Success: true,
		Consumer: auditConsumer, TokenIDs: ids,
	})
	writeJSON(conn, resp)
}

// handleRevoke revokes one Cloudflare token by id and exact name, for tokens
// that predate the long-lived ledger, once the operator has proven they have
// no consumers. The provider's guards refuse the minter and any token with an
// "API Tokens" permission, ledgered tokens that are not retired or still in
// their retire grace, and tokens used or issued in the last 24h. Audited like a retire
// (token id only, never a value).
func (d *Daemon) handleRevoke(conn net.Conn, req *protocol.Request, peer *PeerInfo) {
	id, _ := req.Options[protocol.RevokeRequestID].(string)
	name, _ := req.Options[protocol.RevokeRequestName].(string)
	// The id is caller-supplied: only a well-formed one goes in the audit log.
	var auditIDs []string
	if provider.ValidTokenID(id) {
		auditIDs = []string{id}
	}
	fail := func(code, msg string) {
		d.auditor.Log(audit.Entry{
			Timestamp: time.Now().UTC(), Action: "revoke", Provider: req.Provider,
			CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary,
			Success: false, Error: msg, TokenIDs: auditIDs,
		})
		writeJSON(conn, protocol.ErrorResponse{Error: msg, Code: code})
	}
	if d.locked.Load() {
		fail(protocol.ErrLocked, "daemon locked")
		return
	}
	if req.Provider == "" || id == "" || name == "" {
		fail(protocol.ErrInvalidRequest, "provider, id and name are required for 'revoke'")
		return
	}
	d.pmu.RLock()
	p, ok := d.providers[req.Provider]
	d.pmu.RUnlock()
	if !ok {
		fail(protocol.ErrProviderNotFound, fmt.Sprintf("provider %q not configured", req.Provider))
		return
	}
	r, ok := p.(revoker)
	if !ok {
		fail(protocol.ErrInvalidRequest, fmt.Sprintf("provider %q cannot revoke tokens", req.Provider))
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, 25*time.Second)
	defer cancel()
	if err := r.RevokeByID(ctx, id, name); err != nil {
		fail(protocol.ErrInternalError, fmt.Sprintf("revoke refused or failed: %v", err))
		return
	}
	d.auditor.Log(audit.Entry{
		Timestamp: time.Now().UTC(), Action: "revoke", Provider: req.Provider,
		CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary, Success: true,
		TokenIDs: auditIDs,
	})
	writeJSON(conn, protocol.RevokeResponse{ID: id, Name: name, Revoked: true})
}

// tokenLister is implemented by providers that can list their root
// credential's tokens (Cloudflare). Metadata only, never values.
type tokenLister interface {
	ListTokens(ctx context.Context) ([]provider.TokenInfo, bool, error)
}

// handleTokens lists the Cloudflare user tokens visible to one provider's
// root credential (id, name, status, expiry, ledger marks). Read-only; it
// mints nothing, so it is the way to count against the ~50-token cap.
func (d *Daemon) handleTokens(conn net.Conn, req *protocol.Request, peer *PeerInfo) {
	fail := func(code, msg string) {
		d.auditor.Log(audit.Entry{
			Timestamp: time.Now().UTC(), Action: "tokens", Provider: req.Provider,
			CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary,
			Success: false, Error: msg,
		})
		writeJSON(conn, protocol.ErrorResponse{Error: msg, Code: code})
	}
	if d.locked.Load() {
		fail(protocol.ErrLocked, "daemon locked")
		return
	}
	d.pmu.RLock()
	p, ok := d.providers[req.Provider]
	d.pmu.RUnlock()
	if !ok {
		fail(protocol.ErrProviderNotFound, fmt.Sprintf("provider %q not configured", req.Provider))
		return
	}
	lister, ok := p.(tokenLister)
	if !ok {
		fail(protocol.ErrInvalidRequest, fmt.Sprintf("provider %q cannot list tokens", req.Provider))
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, 25*time.Second)
	defer cancel()
	list, complete, err := lister.ListTokens(ctx)
	if err != nil {
		fail(protocol.ErrInternalError, fmt.Sprintf("token list failed: %v", err))
		return
	}
	resp := protocol.TokensResponse{Tokens: []protocol.TokenMeta{}, Complete: complete}
	for _, t := range list {
		resp.Tokens = append(resp.Tokens, protocol.TokenMeta{
			ID: t.ID, Name: t.Name, Status: t.Status, ExpiresOn: t.ExpiresOn,
			IssuedOn: t.IssuedOn, ModifiedOn: t.ModifiedOn, LastUsedOn: t.LastUsedOn,
			Ledgered: t.Ledgered, Consumer: t.Consumer, Retired: t.Retired,
		})
	}
	d.auditor.Log(audit.Entry{
		Timestamp: time.Now().UTC(), Action: "tokens", Provider: req.Provider,
		CallerPID: peer.PID, CallerUID: peer.UID, CallerBinary: peer.Binary, Success: true,
	})
	writeJSON(conn, resp)
}

// warnOrphanLedgerEntries logs ledger entries whose provider is no longer
// loaded (removed from config.yaml). Their tokens may still sit in a GitHub or
// Worker secret, so they are NOT revoked automatically (review D5): the
// operator rotates the consumer, then revokes them by hand.
func (d *Daemon) warnOrphanLedgerEntries() {
	if d.ledger == nil {
		return
	}
	entries, err := d.ledger.Entries("")
	if err != nil || len(entries) == 0 {
		return
	}
	d.pmu.RLock()
	defer d.pmu.RUnlock()
	for _, e := range entries {
		if _, ok := d.providers[e.Provider]; !ok {
			slog.Warn("long-lived token ledger entry for a provider that is no longer configured; not revoking automatically",
				"provider", e.Provider, "scope", e.Scope, "consumer", e.Consumer, "token_name", e.Name, "token_id", e.ID,
				"expires_at", e.ExpiresAt.Format(time.RFC3339))
		}
	}
}

// handleStatus returns the current daemon status.
func (d *Daemon) handleStatus(conn net.Conn) {
	var lastReq *time.Time
	if v := d.lastRequest.Load(); v != nil {
		lastReq = v.(*time.Time)
	}

	d.pmu.RLock()
	providersLoaded := len(d.providers)
	d.pmu.RUnlock()

	writeJSON(conn, protocol.StatusResponse{
		Status:          statusString(d.locked.Load()),
		Locked:          d.locked.Load(),
		UptimeSeconds:   int64(time.Since(d.startTime).Seconds()),
		ProvidersLoaded: providersLoaded,
		TokensIssued:    d.tokensIssued.Load(),
		LastRequest:     lastReq,
	})
}

// handleProviders returns information about all loaded providers.
func (d *Daemon) handleProviders(conn net.Conn) {
	d.pmu.RLock()
	defer d.pmu.RUnlock()

	infos := make([]protocol.ProviderInfo, 0, len(d.providers))
	for _, p := range d.providers {
		infos = append(infos, protocol.ProviderInfo{
			Name:    p.Name(),
			Type:    p.Type(),
			Scopes:  p.Scopes(),
			Healthy: p.Healthy(),
		})
	}
	writeJSON(conn, protocol.ProvidersResponse{Providers: infos})
}

// handleAudit returns recent audit log entries.
func (d *Daemon) handleAudit(conn net.Conn, req *protocol.Request) {
	limit := 20
	if req.Options != nil {
		if l, ok := req.Options["limit"]; ok {
			switch v := l.(type) {
			case float64:
				limit = int(v)
			case int:
				limit = v
			}
		}
	}

	entries, err := d.auditor.ReadLast(limit)
	if err != nil {
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("failed to read audit log: %v", err),
			Code:  protocol.ErrInternalError,
		})
		return
	}

	// Convert audit.Entry to protocol.AuditEntry
	protoEntries := make([]protocol.AuditEntry, len(entries))
	for i, e := range entries {
		protoEntries[i] = protocol.AuditEntry{
			Timestamp:    e.Timestamp,
			Action:       e.Action,
			Provider:     e.Provider,
			Scope:        e.Scope,
			CallerPID:    e.CallerPID,
			CallerUID:    e.CallerUID,
			CallerBinary: e.CallerBinary,
			TokenType:    e.TokenType,
			ExpiresAt:    e.ExpiresAt,
			Success:      e.Success,
			Error:        e.Error,
			Consumer:     e.Consumer,
			TokenIDs:     e.TokenIDs,
		}
	}

	writeJSON(conn, protocol.AuditResponse{Entries: protoEntries})
}

// handleLock immediately locks the daemon, clearing all credentials from memory.
func (d *Daemon) handleLock(conn net.Conn) {
	d.Lock()
	writeJSON(conn, protocol.LockResponse{Status: "locked"})
}

// Lock clears all provider credentials from memory and sets the daemon
// to locked state. The socket remains open but returns LOCKED errors.
// Cached tokens are dropped along with the credentials that minted them.
func (d *Daemon) Lock() {
	// Flag first, so a load that is swapping providers in right now sees it
	// (see lockGen); then clear what is loaded.
	d.lockGen.Add(1)
	if d.locked.Swap(true) {
		return // Already locked
	}

	slog.Info("locking daemon, clearing credentials from memory")
	d.clearLoaded()
}

// clearLoaded zeroes the token cache and every loaded provider's root
// credential. Used by Lock, and by a load that lost a race with Lock.
func (d *Daemon) clearLoaded() {
	d.cache.clear()

	d.pmu.RLock()
	for _, p := range d.providers {
		if err := p.Close(); err != nil {
			slog.Error("failed to close provider during lock", "provider", p.Name(), "error", err)
		}
	}
	d.pmu.RUnlock()
}

// Unlock re-reads root credentials from coffer, rebuilds the provider
// registry, and clears the locked state. It is a no-op when the daemon is
// not locked. On failure the daemon stays locked.
func (d *Daemon) Unlock() error {
	if !d.locked.Load() {
		return nil // Already unlocked
	}

	slog.Info("unlocking daemon, re-reading credentials from coffer")

	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	gen := d.lockGen.Load()
	if _, err := d.loadProviderSet(d.cfg.Providers); err != nil {
		return fmt.Errorf("unlock failed: %w", err)
	}
	if d.lockGen.Load() != gen {
		// A lock arrived while we were loading: it wins.
		d.clearLoaded()
		return fmt.Errorf("unlock abandoned: the daemon was locked again while loading")
	}
	d.locked.Store(false)
	d.resetIdleTimer()
	return nil
}

// handleUnlock re-reads coffer and unlocks the daemon.
func (d *Daemon) handleUnlock(conn net.Conn) {
	// Loading every provider can outlast the 30s request deadline.
	conn.SetDeadline(time.Now().Add(protocol.LoadTimeout))
	if err := d.Unlock(); err != nil {
		slog.Error("unlock failed", "error", err)
		d.notifier.Send("coffer_unreadable", "Wicket: Unlock Failed",
			fmt.Sprintf("Could not re-read coffer during unlock: %v", err))
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("unlock failed: %v", err),
			Code:  protocol.ErrInternalError,
		})
		return
	}

	d.pmu.RLock()
	providersLoaded := len(d.providers)
	d.pmu.RUnlock()

	writeJSON(conn, protocol.UnlockResponse{
		Status:          "unlocked",
		ProvidersLoaded: providersLoaded,
	})
}

// Reload re-reads root credentials from coffer and rebuilds the provider
// registry in place, without changing the daemon's lock state and without
// touching the Unix socket or dropping any client's connection. This is the
// fix for the case Unlock() intentionally does not cover: Unlock() is a
// no-op when the daemon is already unlocked (see the "already unlocked"
// branch above), which is the daemon's normal steady state -- nothing
// routinely locks it. So rotating a credential with `coffer set` and then
// running `wicket unlock` did NOT pick up the new value; only a full
// `wicket stop && wicket start -d` did, because startup unconditionally
// calls LoadProviders. Reload is the explicit, always-re-reads operation
// for that case.
//
// Reload requires the daemon to already be unlocked -- see
// ErrReloadRequiresUnlock. It evicts cached tokens only for providers whose
// config changed or was removed. A cached token whose provider config is
// unchanged stays valid even if the root credential was just rotated
// (rotating a meta-token doesn't revoke tokens already derived from it), so
// for those, eviction is left to the normal per-request TTL check.
//
// Reload also re-reads config.yaml (when the daemon knows its path), so a
// provider added to the config is picked up without a restart -- before
// this, only the provider set parsed at startup was ever re-read, and a new
// provider silently stayed invisible until `launchctl kickstart`. Only the
// provider map is applied live; socket path, allowed binaries, audit log and
// the rest still need a restart. If the new config fails to parse or
// validate, the reload fails and the current providers stay in place.
func (d *Daemon) Reload() error {
	_, err := d.reloadDetailed()
	return err
}

// reloadResult reports what a reload changed, by what actually loaded.
type reloadResult struct {
	Added   []string // serving now, not before
	Removed []string // served before, not now
	Skipped []string // configured, but the credential is not in coffer yet
	// Changed lists providers served before and after whose config.yaml
	// entry changed (scopes, account IDs, credential path, TTL, ...). Without
	// it, a scope added to an existing provider applied silently: reload
	// printed only a provider count, so it looked like nothing had happened
	// and people restarted the daemon "to be sure" (issue 204d4ea2).
	Changed []string
	// ScopesAdded / ScopesRemoved name, per changed provider, the scope
	// names that appeared in or left its config.yaml entry.
	ScopesAdded   map[string][]string
	ScopesRemoved map[string][]string
	// ScopesEdited names, per changed provider, the scopes whose name stayed
	// but whose definition (permissions, account IDs, repositories...) changed.
	ScopesEdited map[string][]string
}

// errReloadConfig marks a reload that failed reading config.yaml (as opposed
// to reading coffer), so the alert can say which.
var errReloadConfig = errors.New("re-reading config")

// reloadDetailed is Reload, also reporting what changed.
func (d *Daemon) reloadDetailed() (reloadResult, error) {
	var res reloadResult
	if d.locked.Load() {
		return res, ErrReloadRequiresUnlock
	}

	d.loadMu.Lock()
	defer d.loadMu.Unlock()
	// Lock may have run while we waited for loadMu.
	if d.locked.Load() {
		return res, ErrReloadRequiresUnlock
	}

	provs := d.cfg.Providers
	if d.cfg.Path != "" {
		fresh, err := config.Load(d.cfg.Path)
		if err != nil {
			return res, fmt.Errorf("%w: %v", errReloadConfig, err)
		}
		provs = fresh.Providers
		if ignored := nonProviderChanges(d.cfg, fresh); len(ignored) > 0 {
			slog.Warn("reload applies providers only; restart wicket for these changed settings", "settings", ignored)
		}
	}

	before := d.providerNames()
	gen := d.lockGen.Load()
	slog.Info("reloading config and credentials from coffer")
	skipped, err := d.loadProviderSet(provs)
	if err != nil {
		return res, err
	}
	if d.lockGen.Load() != gen || d.locked.Load() {
		// Locked while loading: do not leave fresh credentials in memory.
		d.clearLoaded()
		return reloadResult{}, ErrReloadRequiresUnlock
	}
	after := d.providerNames()

	// Tokens minted under a config that changed or went away must not be
	// served from the cache.
	oldProvs := d.cfg.Providers
	for name, old := range oldProvs {
		if nc, ok := provs[name]; !ok || !reflect.DeepEqual(old, nc) {
			d.cache.evictProvider(name)
		}
	}
	d.cfg.Providers = provs

	for name := range after {
		if !before[name] {
			res.Added = append(res.Added, name)
		}
	}
	for name := range before {
		if !after[name] {
			res.Removed = append(res.Removed, name)
		}
	}
	for name := range after {
		oc, wasConfigured := oldProvs[name]
		if !before[name] || !wasConfigured {
			continue
		}
		nc := provs[name]
		if reflect.DeepEqual(oc, nc) {
			continue
		}
		res.Changed = append(res.Changed, name)
		if add := scopeDiff(nc.Scopes, oc.Scopes); len(add) > 0 {
			if res.ScopesAdded == nil {
				res.ScopesAdded = make(map[string][]string)
			}
			res.ScopesAdded[name] = add
		}
		if rem := scopeDiff(oc.Scopes, nc.Scopes); len(rem) > 0 {
			if res.ScopesRemoved == nil {
				res.ScopesRemoved = make(map[string][]string)
			}
			res.ScopesRemoved[name] = rem
		}
		if ed := scopesEdited(oc.Scopes, nc.Scopes); len(ed) > 0 {
			if res.ScopesEdited == nil {
				res.ScopesEdited = make(map[string][]string)
			}
			res.ScopesEdited[name] = ed
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	sort.Strings(res.Changed)
	res.Skipped = skipped
	slog.Info("reload complete", "providers_added", res.Added, "providers_removed", res.Removed,
		"providers_changed", res.Changed, "scopes_added", res.ScopesAdded, "scopes_removed", res.ScopesRemoved,
		"scopes_edited", res.ScopesEdited, "providers_skipped", res.Skipped)
	return res, nil
}

// providerNames returns the names currently being served.
func (d *Daemon) providerNames() map[string]bool {
	d.pmu.RLock()
	defer d.pmu.RUnlock()
	names := make(map[string]bool, len(d.providers))
	for name := range d.providers {
		names[name] = true
	}
	return names
}

// scopeDiff returns the scope names in a that are not in b, sorted.
func scopeDiff(a, b map[string]config.ScopeConfig) []string {
	var out []string
	for name := range a {
		if _, ok := b[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// scopesEdited returns, sorted, the scope names present in both a and b
// whose definitions differ.
func scopesEdited(a, b map[string]config.ScopeConfig) []string {
	var out []string
	for name, av := range a {
		if bv, ok := b[name]; ok && !reflect.DeepEqual(av, bv) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// nonProviderChanges lists the top-level settings that differ between the
// running config and a re-read one. Reload does not apply them.
func nonProviderChanges(cur, fresh *config.Config) []string {
	var out []string
	check := func(name string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			out = append(out, name)
		}
	}
	check("socket_path", cur.SocketPath, fresh.SocketPath)
	check("coffer_path", cur.CofferPath, fresh.CofferPath)
	check("idle_timeout", cur.IdleTimeout, fresh.IdleTimeout)
	check("audit_log", cur.AuditLog, fresh.AuditLog)
	check("pid_file", cur.PIDFile, fresh.PIDFile)
	check("allowed_binaries", cur.AllowedBinaries, fresh.AllowedBinaries)
	check("ntfy_topic", cur.NtfyTopic, fresh.NtfyTopic)
	return out
}

// handleReload re-reads coffer and rebuilds the provider registry without
// changing the daemon's lock state.
func (d *Daemon) handleReload(conn net.Conn) {
	// Loading every provider can outlast the 30s request deadline.
	conn.SetDeadline(time.Now().Add(protocol.LoadTimeout))
	res, err := d.reloadDetailed()
	if err != nil {
		if errors.Is(err, ErrReloadRequiresUnlock) {
			writeJSON(conn, protocol.ErrorResponse{
				Error: err.Error(),
				Code:  protocol.ErrLocked,
			})
			return
		}

		slog.Error("reload failed", "error", err)
		if errors.Is(err, errReloadConfig) {
			d.notifier.Send("config_unreadable", "Wicket: Reload Failed",
				fmt.Sprintf("Could not re-read config.yaml during reload (current providers kept): %v", err))
		} else {
			d.notifier.Send("coffer_unreadable", "Wicket: Reload Failed",
				fmt.Sprintf("Could not re-read coffer during reload: %v", err))
		}
		writeJSON(conn, protocol.ErrorResponse{
			Error: fmt.Sprintf("reload failed: %v", err),
			Code:  protocol.ErrInternalError,
		})
		return
	}

	d.pmu.RLock()
	providersLoaded := len(d.providers)
	d.pmu.RUnlock()

	writeJSON(conn, protocol.ReloadResponse{
		Status:           "reloaded",
		ProvidersLoaded:  providersLoaded,
		ProvidersAdded:   res.Added,
		ProvidersRemoved: res.Removed,
		ProvidersChanged: res.Changed,
		ScopesAdded:      res.ScopesAdded,
		ScopesRemoved:    res.ScopesRemoved,
		ScopesEdited:     res.ScopesEdited,
		ProvidersSkipped: res.Skipped,
		ConfigDiff:       true,
	})
}

// shutdown performs graceful shutdown: zero credentials, remove socket, remove PID.
func (d *Daemon) shutdown() error {
	slog.Info("shutting down wicket daemon")

	// Close the listener to stop accepting new connections
	if d.listener != nil {
		d.listener.Close()
	}

	// Wait for in-flight connections to complete (with timeout)
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		slog.Warn("timed out waiting for connections to close")
	}

	// Zero all credential memory and drop cached tokens
	d.cache.clear()
	d.pmu.RLock()
	for _, p := range d.providers {
		if err := p.Close(); err != nil {
			slog.Error("failed to close provider during shutdown", "provider", p.Name(), "error", err)
		}
	}
	d.pmu.RUnlock()

	// Stop idle timer
	if d.idleTimer != nil {
		d.idleTimer.Stop()
	}

	// Flush and close audit log
	if d.auditor != nil {
		d.auditor.Close()
	}

	// Remove socket file
	os.Remove(d.cfg.SocketPath)

	// Remove PID file
	os.Remove(d.cfg.PIDFile)

	slog.Info("wicket daemon stopped")
	return nil
}

// detectStaleState checks for leftover socket/PID files from a previous
// unclean exit and sends an ntfy notification if found.
func (d *Daemon) detectStaleState() {
	stale := false

	if _, err := os.Stat(d.cfg.SocketPath); err == nil {
		slog.Warn("stale socket detected, removing", "path", d.cfg.SocketPath)
		os.Remove(d.cfg.SocketPath)
		stale = true
	}

	if _, err := os.Stat(d.cfg.PIDFile); err == nil {
		slog.Warn("stale PID file detected", "path", d.cfg.PIDFile)
		stale = true
	}

	if stale {
		d.notifier.Send("stale_state", "Wicket: Unclean Restart",
			"Detected stale socket or PID file from previous unclean exit")
	}
}

// writePIDFile writes the current process PID to the configured PID file path.
func (d *Daemon) writePIDFile() error {
	dir := filepath.Dir(d.cfg.PIDFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create PID file directory: %w", err)
	}
	return os.WriteFile(d.cfg.PIDFile, []byte(strconv.Itoa(os.Getpid())), 0600)
}

// resetIdleTimer resets the idle timeout timer. Called on every request.
func (d *Daemon) resetIdleTimer() {
	if d.idleTimer != nil {
		d.idleTimer.Reset(d.cfg.IdleTimeout.Duration)
	}
}

// writeJSON encodes a value as JSON and writes it to the connection.
func writeJSON(conn net.Conn, v any) {
	encoder := json.NewEncoder(conn)
	if err := encoder.Encode(v); err != nil {
		slog.Error("failed to write JSON response", "error", err)
	}
}

func statusString(locked bool) string {
	if locked {
		return "locked"
	}
	return "running"
}
