<!-- summary: Local credential broker daemon — exchanges root secrets from Coffer for short-lived scoped tokens via Unix socket. -->
# Wicket -- Project Log

## 2026-12-09

### Cloudflare scopes: `r2_buckets` for single-bucket R2 tokens

- Needed for portal-helper's GitHub release job: a standing token that can write objects in R2 bucket `ph-releases` and nothing else. Scopes could only name zones and accounts, and the account-level R2 permission covers every bucket.
- New scope key `r2_buckets: ["<ACCOUNT_ID>_<JURISDICTION>_<BUCKET>"]` (jurisdiction `default`, `eu` or `fedramp`), sent as resource `com.cloudflare.edge.r2.bucket.<entry>`. Strict format check at config load and again before a mint; duplicates refused; a scope may not mix `r2_buckets` with `zone_ids`/`account_ids` (one policy grants every listed permission on every listed resource). Scopes without the key build the same policy as before (test pins it).
- Permission groups (from `GET /accounts/<1507>/tokens/permission_groups`, 2026-12-09): Bucket Item Write `2efd5506f9c8494dacb1fa10a3e7d5b6`, Bucket Item Read `6a018a9f2fc74eb6b293b0c548f38b39`, both scope `com.cloudflare.edge.r2.bucket`.
- Live proof with this branch in a scratch daemon (own socket, own ledger, 15m tokens): a bucket-item-write token on `ph-releases` could S3 PUT, overwrite, GET and DELETE there; S3 PUT to another bucket and ListBuckets were 403. The REST object endpoint (`/accounts/.../r2/buckets/.../objects/...`) refuses it (403, code 10000): bucket tokens are S3-API only. See SPEC.md.

## 2026-12-01

### `wicket revoke <provider> --id ID --name NAME`

- The ~17 year-long wicket-* tokens and other tokens that predate the long-lived ledger can never be groomed or retired, and the only other way to revoke them was reading the minter from coffer directly (blocked for agents by design). This adds one guarded, audited revoke by id.
- Guards (all fail closed): 32-hex id; NAME must equal the token's current Cloudflare name; refuses the root credential's own token (found with `/user/tokens/verify`) and any token holding an "API Tokens" permission (another host's minter); refuses a ledger token that is not retired (use `wicket retire`) or whose retire grace has not passed; refuses a token Cloudflare saw in use, or that was issued, in the last 24h; re-reads the list after the delete and fails if the token is still there.
- It does not prove a token has no consumers. That proof is the operator's job (GitHub Actions secrets, Worker secrets, launchd, coffer, Cortex) before running it.
- Audit: action `revoke`; `token_ids` holds the id only when it is well formed. A refusal's error text (quoted with %q, so no newlines) can repeat the caller's id and name and the token's real name; never a value.

### `wicket tokens` shows last used, issued and modified times

- The Cloudflare token cleanup needs to find idle tokens; the list dropped `last_used_on`. `wicket tokens --json` now passes through `issued_on`, `modified_on` and `last_used_on` (metadata only).
- The text output gains a last-used column BEFORE the name (`never-used` when empty, `unknown` when the daemon is older than this change). Scripts should parse `--json`, not the text columns.
- Cloudflare updates `last_used_on` lazily; it is a hint, not proof that a token is unused.

### Long-lived Cloudflare tokens: opt-in per consumer, 90-day cap, ledger, explicit retire

- Problem: four providers (`cloudflare-acme`, `-drift-guard`, `-hk-ci`, `-ci`) had `default_ttl: 8760h`. The token cache is in memory only, so any get after a restart, lock or config reload minted a new year-long token and the old one was never revoked; grooming only removed EXPIRED tokens and only after a failed mint. Audit logs showed 38 year-long wicket tokens (Verve 28, Wiles 10) against the ~50 cap; count 43/50 on 2026-12-01. Most recent mints were ad-hoc agent reads using `cloudflare-drift-guard/workers-read` (Cortex ext:reference_cf_api_token_cap_exhaustion, recurrence_root_cause_2026-12-01).
- A get on a scope whose TTL is over 24h is now refused unless the request carries `long_lived: true` (`wicket get --long-lived --consumer NAME`). `--ttl` (new CLI flag) can shorten it to an ordinary token.
- `default_ttl` is clamped to 90 days.
- Long-lived mints are recorded (consumer, ids and names only) in `~/.config/wicket/cloudflare-long-lived.json`. Fail closed: no ledger, unreadable ledger, failed write or missing token id means no long-lived token is handed out (a missing id leaves the ledger untouched).
- Minting never revokes anything. `wicket retire <provider>/<scope> --consumer NAME` (new action) revokes this host's older tokens for that consumer once the operator has pushed the newest. The first draft superseded on every mint per provider/scope with a 24h timer; review of #36 (D1) showed that kills live tokens when one scope feeds several repos (`cloudflare-hk-ci/deploy`) or a minted value is never pushed. Long-lived mints and retires are serialized per provider (D3). The groom warns (never revokes) about consumers with several unretired tokens and ledger entries for removed providers (D5). D4 (one token list per provider sharing the root credential, ~5 list calls/hour) was left as is: cheap and harmless.
- `wicket tokens <provider> [--json]` (new, read-only action): lists the root credential owner's Cloudflare user tokens (id, name, status, expiry, ledger consumer; never values) without minting, so the ~50-token cap can be counted through wicket instead of reading the minter from coffer.
- Grooming now runs 1 minute after the daemon is ready and hourly, not only after a failed mint.
- The ~38 pre-existing year-long tokens are NOT in any ledger and are never touched automatically: revoking them is an operator decision with per-token consumer proof.

## 2026-11-30

### `wicket reload` reports scope and setting changes (issue 204d4ea2)

- Since #33 (2026-11-21, pin 5874894) reload re-reads and validates `config.yaml` and swaps the provider map atomically, keeping the old one on a parse/validation error. That already applied scope edits on an existing provider, but the CLI printed only `N providers loaded`, so a scope change looked like a no-op.
- Evidence (Verve, 2026-11-30): the 20:33:42 reload loaded `cloudflare` with the new `email-routing-probe` scope; the daemon was still restarted 26 s later because nothing said the scope had landed, and Cortex issue 204d4ea2 recorded it as a recurrence.
- Reload now returns `providers_changed`, `scopes_added`, `scopes_removed` and `scopes_edited`; the CLI prints `changed: cloudflare (scopes +email-routing-probe)` (`~name` for a scope whose definition changed, `(settings)` for a non-scope provider edit), or `no provider config changes since the last load` when nothing changed.
- The response always carries `config_diff: true`; the CLI says "no provider config changes" only when it is present, so a new CLI talking to an old daemon (binary swapped, daemon not yet restarted) says the daemon predates change reporting instead of falsely claiming nothing changed (review finding on #35).
- Tests: scope add/remove on an existing cloudflare provider (applied, reported, its cache evicted, others kept), a non-scope edit, no-change, and an invalid config keeping the running scopes.

## 2026-11-07

### No-deploy alert pause

- `Notifier.Send` now checks `~/.local/state/wicket/notify-paused` (override `WICKET_PAUSE_FILE`) on every send and skips the ntfy POST while it is in force: empty, `indefinite`, or a future ISO-8601 time (no zone = UTC). Past, unparseable, bare numbers like `12345`, missing or unreadable files fail open. Same shape as provisioning's `scripts/lib/notify-pause.sh`; standing rule: alert senders must be pausable without a redeploy.
- The pause check runs before the rate limiter, so a suppressed send never records `lastSent` and the first event after resume alerts at once.
- Docs: README.md "Pausing alerts (no deploy)" (README.md is new). The running daemon picks this up only after the next normal `make install`; until then the installed binary has no pause.

## 2026-10-08

### `make install` detects the host class

- Wicket deliberately runs two ways: **server** (Wiles: system LaunchDaemon `system/com.1507.wicket`, `/usr/local/bin/wicket`, `~/.local/bin/wicket` symlinked to it) and **workstation** (Verve: user LaunchAgent `gui/<uid>/com.1507.wicket`, `~/.local/bin/wicket` as a real file). The Makefile assumed server, so `make install` failed on Verve with `cp: /usr/local/bin/wicket: Permission denied`.
- `HOST_CLASS` is now detected from whichever launchd job is loaded (override with `HOST_CLASS=server|workstation`). Install refuses when neither is loaded, or when the target path is a symlink. `make host-class` prints the plan.
- The binary swap (and rollback) is now copy-to-`.new` then `mv`, so the running executable's inode is never overwritten in place.
- Gotcha found while testing: `make -n install` is NOT a dry run here. The recipe contains `$(MAKE)`, so make executes it. Use `make host-class`.

## 2026-04-07

### Project Created

- Wrote initial SPEC.md with full architecture, provider definitions, protocol spec, security model, CLI interface, config format, and project structure
- Providers specified: Cloudflare (short-lived), GitHub App (installation tokens), Tailscale OAuth, Zoho OAuth, passthrough (HA, SwitchBot, etc.)
- Language: Go (static binary, Unix socket support, cross-compile friendly)
- Depends on coffer (SOPS+age vault) for root credential storage
- Integration options: shell `$()` capture, MCP server, or custom Claude Code command

### Initial Implementation (feat/initial-implementation branch)

- Scaffolded full Go project with `go mod init github.com/1507-systems/wicket`
- Built all core packages:
  - `cmd/wicket/main.go`: CLI entry point with subcommands (start, stop, status, get, lock, unlock, audit, providers, version)
  - `internal/daemon/daemon.go`: Unix socket server with connection handling, signal-based shutdown, idle timeout, PID file management
  - `internal/daemon/auth.go` + platform-specific `auth_darwin.go` / `auth_linux.go`: getpeereid peer authentication using `golang.org/x/sys/unix`
  - `internal/config/config.go`: YAML config parsing with validation for all provider types
  - `internal/coffer/reader.go`: Shells out to `coffer get/set` CLI
  - `internal/provider/provider.go`: TokenProvider interface definition
  - `internal/provider/cloudflare.go`: CF meta-token to short-lived scoped token exchange
  - `internal/provider/github.go`: GitHub App JWT -> installation access token (RS256 signing)
  - `internal/provider/tailscale.go`: OAuth client_credentials flow
  - `internal/provider/zoho.go`: OAuth refresh_token flow with refresh token writeback to coffer
  - `internal/provider/passthrough.go`: Static credential passthrough
  - `internal/protocol/types.go`: JSON request/response types for socket protocol
  - `internal/protocol/client.go`: Unix socket client for CLI commands
  - `internal/audit/audit.go`: Append-only JSON audit log
  - `internal/notify/ntfy.go`: Rate-limited ntfy push notifications for critical failures
- CI: `.github/workflows/ci.yml` with build + vet + test jobs
- Tests: 21 tests passing across config, audit, passthrough, daemon auth, and CLI parsing
- Binary builds to ~10MB static binary
- Fixed: YAML `permissions` key collision between Cloudflare ([]string) and GitHub (map[string]string) by using `gh_permissions` YAML tag for GitHub scopes

### Current State

- Initial implementation complete on `feat/initial-implementation` branch
- All tests pass, `go vet` clean
- GitHub repo created: `1507-systems/wicket` (public)
- Coffer vault exists at `~/dev/coffer/` — prerequisite satisfied

### Next Steps

- Build coffer (SOPS+age vault) so wicket can read credentials
- Integration test with real Cloudflare API
- Implement `unlock` subcommand (re-read coffer after idle-lock)
- Add token caching (return same token if >30% TTL remaining)
- LaunchAgent setup for Wiles and Verve
- MCP server mode (`wicket mcp-server`)
- Optional binary path verification via LOCAL_PEERPID on macOS

## 2026-07-02

### Catch-up (log had gone stale since April)

- Merged to `main` since the last entry: the initial implementation branch, the stdin-secrets/audit-EOF fix (tagged **`v0.1.0-audit-clean`**, 2026-04-13), and the keycard → wicket rename.
- **PR #1** merged 2026-06-04: `fix(security): medium/low hardening (corpus audit)` — added the `allowed_binaries` executable allowlist (`AuthenticatePeerWithBinaries` + per-platform exepath resolution) and provider hardening.
- **PR #2** merged 2026-06-22: `ci: bump actions/checkout v4 -> v5` (Node 24 migration).
- 2026-06-27: CI gained an at-merge Cortex issue closer, iterated to a SHA-pinned call of the shared public `cortex-close` workflow (org policy blocked private `workflow_call`).

### `unlock` subcommand + token caching

- **`wicket unlock`** is now implemented end-to-end: new `unlock` protocol action; the daemon re-reads coffer via `LoadProviders()` (which now builds a fresh registry and swaps it atomically — a partial failure zeros the abandoned providers and leaves the daemon locked), clears the locked flag, and returns `{"status":"unlocked","providers_loaded":N}`. Coffer decryption is delegated to the coffer CLI; if the vault needs an interactive passphrase, unlock fails, the daemon stays locked, and an ntfy alert fires (per SPEC "Coffer locked/unreadable"). Provider registry access is now guarded by an RWMutex since unlock swaps it at runtime.
- **Token caching** (SPEC "Token Caching"): issued tokens are cached in memory keyed by provider/scope and reused while **>30% of their original TTL** remains; stale entries are evicted and re-minted. Passthrough tokens (no expiry) are never cached, and requests carrying provider-specific `options` bypass the cache in both directions (a token minted under overrides is never reused for a default request, and vice versa). Cache hits are audited like fresh issuances (now including `caller_binary`, which the success path previously omitted). `lock` and shutdown clear the cache so cached token values don't outlive the credentials that minted them.
- Tests: 31 → 43 (`tokenCache` threshold/eviction/keying/clear, lock/unlock state machine, cache wiring through `handleGet` via `net.Pipe`, options-bypass, locked-daemon `LOCKED` code). Also fixed a macOS-only pre-existing failure: long `t.TempDir()` paths overflow the 104-byte `sun_path` limit in the daemon socket tests (`bind: invalid argument`); socket tests now use a short `os.MkdirTemp` dir.
- `go build`, `go vet`, `go test -race ./...` all clean.

### Next Steps

- Integration test with real Cloudflare API
- LaunchAgent setup for Wiles and Verve (daemon starts locked under launchd; `wicket unlock` now exists for that flow)
- MCP server mode (`wicket mcp-server`) — deliberately deferred, bigger design surface
- Optional binary path verification via LOCAL_PEERPID on macOS — deliberately deferred
- `wicket unlock --auto` (keychain-stored coffer passphrase) once coffer exposes it

## 2026-08-16

### `reload` subcommand (fixes `unlock` not refreshing rotated credentials)

- **Root cause**: a Tailscale OAuth client secret was rotated via `coffer set` while the daemon was running unlocked (its normal steady state — nothing routinely locks it). `wicket unlock` kept serving the stale value across two retry cycles. Traced to `Daemon.Unlock()`'s early-return guard (`if !d.locked.Load() { return nil }`): unlock only calls `LoadProviders()` — the thing that actually shells out to `coffer get` — when transitioning locked → unlocked. Called while already unlocked, it's a documented no-op (see `TestLockUnlockStateMachine`) that never re-reads coffer. Only `wicket stop && wicket start -d` worked, because `cmdStart` unconditionally calls `LoadProviders()`. The help text's claim that unlock "re-reads coffer" was true only for the locked→unlocked transition, not the common case.
- **Fix**: new `reload` protocol action + `wicket reload` CLI command. `Daemon.Reload()` always calls `LoadProviders()` regardless of lock state (erroring with `ErrReloadRequiresUnlock` / `LOCKED` if the daemon happens to be locked — reload deliberately does not implicitly unlock; `Lock` stays a real security boundary). No daemon restart, no socket drop, no other client's connection affected: `LoadProviders()` already built fresh provider instances into a new map and swapped it in atomically under `pmu`.
- **Hardening found along the way**: `LoadProviders()` was never closing the *outgoing* provider map on swap — harmless at startup (empty) and after `Lock()` (already closed), but reload is the first caller that replaces a live, in-use provider set with another live one, so the old (now-superseded, e.g. pre-rotation) credential would sit around unzeroed in an orphaned, unreferenced object rather than being explicitly cleared. Fixed by closing the previous map's providers (best-effort, logged not fatal) right after the swap; every provider's `Close()` is already idempotent so this is a safe no-op on the startup/unlock paths.
- Deliberately left the token cache alone on reload: a cached, still-live short-lived token remains valid regardless of whether the *root* credential that minted it was just rotated (rotating a meta-token doesn't revoke tokens already derived from it) — reload isn't `Lock`, so it doesn't force-evict.
- Tests: 55 passing (was ~43 as of the last log entry, plus PRs #4-#8's untested-in-log work) — 7 new: a real coffer round-trip via a fake `coffer` executable installed on `PATH` for the test (proves a rotated vault value is actually picked up, and that reload doesn't disturb providers whose value didn't change), a superseded-instance-is-closed check, locked-daemon behavior (both `Reload()` and `handleReload`), the wire response, and cache-survives-reload.
- Docs: `SPEC.md` gained `### Action: unlock` (previously undocumented) and `### Action: reload` sections, the CLI table, and the `action` field's value list (which had been missing `unlock` too). `wicket help` output updated.
- `gofmt`, `go vet`, `go build ./...`, `go test ./... -race` all clean.
- Deployed via `make install` (verify-or-rollback path already in the Makefile); live regression-tested against the real coffer vault using a low-risk round-tripped value, confirming `wicket reload` (not a restart) served the new value on the next `wicket get`. See Cortex `ext:feedback_wicket_unlock_does_not_refresh_cache` for the incident this closes out.

## 2026-10-17

### Socket opens before the startup provider load (boot race fix)

- **Problem**: `wicket start` loaded every provider (~93, one `coffer get` / sops decrypt each, serially) *before* creating the socket. On a cold boot that took 54-93s, made worse on Verve by the LaunchAgent's `ProcessType=Background` throttling. The Claude Code MCP headers helpers (`provisioning/ai/bin/cortex-mcp-headers`, `github-mcp-headers`) ask wicket on connect and return `{}` when it is unreachable, so a session started in that window got no Authorization header, a 401, and a dead Cortex MCP for the whole session.
- **Fix**: new `Daemon.RunWithStartupLoad()` (used by `wicket start`) listens and writes the PID file first, then loads providers in the background. Requests arriving during the load wait on a ready channel for up to `protocol.StartupWait` (120s) and are then served normally; on timeout or shutdown they get `INTERNAL_ERROR`. A failed startup load is still fatal (waiters get `INTERNAL_ERROR`, `Run` returns the error, the process exits 1). The idle timer is armed only once ready, so it can never lock mid-load. `Run()` keeps its old meaning (providers already loaded) for tests and other callers.
- **Client deadline**: the client's default timeout is 5s, shorter than a cold load. While holding a request the daemon writes `protocol.LoadingMarker` (a lone `\n`, skipped by any JSON decoder) before the response; `protocol.Client.Send` peeks for it and extends its deadline by `StartupWait`. A hung daemon still times out in 5s; older clients ignore the marker.
- **Parallel load**: `LoadProviders` now initializes providers with a bounded pool of 4 workers (`providerLoadWorkers`), then applies results in name order, so skip-on-missing-credential and abandon-on-error semantics are unchanged (on abandon, every successfully built provider is closed).
- Tests: `startup_test.go` (socket exists while the load is gated, an early get with a 300ms client timeout is held and then served, post-startup get is unaffected, startup failure answers waiters and stops the daemon, worker-pool load of 13 providers). `gofmt`, `go vet`, `go test -race ./...` clean.
- Companion provisioning change: Verve LaunchAgent `ProcessType` Background -> Interactive, and the MCP headers helpers poll for wicket readiness before giving up.
