// Package main is the CLI entry point for wicket, a credential broker daemon.
// The wicket binary acts as both the daemon and the client. The first argument
// determines the subcommand: start, stop, status, get, lock, unlock, reload,
// retire, revoke, tokens, audit, providers, version.
package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/1507-systems/wicket/internal/config"
	"github.com/1507-systems/wicket/internal/daemon"
	"github.com/1507-systems/wicket/internal/protocol"
)

// Version is set at build time via -ldflags.
var Version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	subcmd := os.Args[1]

	// `wicket <cmd> --help` must print help and change nothing. Before this,
	// subcommands ignored the flag, so `wicket unlock --help` really unlocked.
	if wantsHelp(os.Args[2:]) {
		printUsage()
		return
	}

	switch subcmd {
	case "start":
		cmdStart()
	case "stop":
		cmdStop()
	case "status":
		cmdStatus()
	case "get":
		cmdGet()
	case "lock":
		cmdLock()
	case "unlock":
		cmdUnlock()
	case "reload":
		cmdReload()
	case "retire":
		cmdRetire()
	case "revoke":
		cmdRevoke()
	case "tokens":
		cmdTokens()
	case "audit":
		cmdAudit()
	case "providers":
		cmdProviders()
	case "version":
		fmt.Fprintf(os.Stdout, "wicket %s\n", Version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "wicket: unknown command %q\n", subcmd)
		printUsage()
		os.Exit(1)
	}
}

// wantsHelp reports whether any argument after the subcommand asks for help.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			return true
		}
	}
	return false
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `wicket -- local credential broker daemon

Usage:
  wicket start [-d] [-c config]     Start the daemon (foreground or -d for background)
  wicket stop                       Stop the running daemon
  wicket status                     Show daemon status
  wicket get <provider>/<scope>     Request a scoped token (token printed to stdout)
      [--ttl D]                     ...with a TTL shorter than the provider default
      [--long-lived --consumer NAME] ...minting a long-lived (>24h, max 90d) Cloudflare
                                    token for ONE standing secret (e.g. gh:OWNER/REPO);
                                    nothing is revoked until you run 'wicket retire'
  wicket retire <provider>/<scope> --consumer NAME
                                    After pushing the newest long-lived token to NAME,
                                    revoke the older ones this host minted for NAME
  wicket revoke <provider> --id ID --name NAME
                                    Revoke ONE Cloudflare token that predates the
                                    ledger, after proving it has no consumers. NAME
                                    must be its exact current name. Refuses the
                                    minter, unretired ledger tokens and tokens used
                                    in the last 24h
  wicket tokens <provider> [--json] List the Cloudflare user tokens the provider's root
                                    credential sees (ids, names, expiry, last used; never values;
                                    mints nothing). Counts against the ~50-token cap
  wicket lock                       Immediately lock the daemon
  wicket unlock                     Unlock the daemon (re-reads coffer if it was locked)
  wicket reload                     Re-read config.yaml + coffer in place (requires unlocked)
  wicket audit [--limit N]          Show recent audit log entries
  wicket providers                  List configured providers
  wicket version                    Print version info
  wicket help                       Show this help (so does <command> --help or -h)

Exit codes:
  0  success
  1  error
  2  daemon locked
`)
}

// cmdStart runs the daemon. With -d it daemonizes; otherwise runs in foreground.
func cmdStart() {
	configPath := ""
	daemonize := false

	for i := 2; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-d":
			daemonize = true
		case "-c", "--config":
			if i+1 < len(os.Args) {
				configPath = os.Args[i+1]
				i++
			} else {
				fatal("--config requires a path argument")
			}
		default:
			fatal("unknown flag: %s", os.Args[i])
		}
	}

	if daemonize {
		// Re-exec ourselves without -d, running in the background
		args := []string{"start"}
		if configPath != "" {
			args = append(args, "-c", configPath)
		}
		cmd := exec.Command(os.Args[0], args...)
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Setsid: true,
		}
		if err := cmd.Start(); err != nil {
			fatal("failed to daemonize: %v", err)
		}
		fmt.Fprintf(os.Stderr, "wicket daemon started (PID %d)\n", cmd.Process.Pid)
		return
	}

	// Set up structured logging to stderr
	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	slog.SetDefault(slog.New(handler))

	cfg, err := config.Load(configPath)
	if err != nil {
		fatal("failed to load config: %v", err)
	}

	d, err := daemon.New(cfg)
	if err != nil {
		fatal("failed to create daemon: %v", err)
	}

	// Open the socket first, then load providers (reads credentials from
	// coffer); requests that arrive during the load wait for it. A failed
	// load is still fatal. Run blocks until shutdown.
	if err := d.RunWithStartupLoad(); err != nil {
		fatal("daemon error: %v", err)
	}
}

// cmdStop sends SIGTERM to the running daemon.
func cmdStop() {
	pidFile := config.DefaultPIDPath()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		fatal("no running daemon found (cannot read PID file %s): %v", pidFile, err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		fatal("invalid PID in %s: %v", pidFile, err)
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		fatal("cannot find process %d: %v", pid, err)
	}

	if err := process.Signal(syscall.SIGTERM); err != nil {
		fatal("failed to send SIGTERM to PID %d: %v", pid, err)
	}

	fmt.Fprintf(os.Stderr, "wicket: sent SIGTERM to PID %d\n", pid)
}

// cmdGet requests a token from the daemon and prints it to stdout.
func cmdGet() {
	target, opts, err := parseGetArgs(os.Args[2:])
	if err != nil {
		fatal("%v", err)
	}

	parts := strings.SplitN(target, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		fatal("invalid format: expected <provider>/<scope>, got %q", target)
	}

	providerName := parts[0]
	scope := parts[1]

	client := protocol.NewClient(config.DefaultSocketPath())
	raw, err := client.SendAndCheck(&protocol.Request{
		Action:   "get",
		Provider: providerName,
		Scope:    scope,
		Options:  opts,
	})
	if err != nil {
		// Check if it's a LOCKED error for exit code 2
		if strings.Contains(err.Error(), protocol.ErrLocked) {
			fmt.Fprintf(os.Stderr, "wicket: daemon is locked\n")
			os.Exit(2)
		}
		fatal("failed to get token: %v", err)
	}

	var resp protocol.Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse response: %v", err)
	}

	// Print ONLY the token to stdout (for $() capture)
	fmt.Print(resp.Token)
	if resp.Type == "long-lived" {
		// stderr only: stdout stays exactly the token for $() capture.
		exp := "unknown"
		if resp.ExpiresAt != nil {
			exp = resp.ExpiresAt.Format("2006-01-02")
		}
		fmt.Fprintf(os.Stderr, "\nwicket: long-lived token for consumer %v (expires %s). Nothing was revoked.\n"+
			"wicket: once this value is in that consumer, revoke this host's older ones for it with:\n"+
			"wicket:   wicket retire %s/%s --consumer %v\n",
			opts["consumer"], exp, providerName, scope, opts["consumer"])
	}
}

// cmdRetire retires the older long-lived tokens for one consumer.
func cmdRetire() {
	target, opts, err := parseGetArgs(os.Args[2:])
	if err != nil {
		fatal("%v", err)
	}
	consumer, _ := opts["consumer"].(string)
	if consumer == "" || len(opts) != 1 {
		fatal("usage: wicket retire <provider>/<scope> --consumer NAME")
	}
	parts := strings.SplitN(target, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		fatal("invalid format: expected <provider>/<scope>, got %q", target)
	}
	client := protocol.NewClient(config.DefaultSocketPath())
	client.Timeout = protocol.LoadTimeout
	raw, err := client.SendAndCheck(&protocol.Request{
		Action: "retire", Provider: parts[0], Scope: parts[1],
		Options: map[string]any{protocol.RetireRequestConsumer: consumer},
	})
	if err != nil {
		if strings.Contains(err.Error(), protocol.ErrLocked) {
			fmt.Fprintf(os.Stderr, "wicket: daemon is locked; run 'wicket unlock' first\n")
			os.Exit(2)
		}
		fatal("retire failed: %v", err)
	}
	var resp protocol.RetireResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("could not parse response: %v", err)
	}
	if len(resp.Retired) == 0 {
		fmt.Println("nothing to retire: this host holds at most one long-lived token for that consumer")
		return
	}
	for _, t := range resp.Retired {
		state := "revoked"
		if !t.Revoked {
			state = "retired, revoke pending (hourly groom retries)"
		}
		fmt.Printf("%s  %s  %s\n", t.ID, t.Name, state)
	}
}

// cmdRevoke revokes one Cloudflare token by id and exact name.
func cmdRevoke() {
	var providerName, id, name string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "--id" || a == "--name") && i+1 < len(args):
			if a == "--id" {
				id = args[i+1]
			} else {
				name = args[i+1]
			}
			i++
		case strings.HasPrefix(a, "-") || providerName != "":
			fatal("usage: wicket revoke <provider> --id ID --name NAME")
		default:
			providerName = a
		}
	}
	if providerName == "" || id == "" || name == "" {
		fatal("usage: wicket revoke <provider> --id ID --name NAME")
	}
	client := protocol.NewClient(config.DefaultSocketPath())
	client.Timeout = 30 * time.Second
	raw, err := client.SendAndCheck(&protocol.Request{
		Action: "revoke", Provider: providerName,
		Options: map[string]any{protocol.RevokeRequestID: id, protocol.RevokeRequestName: name},
	})
	if err != nil {
		if strings.Contains(err.Error(), protocol.ErrLocked) {
			fmt.Fprintf(os.Stderr, "wicket: daemon is locked; run 'wicket unlock' first\n")
			os.Exit(2)
		}
		fatal("revoke failed: %v", err)
	}
	var resp protocol.RevokeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("could not parse response: %v", err)
	}
	fmt.Printf("%s  %s  revoked\n", resp.ID, resp.Name)
}

// cmdTokens lists Cloudflare user tokens (metadata only) without minting.
func cmdTokens() {
	var providerName string
	asJSON := false
	for _, a := range os.Args[2:] {
		switch {
		case a == "--json":
			asJSON = true
		case strings.HasPrefix(a, "-") || providerName != "":
			fatal("usage: wicket tokens <provider> [--json]")
		default:
			providerName = a
		}
	}
	if providerName == "" {
		fatal("usage: wicket tokens <provider> [--json]")
	}
	client := protocol.NewClient(config.DefaultSocketPath())
	client.Timeout = 30 * time.Second
	raw, err := client.SendAndCheck(&protocol.Request{Action: "tokens", Provider: providerName})
	if err != nil {
		if strings.Contains(err.Error(), protocol.ErrLocked) {
			fmt.Fprintf(os.Stderr, "wicket: daemon is locked; run 'wicket unlock' first\n")
			os.Exit(2)
		}
		fatal("tokens failed: %v", err)
	}
	var resp protocol.TokensResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("could not parse response: %v", err)
	}
	if asJSON {
		b, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, t := range resp.Tokens {
		mark := ""
		if t.Ledgered {
			mark = "  ledger consumer=" + t.Consumer
			if t.Retired {
				mark += " retired"
			}
		}
		// Cloudflare always sends issued_on, so an empty IssuedOn means the
		// daemon predates these fields: show "unknown", never "never-used",
		// so a stale daemon cannot make live tokens look idle.
		used := t.LastUsedOn
		switch {
		case t.IssuedOn == "":
			used = "unknown"
		case used == "":
			used = "never-used"
		}
		fmt.Printf("%s  %-8s  %-25s  %-25s  %s%s\n", t.ID, t.Status, t.ExpiresOn, used, t.Name, mark)
	}
	more := ""
	if !resp.Complete {
		more = " (incomplete: Cloudflare reported more than one page)"
	}
	fmt.Fprintf(os.Stderr, "wicket: %d tokens%s\n", len(resp.Tokens), more)
}

// parseGetArgs parses `get [--long-lived] [--ttl DURATION] <provider>/<scope>`
// (flags in any position). It returns the target and the request options, nil
// when no flag was given so the request stays cacheable.
//
//	--long-lived  authorize minting a long-lived (>24h) Cloudflare token for a
//	              standing secret; it supersedes the previous one this host
//	              minted for the scope, which the daemon revokes after a grace
//	              period. Without it, long-TTL scopes refuse to mint.
//	--ttl D       ask for a shorter TTL than the provider default.
func parseGetArgs(args []string) (string, map[string]any, error) {
	const usage = "usage: wicket get [--long-lived --consumer NAME] [--ttl DURATION] <provider>/<scope>"
	var target string
	var opts map[string]any
	set := func(k string, v any) {
		if opts == nil {
			opts = map[string]any{}
		}
		opts[k] = v
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--long-lived":
			set("long_lived", true)
		case a == "--consumer":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--consumer requires a name (e.g. gh:OWNER/REPO)\n%s", usage)
			}
			set("consumer", args[i+1])
			i++
		case strings.HasPrefix(a, "--consumer="):
			set("consumer", strings.TrimPrefix(a, "--consumer="))
		case a == "--ttl":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--ttl requires a duration (e.g. 15m)\n%s", usage)
			}
			set("ttl", args[i+1])
			i++
		case strings.HasPrefix(a, "--ttl="):
			set("ttl", strings.TrimPrefix(a, "--ttl="))
		case strings.HasPrefix(a, "-"):
			return "", nil, fmt.Errorf("unknown flag %q\n%s", a, usage)
		default:
			if target != "" {
				return "", nil, fmt.Errorf("more than one <provider>/<scope> given\n%s", usage)
			}
			target = a
		}
	}
	if target == "" {
		return "", nil, fmt.Errorf("%s", usage)
	}
	return target, opts, nil
}

// cmdStatus shows the daemon's current status.
func cmdStatus() {
	client := protocol.NewClient(config.DefaultSocketPath())
	raw, err := client.SendAndCheck(&protocol.Request{Action: "status"})
	if err != nil {
		fatal("failed to get status: %v", err)
	}

	var resp protocol.StatusResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse status response: %v", err)
	}

	// Pretty-print status to stderr (status is informational, not for capture)
	fmt.Fprintf(os.Stderr, "Status:           %s\n", resp.Status)
	fmt.Fprintf(os.Stderr, "Locked:           %v\n", resp.Locked)
	fmt.Fprintf(os.Stderr, "Uptime:           %ds\n", resp.UptimeSeconds)
	fmt.Fprintf(os.Stderr, "Providers loaded: %d\n", resp.ProvidersLoaded)
	fmt.Fprintf(os.Stderr, "Tokens issued:    %d\n", resp.TokensIssued)
	if resp.LastRequest != nil {
		fmt.Fprintf(os.Stderr, "Last request:     %s\n", resp.LastRequest.Format("2006-01-02 15:04:05"))
	} else {
		fmt.Fprintf(os.Stderr, "Last request:     none\n")
	}
}

// cmdLock sends a lock command to the daemon.
func cmdLock() {
	client := protocol.NewClient(config.DefaultSocketPath())
	_, err := client.SendAndCheck(&protocol.Request{Action: "lock"})
	if err != nil {
		fatal("failed to lock daemon: %v", err)
	}
	fmt.Fprintf(os.Stderr, "wicket: daemon locked\n")
}

// cmdUnlock asks the daemon to re-read coffer credentials, rebuild its
// provider registry, and clear the locked state. Decryption is delegated to
// the coffer CLI in the daemon process; if the vault needs an interactive
// passphrase, unlock fails and the daemon stays locked.
//
// NOTE: if the daemon is already unlocked (its normal steady state -- an
// idle timeout or explicit `wicket lock` is the only thing that locks it),
// this is a no-op: it does NOT re-read coffer. That means it will NOT pick
// up a `coffer set` rotation made while the daemon was already unlocked.
// Use `wicket reload` for that -- it always re-reads coffer regardless of
// lock state (erroring out only if the daemon happens to be locked).
func cmdUnlock() {
	client := protocol.NewClient(config.DefaultSocketPath())
	client.Timeout = protocol.LoadTimeout
	raw, err := client.SendAndCheck(&protocol.Request{Action: "unlock"})
	if err != nil {
		fatal("failed to unlock daemon: %v", err)
	}

	var resp protocol.UnlockResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse unlock response: %v", err)
	}

	fmt.Fprintf(os.Stderr, "wicket: daemon unlocked (%d providers loaded)\n", resp.ProvidersLoaded)
}

// cmdReload asks the daemon to re-read config.yaml and every configured
// provider's credential(s) from coffer, and rebuild the provider registry in
// place -- no daemon restart, no socket drop, no other client losing its
// connection. Use it after `coffer set` rotates a value, and after a config
// change (a provider or scope added, removed or edited): both apply live.
// Only top-level settings (socket path, allowed binaries, audit log...) still
// need a restart, and the daemon logs a warning naming them.
//
// It prints what the config change did, including scopes added to or removed
// from an existing provider, or says plainly that no provider config changed
// (so a render that never reached config.yaml is visible, not silent).
//
// Reload requires the daemon to be unlocked. If it's locked, this fails
// with exit code 2 (same as a locked `get`); run `wicket unlock` first.
func cmdReload() {
	client := protocol.NewClient(config.DefaultSocketPath())
	client.Timeout = protocol.LoadTimeout
	raw, err := client.SendAndCheck(&protocol.Request{Action: "reload"})
	if err != nil {
		if strings.Contains(err.Error(), protocol.ErrLocked) {
			fmt.Fprintf(os.Stderr, "wicket: daemon is locked; run 'wicket unlock' first\n")
			os.Exit(2)
		}
		fatal("failed to reload daemon: %v", err)
	}

	var resp protocol.ReloadResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse reload response: %v", err)
	}

	fmt.Fprintf(os.Stderr, "wicket: daemon reloaded (%d providers loaded)\n", resp.ProvidersLoaded)
	if len(resp.ProvidersAdded) > 0 {
		fmt.Fprintf(os.Stderr, "wicket: added: %s\n", strings.Join(resp.ProvidersAdded, ", "))
	}
	if len(resp.ProvidersRemoved) > 0 {
		fmt.Fprintf(os.Stderr, "wicket: removed: %s\n", strings.Join(resp.ProvidersRemoved, ", "))
	}
	for _, name := range resp.ProvidersChanged {
		fmt.Fprintf(os.Stderr, "wicket: changed: %s%s\n", name, scopeChangeSummary(resp.ScopesAdded[name], resp.ScopesRemoved[name], resp.ScopesEdited[name]))
	}
	if len(resp.ProvidersSkipped) > 0 {
		fmt.Fprintf(os.Stderr, "wicket: skipped, credential not in coffer: %s\n", strings.Join(resp.ProvidersSkipped, ", "))
	}
	if line := noChangeLine(&resp); line != "" {
		fmt.Fprintf(os.Stderr, "wicket: %s\n", line)
	}
}

// noChangeLine returns the closing line when the reload reported no provider
// added, removed or changed. It only claims "no changes" when the daemon said
// it compared configs (config_diff); an older daemon, such as one still
// running after `make install` swapped the binary but before the restart,
// never sends that field, and a real scope edit must not then be reported as
// "no changes".
func noChangeLine(resp *protocol.ReloadResponse) string {
	if len(resp.ProvidersAdded) > 0 || len(resp.ProvidersRemoved) > 0 || len(resp.ProvidersChanged) > 0 {
		return ""
	}
	if !resp.ConfigDiff {
		return "the running daemon does not report config changes (it predates this binary; restart it to get change reporting)"
	}
	return "no provider config changes since the last load (credentials re-read)"
}

// scopeChangeSummary renders " (scopes +a -b ~c)" for a changed provider
// (+ added, - removed, ~ same name with an edited definition), or
// " (settings)" when no scope changed (some other provider field did).
func scopeChangeSummary(added, removed, edited []string) string {
	var parts []string
	for _, s := range added {
		parts = append(parts, "+"+s)
	}
	for _, s := range removed {
		parts = append(parts, "-"+s)
	}
	for _, s := range edited {
		parts = append(parts, "~"+s)
	}
	if len(parts) == 0 {
		return " (settings)"
	}
	return " (scopes " + strings.Join(parts, " ") + ")"
}

// cmdAudit shows recent audit log entries.
func cmdAudit() {
	limit := 20

	for i := 2; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--limit":
			if i+1 < len(os.Args) {
				n, err := strconv.Atoi(os.Args[i+1])
				if err != nil {
					fatal("invalid --limit value: %v", err)
				}
				limit = n
				i++
			} else {
				fatal("--limit requires a number")
			}
		}
	}

	client := protocol.NewClient(config.DefaultSocketPath())
	raw, err := client.SendAndCheck(&protocol.Request{
		Action:  "audit",
		Options: map[string]any{"limit": float64(limit)},
	})
	if err != nil {
		fatal("failed to get audit log: %v", err)
	}

	var resp protocol.AuditResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse audit response: %v", err)
	}

	// Pretty-print audit entries
	for _, entry := range resp.Entries {
		status := "OK"
		if !entry.Success {
			status = "FAIL"
		}
		fmt.Fprintf(os.Stderr, "[%s] %s %s/%s pid=%d uid=%d %s",
			entry.Timestamp.Format("2006-01-02 15:04:05"),
			status,
			entry.Provider,
			entry.Scope,
			entry.CallerPID,
			entry.CallerUID,
			entry.TokenType,
		)
		if entry.Consumer != "" {
			fmt.Fprintf(os.Stderr, " consumer=%q", entry.Consumer)
		}
		if len(entry.TokenIDs) > 0 {
			fmt.Fprintf(os.Stderr, " token_ids=%q", strings.Join(entry.TokenIDs, ","))
		}
		if entry.Error != "" {
			fmt.Fprintf(os.Stderr, " error=%s", entry.Error)
		}
		fmt.Fprintln(os.Stderr)
	}
}

// cmdProviders lists all configured providers and their health.
func cmdProviders() {
	client := protocol.NewClient(config.DefaultSocketPath())
	raw, err := client.SendAndCheck(&protocol.Request{Action: "providers"})
	if err != nil {
		fatal("failed to get providers: %v", err)
	}

	var resp protocol.ProvidersResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		fatal("failed to parse providers response: %v", err)
	}

	for _, p := range resp.Providers {
		health := "healthy"
		if !p.Healthy {
			health = "UNHEALTHY"
		}
		fmt.Fprintf(os.Stderr, "%-20s %-16s %s  scopes: %s\n",
			p.Name, p.Type, health, strings.Join(p.Scopes, ", "))
	}
}

// fatal prints an error message to stderr and exits with code 1.
func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "wicket: "+format+"\n", args...)
	os.Exit(1)
}
