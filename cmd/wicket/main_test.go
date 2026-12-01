package main

import (
	"strings"
	"testing"

	"github.com/1507-systems/wicket/internal/protocol"
)

func TestParseProviderScope(t *testing.T) {
	tests := []struct {
		input    string
		provider string
		scope    string
		wantErr  bool
	}{
		{"cloudflare/dns", "cloudflare", "dns", false},
		{"github/repos", "github", "repos", false},
		{"homeassistant/token", "homeassistant", "token", false},
		{"a/b", "a", "b", false},
		// Invalid formats
		{"nodivider", "", "", true},
		{"/noprovider", "", "", true},
		{"noscope/", "", "", true},
		{"", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			parts := strings.SplitN(tt.input, "/", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				if !tt.wantErr {
					t.Errorf("parsing %q failed unexpectedly", tt.input)
				}
				return
			}

			if tt.wantErr {
				t.Errorf("parsing %q should have failed", tt.input)
				return
			}

			if parts[0] != tt.provider {
				t.Errorf("provider = %q, want %q", parts[0], tt.provider)
			}
			if parts[1] != tt.scope {
				t.Errorf("scope = %q, want %q", parts[1], tt.scope)
			}
		})
	}
}

func TestWantsHelp(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"github-gh-cli/token"}, false},
		{[]string{"--limit", "5"}, false},
		{[]string{"--help"}, true},
		{[]string{"-h"}, true},
		{[]string{"help"}, true},
		{[]string{"-d", "--help"}, true},
	}
	for _, c := range cases {
		if got := wantsHelp(c.args); got != c.want {
			t.Errorf("wantsHelp(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

func TestScopeChangeSummary(t *testing.T) {
	cases := []struct {
		added, removed []string
		want           string
	}{
		{[]string{"email-routing-probe"}, nil, " (scopes +email-routing-probe)"},
		{[]string{"a"}, []string{"b"}, " (scopes +a -b)"},
		{nil, nil, " (settings)"},
	}
	for _, c := range cases {
		if got := scopeChangeSummary(c.added, c.removed, nil); got != c.want {
			t.Errorf("scopeChangeSummary(%v, %v) = %q, want %q", c.added, c.removed, got, c.want)
		}
	}
	if got := scopeChangeSummary(nil, nil, []string{"read"}); got != " (scopes ~read)" {
		t.Errorf("edited scope summary = %q, want \" (scopes ~read)\"", got)
	}
}

// An older daemon never sends config_diff; the CLI must not then claim
// "no changes" (a real scope edit would be misreported).
func TestNoChangeLine(t *testing.T) {
	old := &protocol.ReloadResponse{Status: "reloaded", ProvidersLoaded: 3}
	if got := noChangeLine(old); strings.HasPrefix(got, "no provider config changes") || got == "" {
		t.Errorf("old daemon response: %q, want a does-not-report line", got)
	}
	cur := &protocol.ReloadResponse{Status: "reloaded", ProvidersLoaded: 3, ConfigDiff: true}
	if got := noChangeLine(cur); !strings.HasPrefix(got, "no provider config changes") {
		t.Errorf("current daemon, nothing changed: %q", got)
	}
	cur.ProvidersChanged = []string{"cf"}
	if got := noChangeLine(cur); got != "" {
		t.Errorf("changes reported but closing line = %q", got)
	}
}

func TestParseGetArgs(t *testing.T) {
	target, opts, err := parseGetArgs([]string{"cloudflare/fleet-read"})
	if err != nil || target != "cloudflare/fleet-read" || opts != nil {
		t.Fatalf("plain: %q %v %v; want no options so the request stays cacheable", target, opts, err)
	}
	target, opts, err = parseGetArgs([]string{"--long-lived", "cloudflare-ci/deploy", "--ttl", "720h"})
	if err != nil || target != "cloudflare-ci/deploy" || opts["long_lived"] != true || opts["ttl"] != "720h" {
		t.Fatalf("flags: %q %v %v", target, opts, err)
	}
	_, opts, err = parseGetArgs([]string{"--long-lived", "--consumer", "gh:o/r", "a/b"})
	if err != nil || opts["consumer"] != "gh:o/r" {
		t.Fatalf("--consumer: %v %v", opts, err)
	}
	if _, opts, _ = parseGetArgs([]string{"--consumer=worker:x", "a/b"}); opts["consumer"] != "worker:x" {
		t.Fatalf("--consumer=: %v", opts)
	}
	if _, opts, _ = parseGetArgs([]string{"--ttl=5m", "a/b"}); opts["ttl"] != "5m" {
		t.Fatalf("--ttl=: %v", opts)
	}
	for _, bad := range [][]string{{}, {"--ttl"}, {"--consumer"}, {"--bogus", "a/b"}, {"a/b", "c/d"}} {
		if _, _, err := parseGetArgs(bad); err == nil {
			t.Errorf("parseGetArgs(%q) accepted bad input", bad)
		}
	}
}
