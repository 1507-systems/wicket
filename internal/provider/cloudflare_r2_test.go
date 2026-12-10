package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// R2 bucket scoping: a scope with r2_buckets must produce a token whose only
// resources are those buckets, and scopes without it must be unchanged.

const testAcct = "1bc602ff7462b84393caf09302a19b29"

func TestValidR2Bucket(t *testing.T) {
	good := []string{
		testAcct + "_default_ph-releases",
		testAcct + "_eu_my-eu-bucket",
		testAcct + "_fedramp_abc",
		testAcct + "_default_" + strings.Repeat("a", 63),
	}
	for _, s := range good {
		if !ValidR2Bucket(s) {
			t.Errorf("ValidR2Bucket(%q) = false, want true", s)
		}
	}
	bad := []string{
		"",
		"ph-releases",                // bare bucket name
		testAcct + "_ph-releases",    // no jurisdiction
		testAcct + "_us_ph-releases", // unknown jurisdiction
		strings.ToUpper(testAcct) + "_default_ph",                            // uppercase account id
		testAcct[:31] + "_default_ph-releases",                               // short account id
		testAcct + "_default_ab",                                             // bucket too short
		testAcct + "_default_" + strings.Repeat("a", 64),                     // too long
		testAcct + "_default_-ph",                                            // leading hyphen
		testAcct + "_default_ph-",                                            // trailing hyphen
		testAcct + "_default_Ph-releases",                                    // uppercase bucket
		testAcct + "_default_ph_releases",                                    // underscore in bucket
		testAcct + "_default_*",                                              // wildcard
		testAcct + "_default_ph releases",                                    // space
		testAcct + "_default_ph-releases\n",                                  // trailing newline
		"com.cloudflare.edge.r2.bucket." + testAcct + "_default_ph-releases", // full resource key
	}
	for _, s := range bad {
		if ValidR2Bucket(s) {
			t.Errorf("ValidR2Bucket(%q) = true, want false", s)
		}
	}
}

func TestValidateCloudflareScope(t *testing.T) {
	b := testAcct + "_default_ph-releases"
	cases := []struct {
		name    string
		scope   CloudflareScope
		wantErr string
	}{
		{"no buckets, zones", CloudflareScope{ZoneIDs: []string{"*"}}, ""},
		{"no buckets, accounts", CloudflareScope{AccountIDs: []string{testAcct}}, ""},
		{"one bucket", CloudflareScope{R2Buckets: []string{b}}, ""},
		{"two buckets", CloudflareScope{R2Buckets: []string{b, testAcct + "_default_other"}}, ""},
		{"bucket + zone", CloudflareScope{R2Buckets: []string{b}, ZoneIDs: []string{"z"}}, "cannot be combined"},
		{"bucket + account", CloudflareScope{R2Buckets: []string{b}, AccountIDs: []string{testAcct}}, "cannot be combined"},
		{"malformed", CloudflareScope{R2Buckets: []string{"ph-releases"}}, "is not <ACCOUNT_ID>"},
		{"duplicate", CloudflareScope{R2Buckets: []string{b, b}}, "listed twice"},
	}
	for _, tc := range cases {
		err := ValidateCloudflareScope(tc.scope)
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error = %v, want one containing %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestBuildCFPoliciesR2BucketsOnly(t *testing.T) {
	scope := CloudflareScope{
		Permissions: []string{"2efd5506f9c8494dacb1fa10a3e7d5b6"},
		R2Buckets:   []string{testAcct + "_default_ph-releases"},
	}
	got := buildCFPolicies(scope)
	want := []map[string]any{{
		"effect":            "allow",
		"permission_groups": []map[string]any{{"id": "2efd5506f9c8494dacb1fa10a3e7d5b6"}},
		"resources": map[string]string{
			"com.cloudflare.edge.r2.bucket." + testAcct + "_default_ph-releases": "*",
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("buildCFPolicies = %#v\nwant %#v", got, want)
	}
}

// Scopes that do not use r2_buckets must build exactly the policy they did
// before the field existed.
func TestBuildCFPoliciesUnchangedWithoutR2Buckets(t *testing.T) {
	scope := CloudflareScope{
		Permissions: []string{"p1", "p2"},
		ZoneIDs:     []string{"*", "zone1"},
		AccountIDs:  []string{testAcct},
	}
	got := buildCFPolicies(scope)
	want := []map[string]any{{
		"effect":            "allow",
		"permission_groups": []map[string]any{{"id": "p1"}, {"id": "p2"}},
		"resources": map[string]string{
			"com.cloudflare.api.account.zone.*":      "*",
			"com.cloudflare.api.account.zone.zone1":  "*",
			"com.cloudflare.api.account." + testAcct: "*",
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("buildCFPolicies = %#v\nwant %#v", got, want)
	}
}

// The mint request a bucket scope sends carries the bucket resource and
// nothing else.
func TestGetTokenSendsBucketResource(t *testing.T) {
	var body struct {
		Policies []struct {
			PermissionGroups []map[string]string `json:"permission_groups"`
			Resources        map[string]string   `json:"resources"`
		} `json:"policies"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/user/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fmt.Fprint(w, `{"success":true,"result":[]}`)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode mint body: %v", err)
		}
		fmt.Fprint(w, `{"success":true,"result":{"id":"tid","value":"cfut_bucket"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := NewCloudflare("cf", "meta-token", 15*time.Minute, CloudflareConfig{Scopes: map[string]CloudflareScope{
		"ph-release": {
			Permissions: []string{"2efd5506f9c8494dacb1fa10a3e7d5b6"},
			R2Buckets:   []string{testAcct + "_default_ph-releases"},
		},
	}})
	c.client = srv.Client()
	c.apiBase = srv.URL

	tok, err := c.GetToken(context.Background(), "ph-release", nil)
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}
	if tok.Value != "cfut_bucket" {
		t.Errorf("token = %q", tok.Value)
	}
	if len(body.Policies) != 1 {
		t.Fatalf("policies = %d, want 1", len(body.Policies))
	}
	wantRes := map[string]string{"com.cloudflare.edge.r2.bucket." + testAcct + "_default_ph-releases": "*"}
	if !reflect.DeepEqual(body.Policies[0].Resources, wantRes) {
		t.Errorf("resources = %v, want %v", body.Policies[0].Resources, wantRes)
	}
}

// A provider built without config validation still refuses a bad scope
// before any network call.
func TestGetTokenRefusesInvalidBucketScope(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := NewCloudflare("cf", "meta-token", 15*time.Minute, CloudflareConfig{Scopes: map[string]CloudflareScope{
		"mixed": {
			Permissions: []string{"2efd5506f9c8494dacb1fa10a3e7d5b6"},
			R2Buckets:   []string{testAcct + "_default_ph-releases"},
			AccountIDs:  []string{testAcct},
		},
	}})
	c.client = srv.Client()
	c.apiBase = srv.URL
	if _, err := c.GetToken(context.Background(), "mixed", nil); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("GetToken error = %v, want a refusal", err)
	}
}

// A scope that names no resources (an empty r2_buckets list, a misspelt key)
// is refused before any network call instead of sending an empty resource set.
func TestGetTokenRefusesScopeWithoutResources(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := NewCloudflare("cf", "meta-token", 15*time.Minute, CloudflareConfig{Scopes: map[string]CloudflareScope{
		"empty": {Permissions: []string{"2efd5506f9c8494dacb1fa10a3e7d5b6"}, R2Buckets: []string{}},
	}})
	c.client = srv.Client()
	c.apiBase = srv.URL
	if _, err := c.GetToken(context.Background(), "empty", nil); err == nil || !strings.Contains(err.Error(), "names no resources") {
		t.Fatalf("GetToken error = %v, want a refusal", err)
	}
}
