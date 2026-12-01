package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/1507-systems/wicket/internal/protocol"
)

// revokingProvider is a fakeProvider that also implements revoker.
type revokingProvider struct {
	fakeProvider
	gotID, gotName string
	err            error
}

func (r *revokingProvider) RevokeByID(ctx context.Context, id, name string) error {
	r.gotID, r.gotName = id, name
	return r.err
}

func callHandleRevoke(t *testing.T, d *Daemon, providerName string, opts map[string]any) map[string]any {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		d.handleRevoke(server, &protocol.Request{Action: "revoke", Provider: providerName, Options: opts}, testPeer())
	}()
	var raw map[string]any
	if err := json.NewDecoder(client).Decode(&raw); err != nil {
		t.Fatalf("decode revoke response: %v", err)
	}
	return raw
}

func TestHandleRevoke(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	d := newTestDaemon(t)
	r := &revokingProvider{}
	d.providers["cf"] = r
	d.providers["plain"] = &fakeProvider{ttl: time.Hour}
	ok := map[string]any{protocol.RevokeRequestID: id, protocol.RevokeRequestName: "old-token"}

	raw := callHandleRevoke(t, d, "cf", ok)
	if raw["revoked"] != true || r.gotID != id || r.gotName != "old-token" {
		t.Fatalf("revoke: %v (id %q name %q)", raw, r.gotID, r.gotName)
	}
	if es, err := d.auditor.ReadLast(1); err != nil || len(es) != 1 || es[0].Action != "revoke" || !es[0].Success ||
		len(es[0].TokenIDs) != 1 || es[0].TokenIDs[0] != id {
		t.Fatalf("revoke audit = %+v (err %v)", es, err)
	}

	// A provider refusal is reported and audited as a failure.
	r.err = errors.New("token was used recently: something still holds it")
	if raw := callHandleRevoke(t, d, "cf", ok); raw["code"] != protocol.ErrInternalError ||
		!strings.Contains(raw["error"].(string), "still holds it") {
		t.Fatalf("refusal: %v", raw)
	}
	if es, _ := d.auditor.ReadLast(1); len(es) != 1 || es[0].Success {
		t.Fatalf("refusal audit = %+v", es)
	}

	// A malformed caller-supplied id is not written to the audit log.
	callHandleRevoke(t, d, "cf", map[string]any{protocol.RevokeRequestID: "bad\nforged", protocol.RevokeRequestName: "x"})
	if es, _ := d.auditor.ReadLast(1); len(es) != 1 || len(es[0].TokenIDs) != 0 {
		t.Fatalf("malformed id audit = %+v, want no token ids", es)
	}
	if raw := callHandleRevoke(t, d, "cf", map[string]any{protocol.RevokeRequestID: id}); raw["code"] != protocol.ErrInvalidRequest {
		t.Errorf("missing name: %v", raw)
	}
	if raw := callHandleRevoke(t, d, "plain", ok); raw["code"] != protocol.ErrInvalidRequest {
		t.Errorf("non-revoker: %v", raw)
	}
	if raw := callHandleRevoke(t, d, "nope", ok); raw["code"] != protocol.ErrProviderNotFound {
		t.Errorf("unknown provider: %v", raw)
	}
	d.locked.Store(true)
	if raw := callHandleRevoke(t, d, "cf", ok); raw["code"] != protocol.ErrLocked {
		t.Errorf("locked: %v", raw)
	}
}
