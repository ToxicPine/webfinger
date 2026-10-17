package authz

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/ToxicPine/webfinger/internal/account"
)

type groups struct {
	members map[string][]string
	err     error
	calls   int
}

func (g *groups) Groups(context.Context) (map[string][]string, error) {
	g.calls++
	return g.members, g.err
}

func grants(js ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(js))
	for i, j := range js {
		out[i] = json.RawMessage(j)
	}
	return out
}

func uri(t *testing.T, login string) account.URI {
	t.Helper()
	u, err := account.FromLogin(login)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// The grant from the README: engineering reads engineering, everyone
// reads and writes their own account.
var example = grants(
	`{"actions":["read"],"accounts":["group:engineering"]}`,
	`{"actions":["read","write"],"accounts":["autogroup:self"]}`,
)

func TestAllowed(t *testing.T) {
	policy := map[string][]string{
		"group:engineering": {"alice@example.com", "bob@example.com"},
		"group:ops":         {"dana@example.com"},
	}
	alice := Caller{Login: "alice@example.com", Grants: example}
	tagged := func(g ...string) Caller { return Caller{Node: "ci", Grants: grants(g...)} }

	tests := []struct {
		name   string
		caller Caller
		action Action
		target string
		want   bool
	}{
		{"group member reads group account", alice, Read, "bob@example.com", true},
		{"group member cannot write group account", alice, Write, "bob@example.com", false},
		{"self read", alice, Read, "alice@example.com", true},
		{"self write", alice, Write, "alice@example.com", true},
		{"account outside the group", alice, Read, "dana@example.com", false},
		{"no grants", Caller{Login: "alice@example.com"}, Read, "alice@example.com", false},
		{"explicit login", Caller{Login: "eve@example.com", Grants: grants(`{"actions":["write"],"accounts":["bob@example.com"]}`)}, Write, "bob@example.com", true},
		{"explicit login is exact", Caller{Login: "eve@example.com", Grants: grants(`{"actions":["read"],"accounts":["bob@example.com"]}`)}, Read, "Bob@example.com", false},
		{"additive across entries", Caller{Login: "eve@example.com", Grants: grants(
			`{"actions":["read"],"accounts":["group:ops"]}`,
			`{"actions":["write"],"accounts":["group:ops"]}`)}, Write, "dana@example.com", true},
		{"any account", Caller{Login: "eve@example.com", Grants: grants(`{"actions":["read"],"accounts":["*"]}`)}, Read, "dana@example.com", true},
		{"any account is per action", Caller{Login: "eve@example.com", Grants: grants(`{"actions":["read"],"accounts":["*"]}`)}, Write, "dana@example.com", false},
		{"tagged caller, any account", tagged(`{"actions":["read"],"accounts":["*"]}`), Read, "bob@example.com", true},
		{"unknown group grants nothing", Caller{Login: "eve@example.com", Grants: grants(`{"actions":["read"],"accounts":["group:nope"]}`)}, Read, "bob@example.com", false},
		{"tagged caller has no self", tagged(`{"actions":["read","write"],"accounts":["autogroup:self"]}`), Read, "alice@example.com", false},
		{"tagged caller, explicit login", tagged(`{"actions":["read"],"accounts":["bob@example.com"]}`), Read, "bob@example.com", true},
		{"tagged caller, group", tagged(`{"actions":["read"],"accounts":["group:engineering"]}`), Read, "alice@example.com", true},
		{"malformed entries grant nothing", Caller{Login: "eve@example.com", Grants: grants(
			`{"actions":["read"],"accounts":["bob@example.com"],"extra":true}`,
			`{"actions":["admin"],"accounts":["bob@example.com"]}`,
			`{"actions":["read"],"accounts":["autogroup:member"]}`,
			`{"actions":["read"],"accounts":["bob@example.com","not a login"]}`,
			`{"actions":["read"],"accounts":[]}`,
			`["read"]`,
		)}, Read, "bob@example.com", false},
		{"malformed entry does not void valid ones", Caller{Login: "eve@example.com", Grants: grants(
			`{"actions":["read"],"accounts":["tag:server"]}`,
			`{"actions":["read"],"accounts":["bob@example.com"]}`,
		)}, Read, "bob@example.com", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := New(&groups{members: policy}, slog.New(slog.DiscardHandler))
			got, err := a.Allowed(context.Background(), tt.caller, tt.action, uri(t, tt.target))
			if err != nil || got != tt.want {
				t.Fatalf("Allowed = %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestGroupsResolvedOnlyWhenNeeded(t *testing.T) {
	g := &groups{err: errors.New("policy unavailable")}
	a := New(g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	alice := Caller{Login: "alice@example.com", Grants: example}

	if ok, err := a.Allowed(context.Background(), alice, Write, uri(t, "alice@example.com")); !ok || err != nil {
		t.Fatalf("self write = %v, %v", ok, err)
	}
	if ok, err := a.Allowed(context.Background(), alice, Write, uri(t, "bob@example.com")); ok || err != nil {
		t.Fatalf("write without group grant = %v, %v", ok, err)
	}
	if g.calls != 0 {
		t.Fatalf("groups fetched %d times; want 0", g.calls)
	}
	if ok, err := a.Allowed(context.Background(), alice, Read, uri(t, "bob@example.com")); ok || err == nil {
		t.Fatalf("group read with policy unavailable = %v, %v; want an error", ok, err)
	}
}
