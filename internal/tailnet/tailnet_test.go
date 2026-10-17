package tailnet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"

	"github.com/ToxicPine/webfinger/internal/authz"
)

// whois answers like tailscaled: capabilities depend on the Service asked about.
type whois struct {
	node   tailcfg.Node
	login  string
	caps   map[tailcfg.ServiceName]tailcfg.PeerCapMap
	gotSvc tailcfg.ServiceName
}

func (w *whois) WhoIsForService(_ context.Context, addr string, svc tailcfg.ServiceName) (*apitype.WhoIsResponse, error) {
	w.gotSvc = svc
	if addr != "100.64.0.1:1234" {
		return nil, local.ErrPeerNotFound
	}
	return &apitype.WhoIsResponse{Node: &w.node, UserProfile: &tailcfg.UserProfile{LoginName: w.login}, CapMap: w.caps[svc]}, nil
}

func TestIdentifyUsesServiceScopedCapabilities(t *testing.T) {
	w := &whois{
		node:  tailcfg.Node{Name: "laptop.example.ts.net."},
		login: "alice@example.com",
		caps: map[tailcfg.ServiceName]tailcfg.PeerCapMap{
			"svc:webfinger": {
				authz.Capability:            {`{"actions":["read"],"accounts":["autogroup:self"]}`},
				"example.com/cap/unrelated": {`{}`},
			},
			"svc:other": {authz.Capability: {`{"actions":["write"],"accounts":["autogroup:self"]}`}},
		},
	}
	c, err := NewIdentifier(w, "svc:webfinger").Identify(context.Background(), "100.64.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	if w.gotSvc != "svc:webfinger" {
		t.Fatalf("WhoIs scoped to %q", w.gotSvc)
	}
	if c.Login != "alice@example.com" || len(c.Grants) != 1 || !strings.Contains(string(c.Grants[0]), `"read"`) {
		t.Fatalf("caller = %+v", c)
	}
}

func TestIdentifyTaggedCallerHasNoLogin(t *testing.T) {
	w := &whois{node: tailcfg.Node{Name: "ci", Tags: []string{"tag:ci"}}, login: "tagged-devices"}
	c, err := NewIdentifier(w, "svc:webfinger").Identify(context.Background(), "100.64.0.1:1234")
	if err != nil || c.Login != "" || c.Node != "ci" {
		t.Fatalf("caller = %+v, %v", c, err)
	}
}

func TestIdentifyUnknownPeer(t *testing.T) {
	_, err := NewIdentifier(&whois{}, "svc:webfinger").Identify(context.Background(), "invalid")
	if err != authz.ErrUnknownCaller {
		t.Fatalf("err = %v", err)
	}
}

func TestProxyListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := ProxyListener{Listener: inner}
	defer ln.Close()

	for _, tt := range []struct{ header, wantAddr, wantData string }{
		{"PROXY TCP4 100.64.0.1 100.64.0.2 1234 443\r\n", "100.64.0.1:1234", "hello"},
		{"PROXY TCP6 fd7a:115c:a1e0::1 fd7a:115c:a1e0::2 1234 443\r\n", "[fd7a:115c:a1e0::1]:1234", "hello"},
		{"PROXY UNKNOWN\r\n", "invalid", ""},
		{"GET / HTTP/1.1\r\n", "invalid", ""},
	} {
		client, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(client, tt.header+"hello")
		client.Close()
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if got := conn.RemoteAddr().String(); got != tt.wantAddr {
			t.Errorf("%q: RemoteAddr = %s; want %s", tt.header, got, tt.wantAddr)
		}
		data, err := io.ReadAll(conn)
		if string(data) != tt.wantData || (tt.wantData == "") != (err != nil) {
			t.Errorf("%q: read %q, %v", tt.header, data, err)
		}
		conn.Close()
	}
}

func TestPolicyGroups(t *testing.T) {
	var tokens, fetches int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			tokens++
			if r.FormValue("client_id") != "id" || r.FormValue("client_secret") != "s3cret" {
				http.Error(w, "bad client", http.StatusUnauthorized)
				return
			}
			io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
		case "/api/v2/tailnet/example.com/acl":
			fetches++
			if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("Accept") != "application/json" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			io.WriteString(w, `{"groups":{"group:engineering":["alice@example.com"]},"grants":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	p := NewPolicy(api.Client(), api.URL, "example.com", "id", "s3cret", time.Hour)
	for range 3 {
		g, err := p.Groups(context.Background())
		if err != nil || len(g["group:engineering"]) != 1 {
			t.Fatalf("groups = %v, %v", g, err)
		}
	}
	if tokens != 1 || fetches != 1 {
		t.Fatalf("tokens = %d, fetches = %d; want one each within the TTL", tokens, fetches)
	}

	bad := NewPolicy(api.Client(), api.URL, "example.com", "id", "wrong-s3cret", time.Hour)
	if _, err := bad.Groups(context.Background()); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("err = %v; want an error without the secret", err)
	}
}
