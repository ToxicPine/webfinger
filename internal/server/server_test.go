package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ToxicPine/webfinger/internal/account"
	"github.com/ToxicPine/webfinger/internal/authz"
	"github.com/ToxicPine/webfinger/internal/storage"
	"github.com/ToxicPine/webfinger/internal/storage/bbolt"
)

// spy counts store access, to prove authorization happens first.
type spy struct {
	storage.Store
	calls int
}

func (s *spy) Get(ctx context.Context, u account.URI) (*account.Document, error) {
	s.calls++
	return s.Store.Get(ctx, u)
}

func (s *spy) Update(ctx context.Context, u account.URI, fn storage.Mutation) error {
	s.calls++
	return s.Store.Update(ctx, u, fn)
}

type groups map[string][]string

func (g groups) Groups(context.Context) (map[string][]string, error) { return g, nil }

// Callers by remote address. The grant is the README example.
var callers = map[string]authz.Caller{
	"alice": {Login: "alice@example.com", Grants: []json.RawMessage{
		json.RawMessage(`{"actions":["read"],"accounts":["group:engineering"]}`),
		json.RawMessage(`{"actions":["read","write"],"accounts":["autogroup:self"]}`),
	}},
	"mallory": {Login: "mallory@example.com"},
}

func identify(_ context.Context, addr string) (authz.Caller, error) {
	if addr == "broken" {
		return authz.Caller{}, errors.New("localapi down")
	}
	c, ok := callers[addr]
	if !ok {
		return authz.Caller{}, authz.ErrUnknownCaller
	}
	return c, nil
}

func setup(t *testing.T) (http.Handler, *spy) {
	t.Helper()
	db, err := bbolt.Open(bbolt.Config{Path: filepath.Join(t.TempDir(), "db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	bob := account.Document{Subject: "acct:bob@example.com", Links: []account.Link{
		{Rel: "http://webfinger.net/rel/profile-page", Href: "https://example.com/bob"},
		{Rel: "self", Type: "application/activity+json", Href: "https://example.com/users/bob"},
	}}
	db.Update(context.Background(), bob.Subject, func(*account.Document) (*account.Document, error) { return &bob, nil })
	store := &spy{Store: db}
	log := slog.New(slog.DiscardHandler)
	az := authz.New(groups{"group:engineering": {"alice@example.com", "bob@example.com", "carol@example.com"}}, log)
	return New(identify, az, store, log), store
}

func do(h http.Handler, from, method, target, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = from
	if body != "" {
		r.Header.Set("Content-Type", "application/jrd+json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const (
	lookupBob   = "/.well-known/webfinger?resource=acct:bob@example.com"
	accountBob  = "/accounts?resource=acct:bob@example.com"
	accountSelf = "/accounts?resource=acct:alice@example.com"
)

func TestDeniedBeforeAnyRecordAccess(t *testing.T) {
	h, store := setup(t)
	for _, tt := range []struct {
		from, method, target, body string
		want                       int
	}{
		{"mallory", "GET", lookupBob, "", http.StatusForbidden},
		{"unknown", "GET", lookupBob, "", http.StatusForbidden},
		{"broken", "GET", lookupBob, "", http.StatusServiceUnavailable},
		{"alice", "PUT", accountBob, `{"subject":"acct:bob@example.com"}`, http.StatusForbidden},
		{"alice", "DELETE", accountBob, "", http.StatusForbidden},
		{"alice", "GET", "/.well-known/webfinger?resource=https://example.com/bob", "", http.StatusBadRequest},
		{"alice", "GET", "/.well-known/webfinger", "", http.StatusBadRequest},
		{"alice", "POST", accountSelf, "{}", http.StatusMethodNotAllowed},
	} {
		if w := do(h, tt.from, tt.method, tt.target, tt.body); w.Code != tt.want {
			t.Errorf("%s %s %s = %d; want %d", tt.from, tt.method, tt.target, w.Code, tt.want)
		}
	}
	if store.calls != 0 {
		t.Fatalf("store accessed %d times by rejected requests", store.calls)
	}
	if w := do(h, "alice", "GET", lookupBob, ""); w.Code != http.StatusOK {
		t.Fatalf("rejected writes changed bob: %d", w.Code)
	}
}

func TestLookup(t *testing.T) {
	h, _ := setup(t)
	w := do(h, "alice", "GET", lookupBob+"&rel=self", "")
	var doc account.Document
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jrd+json" || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("lookup = %d %v", w.Code, w.Header())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Links) != 1 || doc.Links[0].Rel != "self" {
		t.Fatalf("rel-filtered document = %s", w.Body)
	}
	if w := do(h, "alice", "GET", "/.well-known/webfinger?resource=acct:carol@example.com", ""); w.Code != http.StatusNotFound {
		t.Fatalf("permitted lookup of absent account = %d", w.Code)
	}
}

func TestWrite(t *testing.T) {
	h, _ := setup(t)
	self := `{"subject":"acct:alice@example.com","links":[{"rel":"self","href":"https://example.com/alice"}]}`
	for _, tt := range []struct {
		method, body string
		want         int
	}{
		{"PUT", self, http.StatusCreated},
		{"PUT", self, http.StatusNoContent},
		{"PUT", `{"subject":"acct:bob@example.com"}`, http.StatusBadRequest},
		{"PUT", `{"subject":"acct:alice@example.com","links":[{"href":"relative"}]}`, http.StatusBadRequest},
		{"PUT", `{"subject":"acct:alice@example.com","unknown":1}`, http.StatusBadRequest},
		{"DELETE", "", http.StatusNoContent},
		{"DELETE", "", http.StatusNotFound},
	} {
		if w := do(h, "alice", tt.method, accountSelf, tt.body); w.Code != tt.want {
			t.Errorf("%s %s = %d; want %d", tt.method, tt.body, w.Code, tt.want)
		}
	}
	r := httptest.NewRequest("PUT", accountSelf, strings.NewReader(self))
	r.RemoteAddr = "alice"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form-encoded PUT = %d", w.Code)
	}
}
