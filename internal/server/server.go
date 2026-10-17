// Package server implements WebFinger lookup (RFC 7033) and a minimal write
// API. Every request is authorized before any record is read or written.
//
// No CORS headers are sent: tailnet identity is ambient, so letting arbitrary
// web origins read responses through a member's browser would leak them.
// Writes use PUT and DELETE with a JSON body, which browsers cannot send
// cross-origin without a CORS preflight, which therefore fails.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"slices"

	"github.com/ToxicPine/webfinger/internal/account"
	"github.com/ToxicPine/webfinger/internal/authz"
	"github.com/ToxicPine/webfinger/internal/storage"
)

const maxDocumentBytes = 64 << 10

// IdentifyFunc returns the caller connected from a request's remote address.
type IdentifyFunc func(ctx context.Context, remoteAddr string) (authz.Caller, error)

type server struct {
	identify IdentifyFunc
	authz    *authz.Authorizer
	store    storage.Store
	log      *slog.Logger
}

// New returns the HTTP handler:
//
//	GET    /.well-known/webfinger?resource=acct:…[&rel=…]  read
//	PUT    /accounts?resource=acct:…  (JRD body)            write: create or replace
//	DELETE /accounts?resource=acct:…                        write: delete
func New(identify IdentifyFunc, az *authz.Authorizer, store storage.Store, log *slog.Logger) http.Handler {
	s := &server{identify: identify, authz: az, store: store, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/webfinger", s.lookup)
	mux.HandleFunc("PUT /accounts", s.put)
	mux.HandleFunc("DELETE /accounts", s.remove)
	return mux
}

func (s *server) lookup(w http.ResponseWriter, r *http.Request) {
	target, _, ok := s.authorize(w, r, authz.Read)
	if !ok {
		return
	}
	doc, err := s.store.Get(r.Context(), target)
	if s.storageFailed(w, r, err) {
		return
	}
	if rels := r.URL.Query()["rel"]; len(rels) > 0 {
		doc.Links = slices.DeleteFunc(doc.Links, func(l account.Link) bool { return !slices.Contains(rels, l.Rel) })
	}
	w.Header().Set("Content-Type", "application/jrd+json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(doc)
}

func (s *server) put(w http.ResponseWriter, r *http.Request) {
	target, log, ok := s.authorize(w, r, authz.Write)
	if !ok {
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/jrd+json" && mt != "application/json" {
		http.Error(w, "body must be application/jrd+json", http.StatusUnsupportedMediaType)
		return
	}
	var doc account.Document
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDocumentBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		http.Error(w, "body must be one JRD object", http.StatusBadRequest)
		return
	}
	if err := doc.Validate(target); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created := false
	err := s.store.Update(r.Context(), target, func(current *account.Document) (*account.Document, error) {
		created = current == nil
		return &doc, nil
	})
	if s.storageFailed(w, r, err) {
		return
	}
	log.InfoContext(r.Context(), "account written", "created", created)
	if created {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	target, log, ok := s.authorize(w, r, authz.Write)
	if !ok {
		return
	}
	err := s.store.Update(r.Context(), target, func(current *account.Document) (*account.Document, error) {
		if current == nil {
			return nil, storage.ErrNotFound
		}
		return nil, nil
	})
	if s.storageFailed(w, r, err) {
		return
	}
	log.InfoContext(r.Context(), "account deleted")
	w.WriteHeader(http.StatusNoContent)
}

// authorize parses the target, identifies the caller, and checks permission.
// It writes the error response itself and touches no records.
func (s *server) authorize(w http.ResponseWriter, r *http.Request, action authz.Action) (account.URI, *slog.Logger, bool) {
	resources := r.URL.Query()["resource"]
	if len(resources) != 1 {
		http.Error(w, "exactly one resource parameter is required", http.StatusBadRequest)
		return "", nil, false
	}
	target, err := account.Parse(resources[0])
	if err != nil {
		http.Error(w, "resource must be an acct: URI of a Tailscale login name", http.StatusBadRequest)
		return "", nil, false
	}
	log := s.log.With("action", action, "resource", target)
	caller, err := s.identify(r.Context(), r.RemoteAddr)
	if errors.Is(err, authz.ErrUnknownCaller) {
		log.InfoContext(r.Context(), "denied unknown caller")
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", nil, false
	}
	if err != nil {
		log.ErrorContext(r.Context(), "identify caller", "error", err)
		http.Error(w, "identity unavailable", http.StatusServiceUnavailable)
		return "", nil, false
	}
	log = log.With("caller", caller.Login, "node", caller.Node)
	allowed, err := s.authz.Allowed(r.Context(), caller, action, target)
	if err != nil {
		log.ErrorContext(r.Context(), "authorize", "error", err)
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return "", nil, false
	}
	if !allowed {
		log.InfoContext(r.Context(), "denied")
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", nil, false
	}
	return target, log, true
}

// storageFailed writes the response for a storage error, if any.
func (s *server) storageFailed(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, storage.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		s.log.ErrorContext(r.Context(), "storage", "error", err)
		http.Error(w, "storage unavailable", http.StatusInternalServerError)
	}
	return true
}
