package bbolt

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/ToxicPine/webfinger/internal/account"
	"github.com/ToxicPine/webfinger/internal/storage"
)

const alice = account.URI("acct:alice@example.com")

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func put(doc account.Document) storage.Mutation {
	return func(*account.Document) (*account.Document, error) { return &doc, nil }
}

func counter(d *account.Document) int {
	if d == nil || d.Properties["urn:count"] == nil {
		return 0
	}
	n, _ := strconv.Atoi(*d.Properties["urn:count"])
	return n
}

func TestConcurrentUpdatesAreAtomic(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "db"))
	const n = 50
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			err := s.Update(context.Background(), alice, func(cur *account.Document) (*account.Document, error) {
				v := strconv.Itoa(counter(cur) + 1)
				return &account.Document{Subject: alice, Properties: map[string]*string{"urn:count": &v}}, nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	doc, err := s.Get(context.Background(), alice)
	if err != nil || counter(doc) != n {
		t.Fatalf("count = %d, %v; want %d", counter(doc), err, n)
	}
}

func TestFailedUpdatesChangeNothing(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "db"))
	ctx := context.Background()
	orig := account.Document{Subject: alice, Aliases: []string{"https://example.com/alice"}}
	if err := s.Update(ctx, alice, put(orig)); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("boom")
	cancelled, cancel := context.WithCancel(ctx)
	failures := map[string]func() error{
		"callback error": func() error {
			return s.Update(ctx, alice, func(*account.Document) (*account.Document, error) { return nil, boom })
		},
		"wrong subject": func() error {
			return s.Update(ctx, alice, put(account.Document{Subject: "acct:bob@example.com"}))
		},
		"context ends before commit": func() error {
			return s.Update(cancelled, alice, func(*account.Document) (*account.Document, error) {
				cancel()
				return nil, nil // would delete
			})
		},
	}
	for name, f := range failures {
		if err := f(); err == nil {
			t.Errorf("%s: no error", name)
		}
		doc, err := s.Get(ctx, alice)
		if err != nil || len(doc.Aliases) != 1 {
			t.Errorf("%s: document changed: %+v, %v", name, doc, err)
		}
	}
}

func TestDeleteGetAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s := open(t, path)
	ctx := context.Background()
	if _, err := s.Get(ctx, alice); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get absent = %v", err)
	}
	if err := s.Update(ctx, alice, put(account.Document{Subject: alice, Aliases: []string{"https://a"}})); err != nil {
		t.Fatal(err)
	}
	doc, _ := s.Get(ctx, alice)
	doc.Aliases[0] = "mutated" // Get returns a detached copy
	if doc, _ := s.Get(ctx, alice); doc.Aliases[0] != "https://a" {
		t.Fatal("Get returned a document sharing storage")
	}

	s.Close()
	s = open(t, path)
	if _, err := s.Get(ctx, alice); err != nil {
		t.Fatalf("after reopen: %v", err)
	}
	if err := s.Update(ctx, alice, func(*account.Document) (*account.Document, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, alice); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get deleted = %v", err)
	}
}

func TestConfigValidate(t *testing.T) {
	for path, ok := range map[string]bool{
		"/var/lib/webfinger/db": true,
		"relative/db":           false,
		"/var/lib/../db":        false,
		"/":                     false,
	} {
		if err := (Config{Path: path}).Validate(); (err == nil) != ok {
			t.Errorf("Validate(%q) = %v", path, err)
		}
	}
}
