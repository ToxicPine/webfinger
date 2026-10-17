// Package bbolt stores account documents in a single bbolt database file.
// It owns its environment schema; the composition root embeds Config.
package bbolt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/ToxicPine/webfinger/internal/account"
	"github.com/ToxicPine/webfinger/internal/storage"
)

// Config is this backend's environment schema.
type Config struct {
	Path string `env:"WEBFINGER_DB_PATH,required,notEmpty"`
}

// Validate applies the backend's rules.
func (c Config) Validate() error {
	if !filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path || filepath.Base(c.Path) == "/" {
		return errors.New("WEBFINGER_DB_PATH: must be a clean absolute file path")
	}
	return nil
}

const (
	fileMode    = 0o600
	lockTimeout = 5 * time.Second
)

var bucket = []byte("accounts")

// Store implements storage.Store. Keys are account URIs, values JSON documents.
type Store struct{ db *bolt.DB }

var _ storage.Store = (*Store)(nil)

// Open opens or creates the database. bbolt's logger is left at its default,
// which discards output.
func Open(c Config) (*Store, error) {
	db, err := bolt.Open(c.Path, fileMode, &bolt.Options{Timeout: lockTimeout})
	if err != nil {
		return nil, fmt.Errorf("open account database: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucket)
		return err
	}); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize account database: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Get(ctx context.Context, uri account.URI) (*account.Document, error) {
	var doc *account.Document
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		doc, err = decode(tx.Bucket(bucket).Get([]byte(uri)))
		return err
	})
	if err == nil && doc == nil {
		err = storage.ErrNotFound
	}
	return doc, err
}

func (s *Store) Update(ctx context.Context, uri account.URI, fn storage.Mutation) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := tx.Bucket(bucket)
		current, err := decode(b.Get([]byte(uri)))
		if err != nil {
			return err
		}
		next, err := fn(current)
		if err != nil {
			return err
		}
		if next == nil {
			err = b.Delete([]byte(uri))
		} else if next.Subject != uri {
			err = errors.New("document subject does not match its key")
		} else {
			var data []byte
			if data, err = json.Marshal(next); err == nil {
				err = b.Put([]byte(uri), data)
			}
		}
		if err != nil {
			return err
		}
		return ctx.Err() // a context that ended before commit rolls back
	})
}

func (s *Store) Close() error { return s.db.Close() }

// decode copies a stored value out of the transaction; nil means absent.
func decode(data []byte) (*account.Document, error) {
	if data == nil {
		return nil, nil
	}
	doc := new(account.Document)
	if err := json.Unmarshal(data, doc); err != nil {
		return nil, fmt.Errorf("corrupt account document: %w", err)
	}
	return doc, nil
}
