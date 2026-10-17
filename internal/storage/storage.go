// Package storage defines the account document store used by the server.
package storage

import (
	"context"
	"errors"

	"github.com/ToxicPine/webfinger/internal/account"
)

// ErrNotFound reports an absent account document.
var ErrNotFound = errors.New("account not found")

// Mutation computes an account's next document from its current one, which is
// nil when absent. Returning nil deletes the account; returning an error
// aborts the update.
type Mutation func(current *account.Document) (next *account.Document, err error)

// Store keeps one document per account URI.
//
// Update is atomic: it runs fn exactly once inside a serializable
// transaction and commits fn's result in full, or, if fn fails, the context
// ends before commit, or the commit fails, changes nothing. fn must not call
// the Store or retain its argument. Get returns a document detached from the
// store. Close may be called only after all other calls have returned.
type Store interface {
	Get(ctx context.Context, uri account.URI) (*account.Document, error)
	Update(ctx context.Context, uri account.URI, fn Mutation) error
	Close() error
}
