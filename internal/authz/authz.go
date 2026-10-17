// Package authz interprets the github.com/ToxicPine/webfinger/cap/webfinger application
// capability. Tailscale has already matched the grant's src against the
// caller; this package matches the grant's accounts against the target.
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/ToxicPine/webfinger/internal/account"
)

// Capability is the application capability name used in tailnet grants.
const Capability = "github.com/ToxicPine/webfinger/cap/webfinger"

// Action is an operation on an account document.
type Action string

const (
	Read  Action = "read"
	Write Action = "write"
)

const (
	anySelector  = "*"
	selfSelector = "autogroup:self"
	groupPrefix  = "group:"
)

// ErrUnknownCaller reports a connection from no known tailnet peer.
var ErrUnknownCaller = errors.New("unknown tailnet caller")

// Caller is an authenticated tailnet peer, as reported by service-scoped WhoIs.
type Caller struct {
	// Node is the caller's node name, for audit logs only.
	Node string
	// Login is the caller's Tailscale login name; empty for tagged nodes,
	// which act as no human and so have no self.
	Login string
	// Grants are the caller's Capability values for this Service.
	Grants []json.RawMessage
}

// grant is one Capability value. Unknown fields make it malformed.
type grant struct {
	Actions  []Action `json:"actions"`
	Accounts []string `json:"accounts"`
}

// GroupSource returns tailnet policy groups by name ("group:x") to member logins.
type GroupSource interface {
	Groups(ctx context.Context) (map[string][]string, error)
}

// Authorizer decides whether a caller may perform an action on an account.
type Authorizer struct {
	groups GroupSource
	log    *slog.Logger
}

func New(groups GroupSource, log *slog.Logger) *Authorizer {
	return &Authorizer{groups: groups, log: log}
}

// Allowed reports whether any grant permits action on target. Grants are
// additive and everything else is denied; malformed grants grant nothing.
// Policy groups are fetched only when no other selector matches.
func (a *Authorizer) Allowed(ctx context.Context, c Caller, action Action, target account.URI) (bool, error) {
	var groupSelectors []string
	for _, raw := range c.Grants {
		g, err := parseGrant(raw)
		if err != nil {
			a.log.WarnContext(ctx, "ignoring malformed capability grant", "capability", Capability, "error", err)
			continue
		}
		if !slices.Contains(g.Actions, action) {
			continue
		}
		for _, sel := range g.Accounts {
			switch {
			case sel == anySelector:
				return true, nil
			case sel == selfSelector:
				if c.Login != "" && target.Login() == c.Login {
					return true, nil
				}
			case strings.HasPrefix(sel, groupPrefix):
				groupSelectors = append(groupSelectors, sel)
			case target.Login() == sel:
				return true, nil
			}
		}
	}
	if len(groupSelectors) == 0 {
		return false, nil
	}
	members, err := a.groups.Groups(ctx)
	if err != nil {
		return false, fmt.Errorf("resolve policy groups: %w", err)
	}
	for _, g := range groupSelectors {
		if slices.Contains(members[g], target.Login()) {
			return true, nil
		}
	}
	return false, nil
}

func parseGrant(raw json.RawMessage) (grant, error) {
	var g grant
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil || dec.More() {
		return g, errors.New("not an {actions, accounts} object")
	}
	if len(g.Actions) == 0 || len(g.Accounts) == 0 {
		return g, errors.New("actions and accounts must be non-empty")
	}
	for _, act := range g.Actions {
		if act != Read && act != Write {
			return g, fmt.Errorf("unknown action %q", act)
		}
	}
	for _, sel := range g.Accounts {
		if !isValidSelector(sel) {
			return g, fmt.Errorf("unsupported account selector %q", sel)
		}
	}
	return g, nil
}

func isValidSelector(sel string) bool {
	if group, ok := strings.CutPrefix(sel, groupPrefix); ok {
		return group != ""
	}
	_, err := account.FromLogin(sel)
	return sel == anySelector || sel == selfSelector || err == nil
}
