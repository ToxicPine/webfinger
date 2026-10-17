// Package tailnet connects the server to Tailscale: caller identity through
// service-scoped WhoIs, the Service listener's PROXY protocol framing, and
// policy groups from the Tailscale API.
package tailnet

import (
	"context"
	"encoding/json"
	"errors"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"

	"github.com/ToxicPine/webfinger/internal/authz"
)

// WhoIser is the subset of the tsnet LocalAPI client used for identity.
type WhoIser interface {
	WhoIsForService(ctx context.Context, addr string, svc tailcfg.ServiceName) (*apitype.WhoIsResponse, error)
}

// Identifier resolves callers of one Tailscale Service.
type Identifier struct {
	client  WhoIser
	service tailcfg.ServiceName
}

func NewIdentifier(client WhoIser, service string) *Identifier {
	return &Identifier{client: client, service: tailcfg.ServiceName(service)}
}

// Identify returns the caller at addr with the capabilities its grants give
// it for this Service only, not for the host node or other Services.
func (i *Identifier) Identify(ctx context.Context, addr string) (authz.Caller, error) {
	who, err := i.client.WhoIsForService(ctx, addr, i.service)
	if errors.Is(err, local.ErrPeerNotFound) {
		return authz.Caller{}, authz.ErrUnknownCaller
	}
	if err != nil {
		return authz.Caller{}, err
	}
	if who.Node == nil || who.UserProfile == nil {
		return authz.Caller{}, authz.ErrUnknownCaller
	}
	c := authz.Caller{Node: who.Node.Name}
	if !who.Node.IsTagged() {
		c.Login = who.UserProfile.LoginName
	}
	for _, v := range who.CapMap[tailcfg.PeerCapability(authz.Capability)] {
		c.Grants = append(c.Grants, json.RawMessage(v))
	}
	return c, nil
}
