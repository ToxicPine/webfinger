package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// APIBaseURL is the Tailscale control-plane API.
	APIBaseURL = "https://api.tailscale.com"

	maxAPIResponse = 4 << 20
	tokenSlack     = time.Minute
)

// Policy reads group membership from the tailnet's live policy file through
// the Tailscale API, using an OAuth client with the policy_file:read scope.
// Groups are cached for ttl; after that a failed refresh is an error rather
// than stale membership.
type Policy struct {
	client       *http.Client
	baseURL      string
	tailnet      string
	clientID     string
	clientSecret string
	ttl          time.Duration

	mu          sync.Mutex // held across refreshes, so concurrent callers share one
	token       string
	tokenExpiry time.Time
	groups      map[string][]string
	fetchedAt   time.Time
}

func NewPolicy(client *http.Client, baseURL, tailnet, clientID, clientSecret string, ttl time.Duration) *Policy {
	return &Policy{client: client, baseURL: baseURL, tailnet: tailnet, clientID: clientID, clientSecret: clientSecret, ttl: ttl}
}

// Groups implements authz.Groups.
func (p *Policy) Groups(ctx context.Context) (map[string][]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.groups != nil && time.Since(p.fetchedAt) < p.ttl {
		return p.groups, nil
	}
	if p.token == "" || time.Now().After(p.tokenExpiry) {
		if err := p.refreshToken(ctx); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		p.baseURL+"/api/v2/tailnet/"+url.PathEscape(p.tailnet)+"/acl", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json") // standard JSON, not HuJSON
	req.Header.Set("Authorization", "Bearer "+p.token)
	var policy struct {
		Groups map[string][]string `json:"groups"`
	}
	if err := p.doJSON(req, &policy); err != nil {
		p.token = "" // retry with a fresh token next time
		return nil, fmt.Errorf("fetch tailnet policy: %w", err)
	}
	if policy.Groups == nil {
		policy.Groups = map[string][]string{}
	}
	p.groups, p.fetchedAt = policy.Groups, time.Now()
	return p.groups, nil
}

func (p *Policy) refreshToken(ctx context.Context) error {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/api/v2/oauth/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := p.doJSON(req, &tok); err != nil {
		return fmt.Errorf("obtain Tailscale API token: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("obtain Tailscale API token: empty token")
	}
	p.token = tok.AccessToken
	p.tokenExpiry = time.Now().Add(time.Duration(tok.ExpiresIn)*time.Second - tokenSlack)
	return nil
}

// doJSON decodes a JSON response. Errors carry the status, never the body.
func (p *Policy) doJSON(req *http.Request, v any) error {
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tailscale API: %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponse)).Decode(v)
}
