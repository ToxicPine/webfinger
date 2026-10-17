// Package account defines WebFinger acct: identities and their JRD documents.
package account

import (
	"errors"
	"net/url"
	"strings"
)

const maxLoginLen = 256

// URI is a canonical acct: URI whose user@host part is exactly an
// authenticated Tailscale login name.
type URI string

// FromLogin derives the account URI of a Tailscale login name. Logins needing
// percent-encoding are rejected, so every account has one spelling.
func FromLogin(login string) (URI, error) {
	user, host, ok := strings.Cut(login, "@")
	if !ok || user == "" || host == "" || len(login) > maxLoginLen || strings.Contains(host, "@") {
		return "", errors.New("not an addressable login name")
	}
	for _, r := range login {
		if !(r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-._~!$&'()*+,;=@", r))) {
			return "", errors.New("not an addressable login name")
		}
	}
	return URI("acct:" + login), nil
}

// Parse accepts only canonical account URIs.
func Parse(s string) (URI, error) {
	login, ok := strings.CutPrefix(s, "acct:")
	if !ok {
		return "", errors.New("resource must be an acct: URI")
	}
	return FromLogin(login)
}

// Login returns the Tailscale login name the URI names.
func (u URI) Login() string { return strings.TrimPrefix(string(u), "acct:") }

// Document is a JSON Resource Descriptor (RFC 7033 section 4.4).
type Document struct {
	Subject    URI                `json:"subject"`
	Aliases    []string           `json:"aliases,omitempty"`
	Properties map[string]*string `json:"properties,omitempty"`
	Links      []Link             `json:"links,omitempty"`
}

// Link is a JRD link relation.
type Link struct {
	Rel        string             `json:"rel"`
	Type       string             `json:"type,omitempty"`
	Href       string             `json:"href,omitempty"`
	Titles     map[string]string  `json:"titles,omitempty"`
	Properties map[string]*string `json:"properties,omitempty"`
}

// Validate checks that d is a well-formed JRD describing subject.
func (d *Document) Validate(subject URI) error {
	if d.Subject != subject {
		return errors.New("subject must equal the resource")
	}
	for _, a := range d.Aliases {
		if !isAbsURI(a) {
			return errors.New("aliases must be absolute URIs")
		}
	}
	if !keysAreAbsURIs(d.Properties) {
		return errors.New("property names must be absolute URIs")
	}
	for _, l := range d.Links {
		switch {
		case l.Rel == "":
			return errors.New("links require rel")
		case l.Href != "" && !isAbsURI(l.Href):
			return errors.New("link href must be an absolute URI")
		case !keysAreAbsURIs(l.Properties):
			return errors.New("property names must be absolute URIs")
		}
	}
	return nil
}

func keysAreAbsURIs(m map[string]*string) bool {
	for k := range m {
		if !isAbsURI(k) {
			return false
		}
	}
	return true
}

func isAbsURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.IsAbs()
}
