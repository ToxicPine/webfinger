// Package config defines the application and Tailscale settings and decodes a
// composed configuration from a captured environment snapshot.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/tailcfg"
)

// App holds the application-wide and Tailscale settings.
type App struct {
	Hostname        string        `env:"WEBFINGER_TS_HOSTNAME" envDefault:"webfinger"`
	StateDir        string        `env:"WEBFINGER_TS_STATE_DIR,required,notEmpty"`
	AuthKey         Secret        `env:"WEBFINGER_TS_AUTHKEY"`
	Tags            []string      `env:"WEBFINGER_TS_TAGS,required,notEmpty"`
	Service         string        `env:"WEBFINGER_TS_SERVICE" envDefault:"svc:webfinger"`
	Port            uint16        `env:"WEBFINGER_TS_SERVICE_PORT" envDefault:"443"`
	Tailnet         string        `env:"WEBFINGER_TS_TAILNET" envDefault:"-"`
	APIClientID     string        `env:"WEBFINGER_TS_API_CLIENT_ID,required,notEmpty"`
	APIClientSecret Secret        `env:"WEBFINGER_TS_API_CLIENT_SECRET,required,notEmpty"`
	PolicyTTL       time.Duration `env:"WEBFINGER_POLICY_TTL" envDefault:"1m"`
	LogLevel        string        `env:"WEBFINGER_LOG_LEVEL" envDefault:"info"`
}

// Validate applies the application rules. Messages name settings, never values.
func (a App) Validate() error {
	var errs []error
	check := func(ok bool, name, rule string) {
		if !ok {
			errs = append(errs, fmt.Errorf("%s: %s", name, rule))
		}
	}
	check(isDNSLabel(a.Hostname), "WEBFINGER_TS_HOSTNAME", "must be a DNS label")
	check(filepath.IsAbs(a.StateDir) && filepath.Clean(a.StateDir) == a.StateDir && a.StateDir != "/",
		"WEBFINGER_TS_STATE_DIR", "must be a clean absolute directory path")
	check(len(a.Tags) > 0 && !slices.ContainsFunc(a.Tags, func(t string) bool {
		name, ok := strings.CutPrefix(t, "tag:")
		return !ok || !isDNSLabel(name)
	}), "WEBFINGER_TS_TAGS", "must be a comma-separated list of tag:<name>")
	check(tailcfg.ServiceName(a.Service).Validate() == nil, "WEBFINGER_TS_SERVICE", "must be a Tailscale Service name like svc:webfinger")
	check(a.Port != 0, "WEBFINGER_TS_SERVICE_PORT", "must be between 1 and 65535")
	check(a.Tailnet != "" && !strings.ContainsAny(a.Tailnet, "/?#%"), "WEBFINGER_TS_TAILNET", "must be a tailnet name or -")
	check(a.PolicyTTL >= 5*time.Second && a.PolicyTTL <= time.Hour, "WEBFINGER_POLICY_TTL", "must be between 5s and 1h")
	_, err := a.Level()
	check(err == nil, "WEBFINGER_LOG_LEVEL", "must be debug, info, warn, or error")
	return errors.Join(errs...)
}

// Level returns the configured log level.
func (a App) Level() (slog.Level, error) {
	switch a.LogLevel {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, errors.New("unknown log level")
}

func isDNSLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// Secret holds a sensitive setting. It formats and logs as redacted.
type Secret struct{ value string }

func (s *Secret) UnmarshalText(b []byte) error { s.value = string(b); return nil }
func (s Secret) Reveal() string                { return s.value }
func (s Secret) String() string                { return "[redacted]" }
func (s Secret) GoString() string              { return "[redacted]" }
func (s Secret) LogValue() slog.Value          { return slog.StringValue("[redacted]") }
