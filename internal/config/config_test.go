package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func validEnv() []string {
	return []string{
		"WEBFINGER_TS_STATE_DIR=/var/lib/webfinger/tailscale",
		"WEBFINGER_TS_TAGS=tag:webfinger",
		"WEBFINGER_TS_API_CLIENT_ID=client",
		"WEBFINGER_TS_API_CLIENT_SECRET=tskey-client-s3cret",
		"PATH=/bin",
	}
}

func with(env []string, kv ...string) []string { return append(append([]string{}, env...), kv...) }

func TestLoadDefaultsAndTypes(t *testing.T) {
	a, err := Load[App](with(validEnv(), "WEBFINGER_TS_TAGS=tag:a,tag:b", "WEBFINGER_POLICY_TTL=30s"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hostname != "webfinger" || a.Service != "svc:webfinger" || a.Port != 443 || a.Tailnet != "-" ||
		len(a.Tags) != 2 || a.PolicyTTL.String() != "30s" || a.APIClientSecret.Reveal() != "tskey-client-s3cret" {
		t.Fatalf("config = %+v", a)
	}
}

func TestLoadRejects(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"missing required", []string{"WEBFINGER_TS_API_CLIENT_SECRET=x"},
			[]string{"WEBFINGER_TS_STATE_DIR: required", "WEBFINGER_TS_TAGS: required", "WEBFINGER_TS_API_CLIENT_ID: required"}},
		{"empty required", with(validEnv(), "WEBFINGER_TS_API_CLIENT_ID="), []string{"WEBFINGER_TS_API_CLIENT_ID: must not be empty"}},
		{"bad types", with(validEnv(), "WEBFINGER_TS_SERVICE_PORT=s3cret-port", "WEBFINGER_POLICY_TTL=s3cret-ttl"),
			[]string{"WEBFINGER_TS_SERVICE_PORT: must be a port number", "WEBFINGER_POLICY_TTL: must be a duration"}},
		{"bounds", with(validEnv(), "WEBFINGER_TS_SERVICE_PORT=0", "WEBFINGER_POLICY_TTL=2h"),
			[]string{"WEBFINGER_TS_SERVICE_PORT: must be between", "WEBFINGER_POLICY_TTL: must be between"}},
		{"formats", with(validEnv(), "WEBFINGER_TS_TAGS=webfinger", "WEBFINGER_TS_SERVICE=webfinger",
			"WEBFINGER_TS_STATE_DIR=state", "WEBFINGER_TS_HOSTNAME=Web_Finger", "WEBFINGER_LOG_LEVEL=loud"),
			[]string{"WEBFINGER_TS_TAGS", "WEBFINGER_TS_SERVICE:", "WEBFINGER_TS_STATE_DIR", "WEBFINGER_TS_HOSTNAME", "WEBFINGER_LOG_LEVEL"}},
		{"unknown owned variable", with(validEnv(), "WEBFINGER_TS_AUTH_KEY=s3cret"), []string{"WEBFINGER_TS_AUTH_KEY: unknown setting"}},
		{"dependency knobs", with(validEnv(), "TS_AUTHKEY=s3cret", "TSNET_FORCE_LOGIN=1", "NLDEBUG=1"), []string{"TS_AUTHKEY:", "TSNET_FORCE_LOGIN:", "NLDEBUG:"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load[App](tt.env)
			if err == nil {
				t.Fatal("no error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error exposes a value: %q", err)
			}
		})
	}
}

func TestLoadDetectsConflictingDeclarations(t *testing.T) {
	type other struct {
		Name string `env:"WEBFINGER_TS_HOSTNAME"`
	}
	type composed struct {
		App   App
		Other other
	}
	_, err := Load[validating[composed]](validEnv())
	if err == nil || !strings.Contains(err.Error(), "WEBFINGER_TS_HOSTNAME: declared by more than one setting") {
		t.Fatalf("err = %v", err)
	}
}

type validating[T any] struct{ V T }

func (validating[T]) Validate() error { return nil }

func TestSecretIsRedacted(t *testing.T) {
	var s Secret
	s.UnmarshalText([]byte("s3cret"))
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "secret", s)
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%+v %#v", s, s), buf.String()} {
		if strings.Contains(out, "s3cret") {
			t.Errorf("secret exposed: %s", out)
		}
	}
}
