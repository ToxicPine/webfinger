// Command webfinger serves WebFinger as a Tailscale Service.
//
// All configuration comes from the environment, captured once at startup and
// validated in full before any file, listener, or tsnet node is opened.
// Logs are JSON on stderr; stdout is unused.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"tailscale.com/logtail"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"github.com/ToxicPine/webfinger/internal/authz"
	"github.com/ToxicPine/webfinger/internal/config"
	"github.com/ToxicPine/webfinger/internal/server"
	"github.com/ToxicPine/webfinger/internal/storage/bbolt"
	"github.com/ToxicPine/webfinger/internal/tailnet"
)

// Config composes the application settings with those of the one storage
// backend, selected by the static import above.
type Config struct {
	App   config.App
	Store bbolt.Config
}

// Validate checks every part plus the constraints between them.
func (c Config) Validate() error {
	var cross error
	if rel, err := filepath.Rel(c.App.StateDir, c.Store.Path); err == nil && filepath.IsLocal(rel) {
		cross = errors.New("WEBFINGER_DB_PATH: must be outside WEBFINGER_TS_STATE_DIR, which tsnet owns")
	}
	return errors.Join(c.App.Validate(), c.Store.Validate(), cross)
}

func main() {
	environ := captureEnvironment()
	level := new(slog.LevelVar)
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	if err := run(environ, level, log); err != nil {
		log.Error("exiting", "error", err)
		os.Exit(1)
	}
}

// captureEnvironment is the program's only read of the environment. It then
// empties the environment so no dependency can consult it later, except for
// GODEBUG, which the Go runtime would otherwise reset to defaults.
func captureEnvironment() []string {
	environ := os.Environ()
	for _, kv := range environ {
		if name, _, _ := strings.Cut(kv, "="); name != "GODEBUG" {
			os.Unsetenv(name)
		}
	}
	return environ
}

func run(environ []string, level *slog.LevelVar, log *slog.Logger) error {
	cfg, err := config.Load[Config](environ)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	lvl, _ := cfg.App.Level()
	level.Set(lvl)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Never upload logs to Tailscale. Release builds also omit the uploader
	// entirely with the ts_omit_logtail build tag.
	logtail.Disable()

	store, err := bbolt.Open(cfg.Store)
	if err != nil {
		return err
	}
	defer store.Close()

	ts := &tsnet.Server{
		Dir:           cfg.App.StateDir,
		Hostname:      cfg.App.Hostname,
		AuthKey:       cfg.App.AuthKey.Reveal(),
		AdvertiseTags: cfg.App.Tags,
		UserLogf:      tsnetLogf(log, slog.LevelInfo),
		Logf:          tsnetLogf(log, slog.LevelDebug),
	}
	defer ts.Close()
	if _, err := ts.Up(ctx); err != nil {
		if ctx.Err() != nil {
			return nil // stopped while joining
		}
		return fmt.Errorf("join tailnet: %w", err)
	}
	// tailscaled terminates TLS for the Service and forwards each connection
	// over loopback with a PROXY header carrying the caller's tailnet address.
	ln, err := ts.ListenService(cfg.App.Service, tsnet.ServiceModeTCP{
		Port:                 cfg.App.Port,
		TerminateTLS:         true,
		PROXYProtocolVersion: 1,
	})
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.App.Service, err)
	}
	defer ln.Close()
	lc, err := ts.LocalClient()
	if err != nil {
		return err
	}

	api := &http.Client{
		Timeout: 15 * time.Second,
		// Proxy is deliberately nil: no proxy settings from the environment.
		Transport: &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second},
	}
	policy := tailnet.NewPolicy(api, tailnet.APIBaseURL, cfg.App.Tailnet,
		cfg.App.APIClientID, cfg.App.APIClientSecret.Reveal(), cfg.App.PolicyTTL)
	handler := server.New(
		tailnet.NewIdentifier(lc, cfg.App.Service).Identify,
		authz.New(policy, log),
		store,
		log,
	)

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(tailnet.ProxyListener{Listener: ln}) }()
	log.Info("serving", "url", "https://"+ln.FQDN, "service", cfg.App.Service)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// tsnetLogf adapts tsnet's printf-style logging to slog.
func tsnetLogf(log *slog.Logger, level slog.Level) logger.Logf {
	return func(format string, args ...any) {
		if log.Enabled(context.Background(), level) {
			msg := strings.TrimSpace(fmt.Sprintf(format, args...))
			log.Log(context.Background(), level, msg, "component", "tsnet")
		}
	}
}
