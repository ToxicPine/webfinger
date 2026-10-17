package config

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// Validator is a composed configuration that checks itself in full.
type Validator interface{ Validate() error }

// ownedPrefix marks variables this program owns; undeclared ones are typos.
const ownedPrefix = "WEBFINGER_"

// foreignPrefixes match knobs that dependencies read during package
// initialization, before the environment is captured and cleared: Tailscale's
// TS_* and TSNET_* (envknob) and netlink's NLDEBUG. Setting one is rejected
// because it would act outside this configuration. Knobs read later (such
// as SSLKEYLOGFILE or BBOLT_VERIFY) see an empty environment.
var foreignPrefixes = []string{"TS_", "TSNET_", "NLDEBUG"}

// Load decodes environ into a T and validates the whole of it in one phase.
// It reads nothing but environ. Errors name variables, never their values.
func Load[T Validator](environ []string) (T, error) {
	var cfg T
	vars := env.ToMap(environ)

	// Options.Environment replaces the library's default os.Environ() snapshot,
	// which by now holds only GODEBUG (see captureEnvironment in main).
	params, err := env.GetFieldParamsWithOptions(&cfg, env.Options{Environment: vars})
	if err != nil {
		return cfg, err
	}
	declared := map[string]bool{}
	var errs []error
	for _, p := range params {
		if declared[p.Key] {
			errs = append(errs, fmt.Errorf("%s: declared by more than one setting", p.Key))
		}
		declared[p.Key] = true
	}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		switch {
		case strings.HasPrefix(name, ownedPrefix) && !declared[name]:
			errs = append(errs, fmt.Errorf("%s: unknown setting", name))
		case slices.ContainsFunc(foreignPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }):
			errs = append(errs, fmt.Errorf("%s: dependency environment knobs are not supported; use WEBFINGER_* settings", name))
		}
	}
	if len(errs) > 0 {
		return cfg, errors.Join(errs...)
	}

	// Parsers name the variable being parsed, tracked through OnSet (which the
	// library calls just before parsing it), and never echo its value.
	var current string
	invalid := func(rule string) error { return settingError{fmt.Errorf("%s: %s", current, rule)} }
	opts := env.Options{
		Environment: vars,
		OnSet:       func(key string, _ any, _ bool) { current = key },
		FuncMap: map[reflect.Type]env.ParserFunc{
			reflect.TypeFor[uint16](): func(v string) (any, error) {
				n, err := strconv.ParseUint(v, 10, 16)
				if err != nil {
					return nil, invalid("must be a port number")
				}
				return uint16(n), nil
			},
			reflect.TypeFor[time.Duration](): func(v string) (any, error) {
				d, err := time.ParseDuration(v)
				if err != nil {
					return nil, invalid("must be a duration such as 30s or 5m")
				}
				return d, nil
			},
		},
	}
	if err := env.ParseWithOptions(&cfg, opts); err != nil {
		return cfg, redactValues(err)
	}
	return cfg, cfg.Validate()
}

// settingError is a parse error written by Load, known to omit the value.
type settingError struct{ error }

// redactValues rebuilds decoding errors from parts known not to carry values.
func redactValues(err error) error {
	var agg env.AggregateError
	if !errors.As(err, &agg) {
		return errors.New("invalid configuration")
	}
	errs := make([]error, 0, len(agg.Errors))
	for _, e := range agg.Errors {
		var (
			parse  env.ParseError
			ours   settingError
			notSet env.VarIsNotSetError
			empty  env.EmptyVarError
		)
		switch {
		case errors.As(e, &parse) && errors.As(parse.Err, &ours):
			errs = append(errs, ours.error)
		case errors.As(e, &parse): // another parser's message could quote the value
			errs = append(errs, fmt.Errorf("field %s: invalid value", parse.Name))
		case errors.As(e, &notSet):
			errs = append(errs, fmt.Errorf("%s: required", notSet.Key))
		case errors.As(e, &empty):
			errs = append(errs, fmt.Errorf("%s: must not be empty", empty.Key))
		default:
			errs = append(errs, errors.New("invalid configuration schema"))
		}
	}
	return errors.Join(errs...)
}
