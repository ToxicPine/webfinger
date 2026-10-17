package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ToxicPine/webfinger/internal/config"
)

func env(kv ...string) []string {
	return append([]string{
		"WEBFINGER_TS_STATE_DIR=/var/lib/webfinger/tailscale",
		"WEBFINGER_TS_TAGS=tag:webfinger",
		"WEBFINGER_TS_API_CLIENT_ID=client",
		"WEBFINGER_TS_API_CLIENT_SECRET=s3cret",
		"WEBFINGER_DB_PATH=/var/lib/webfinger/accounts.db",
	}, kv...)
}

func TestComposedConfig(t *testing.T) {
	cfg, err := config.Load[Config](env())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Store.Path != "/var/lib/webfinger/accounts.db" || cfg.App.Tags[0] != "tag:webfinger" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestComposedConfigValidatesEveryPartInOnePhase(t *testing.T) {
	_, err := config.Load[Config](env("WEBFINGER_DB_PATH=relative.db", "WEBFINGER_POLICY_TTL=1s"))
	for _, want := range []string{"WEBFINGER_DB_PATH: must be a clean absolute", "WEBFINGER_POLICY_TTL"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v; want %q", err, want)
		}
	}
	for _, inside := range []string{"/var/lib/webfinger/tailscale/accounts.db", "/var/lib/webfinger/tailscale/..db"} {
		_, err = config.Load[Config](env("WEBFINGER_DB_PATH=" + inside))
		if err == nil || !strings.Contains(err.Error(), "must be outside WEBFINGER_TS_STATE_DIR") {
			t.Errorf("cross-field err for %s = %v", inside, err)
		}
	}
	_, err = config.Load[Config](slices.DeleteFunc(env(), func(s string) bool { return strings.HasPrefix(s, "WEBFINGER_DB_PATH=") }))
	if err == nil || !strings.Contains(err.Error(), "WEBFINGER_DB_PATH: required") {
		t.Errorf("backend required err = %v", err)
	}
}

func TestLoadReadsOnlyTheSnapshot(t *testing.T) {
	t.Setenv("WEBFINGER_TS_HOSTNAME", "from-process")
	t.Setenv("WEBFINGER_DB_PATH", "/from/process.db")
	snapshot := slices.DeleteFunc(env(), func(s string) bool { return strings.HasPrefix(s, "WEBFINGER_DB_PATH=") })
	if _, err := config.Load[Config](snapshot); err == nil {
		t.Fatal("Load used the process environment")
	}
	cfg, err := config.Load[Config](env())
	if err != nil || cfg.App.Hostname != "webfinger" {
		t.Fatalf("hostname = %q, %v", cfg.App.Hostname, err)
	}
}

func TestCaptureEnvironment(t *testing.T) {
	saved := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range saved {
			k, v, _ := strings.Cut(kv, "=")
			os.Setenv(k, v)
		}
	})
	os.Setenv("WEBFINGER_TS_HOSTNAME", "captured")
	os.Setenv("GODEBUG", "http2debug=0")

	got := captureEnvironment()
	if !slices.Contains(got, "WEBFINGER_TS_HOSTNAME=captured") {
		t.Fatal("snapshot lacks a variable")
	}
	if rest := os.Environ(); len(rest) != 1 || rest[0] != "GODEBUG=http2debug=0" {
		t.Fatalf("environment after capture = %v; want only GODEBUG", rest)
	}
}

// TestEnvironmentAndStdoutAudit checks the source: the environment is read
// only by captureEnvironment, once, and nothing writes to stdout.
func TestEnvironmentAndStdoutAudit(t *testing.T) {
	forbidden := map[string]bool{
		"os.Getenv": true, "os.LookupEnv": true, "os.ExpandEnv": true, "os.Setenv": true, "os.Clearenv": true,
		"syscall.Getenv": true, "syscall.Environ": true, "os.Stdout": true,
		"fmt.Print": true, "fmt.Printf": true, "fmt.Println": true,
		"log.Print": true, "log.Printf": true, "log.Println": true, "log.Fatal": true, "log.Fatalf": true,
	}
	var environReads, unsets []string
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "print" || id.Name == "println") {
						t.Errorf("%s: builtin %s writes unstructured output", path, id.Name)
					}
				}
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				name := pkg.Name + "." + sel.Sel.Name
				fn, _ := decl.(*ast.FuncDecl)
				where := path
				if fn != nil {
					where += ":" + fn.Name.Name
				}
				switch {
				case name == "os.Environ":
					environReads = append(environReads, where)
				case name == "os.Unsetenv":
					unsets = append(unsets, where)
				case forbidden[name]:
					t.Errorf("%s uses %s", where, name)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(root, "cmd", "webfinger", "main.go") + ":captureEnvironment"
	if len(environReads) != 1 || environReads[0] != capture {
		t.Errorf("os.Environ used at %v; want only %s", environReads, capture)
	}
	if len(unsets) != 1 || unsets[0] != capture {
		t.Errorf("os.Unsetenv used at %v; want only %s", unsets, capture)
	}
}
