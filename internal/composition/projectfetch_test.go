package composition

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	sumdbretry "code.eitanity.com/kanonarion/internal/adapters/sumdb/retrying"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
	fetchapp "code.eitanity.com/kanonarion/internal/fetch/application"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
)

// privateEnv is a Go environment naming corp.example.com private, or nothing.
func privateEnv(t *testing.T, private bool) *goenv.Env {
	t.Helper()
	t.Setenv("GOENV", "off")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")
	if private {
		t.Setenv("GOPRIVATE", "corp.example.com")
	} else {
		t.Setenv("GOPRIVATE", "")
	}
	return goenv.New()
}

func bareFetch() *fetchapp.FetchModuleUseCase {
	return fetchapp.NewFetchModuleUseCase(nil, nil, nil, nil, nil, nil, nil, "", nil)
}

func TestNewSumDB(t *testing.T) {
	env := privateEnv(t, false)
	t.Setenv("GOSUMDB", "off")
	c, err := NewSumDB(env, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewSumDB: %v", err)
	}
	if _, ok := c.(*sumdbretry.Client); !ok {
		t.Errorf("NewSumDB = %T, want the retrying client", c)
	}
	t.Setenv("GOSUMDB", "example.com+bad")
	if _, err := NewSumDB(env, t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), "creating checksum-database client") {
		t.Errorf("NewSumDB with a refused GOSUMDB = %v, want the refusal", err)
	}
}

func TestProjectGoSum(t *testing.T) {
	dir := t.TempDir()
	if got := ProjectGoSum(dir); got != "" {
		t.Errorf("ProjectGoSum without a go.sum = %q, want empty", got)
	}
	goSum := filepath.Join(dir, "go.sum")
	if err := os.WriteFile(goSum, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ProjectGoSum(dir); got != goSum {
		t.Errorf("ProjectGoSum = %q, want %q", got, goSum)
	}
}

// unreadableGoSum is a go.sum path that exists but cannot be read as a file.
func unreadableGoSum(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "go.sum")
	if err := os.Mkdir(p, 0o750); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProjectGoSumAnchor(t *testing.T) {
	uc := bareFetch()
	if got, err := ProjectGoSumAnchor(uc, "", nil); err != nil || got != uc {
		t.Errorf("ProjectGoSumAnchor without a go.sum = %v, %v; want the use case unchanged", got, err)
	}
	goSum := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(goSum, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectGoSumAnchor(uc, goSum, nil); err != nil {
		t.Errorf("ProjectGoSumAnchor: %v", err)
	}
	if _, err := ProjectGoSumAnchor(uc, unreadableGoSum(t), nil); err == nil || !strings.Contains(err.Error(), "for verification") {
		t.Errorf("ProjectGoSumAnchor over an unreadable go.sum = %v, want the read error", err)
	}
}

func TestPrivateModules(t *testing.T) {
	uc := bareFetch()
	if got, err := PrivateModules(privateEnv(t, false), uc, "", nil); err != nil || got != uc {
		t.Errorf("PrivateModules without a private pattern = %v, %v; want the use case unchanged", got, err)
	}
	env := privateEnv(t, true)
	if _, err := PrivateModules(env, uc, "", nil); err != nil {
		t.Errorf("PrivateModules without a go.sum: %v", err)
	}
	goSum := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(goSum, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrivateModules(env, uc, goSum, nil); err != nil {
		t.Errorf("PrivateModules: %v", err)
	}
	if _, err := PrivateModules(env, uc, unreadableGoSum(t), nil); err == nil || !strings.Contains(err.Error(), "for private modules") {
		t.Errorf("PrivateModules over an unreadable go.sum = %v, want the read error", err)
	}
}

// publicProxy stands for the module proxy; the private route never reaches it.
type publicProxy struct{ fetchports.ModuleProxy }

func TestPrivateRoute(t *testing.T) {
	public := &publicProxy{}
	if got := PrivateRoute(privateEnv(t, false), public, "", "", nil); got != fetchports.ModuleProxy(public) {
		t.Errorf("PrivateRoute without a private pattern = %T, want the proxy unchanged", got)
	}
	env := privateEnv(t, true)
	coord := coordinatetest.MustNew("corp.example.com/lib", "v1.0.0")
	// The module cache holds nothing, and GOPROXY=off keeps the go command
	// from fetching: the answer comes from the module-cache route.
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOPROXY", "off")
	if _, err := PrivateRoute(env, public, "", "", nil).Info(t.Context(), coord); err == nil || strings.Contains(err.Error(), "read from the module cache") {
		t.Errorf("a private module absent from the module cache = %v, want the module cache's answer", err)
	}
	t.Setenv("PATH", t.TempDir())
	_, err := PrivateRoute(env, public, "", "", nil).Info(t.Context(), coord)
	if err == nil || !strings.Contains(err.Error(), "go toolchain not found on PATH") {
		t.Errorf("a private module with no go command = %v, want the module-cache route's refusal", err)
	}
}

// goEnvGOMODCACHE reports the go command's module cache, and its words when it fails.
func TestGoEnvGOMODCACHE(t *testing.T) {
	want := t.TempDir()
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", want)
	if got, err := goEnvGOMODCACHE(t.Context()); err != nil || got != want {
		t.Errorf("goEnvGOMODCACHE = %q, %v; want %q", got, err, want)
	}
	t.Setenv("GOTOOLCHAIN", "bogus")
	if _, err := goEnvGOMODCACHE(t.Context()); err == nil || !strings.Contains(err.Error(), `invalid GOTOOLCHAIN "bogus"`) {
		t.Errorf("goEnvGOMODCACHE under a refused GOTOOLCHAIN = %v, want the go command's words", err)
	}
}
