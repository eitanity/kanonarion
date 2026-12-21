package goenv_test

import (
	"os"
	"path/filepath"
	"testing"

	"code.eitanity.com/kanonarion/internal/adapters/goenv"
)

// writeEnvFile writes a Go env file at a path unique to this subtest and points
// $GOENV at it. A unique path matters: the parsed file is cached per path, and
// two subtests sharing one would read the first one's contents.
func writeEnvFile(t *testing.T, contents string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("writing env file: %v", err)
	}
	t.Setenv("GOENV", path)
}

// noEnvFile points $GOENV at a path that does not exist, so a test asserting on
// the environment variable alone cannot be answered by whatever this developer's
// real ~/.config/go/env happens to say.
func noEnvFile(t *testing.T) {
	t.Helper()
	t.Setenv("GOENV", filepath.Join(t.TempDir(), "absent"))
}

// TestEnv_InstancesShareNothing: two Envs pointed at two env files each answer
// from their own, and an Env built after a file changed reads it as it stands.
func TestEnv_InstancesShareNothing(t *testing.T) {
	t.Setenv("GOPRIVATE", "")
	dir := t.TempDir()
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("writing env file: %v", err)
		}
	}
	fileA, fileB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write(fileA, "GOPRIVATE=a.example.com\n")
	write(fileB, "GOPRIVATE=b.example.com\n")

	a, b := goenv.New(), goenv.New()
	t.Setenv("GOENV", fileA)
	if !a.PrivateModulePath("a.example.com/m") || a.PrivateModulePath("b.example.com/m") {
		t.Errorf("the Env pointed at %s does not answer from it: GOPRIVATE=%q", fileA, a.Value("GOPRIVATE"))
	}
	t.Setenv("GOENV", fileB)
	if !b.PrivateModulePath("b.example.com/m") || b.PrivateModulePath("a.example.com/m") {
		t.Errorf("the Env pointed at %s does not answer from it: GOPRIVATE=%q", fileB, b.Value("GOPRIVATE"))
	}

	write(fileB, "GOPRIVATE=c.example.com\n")
	if got := goenv.New().Value("GOPRIVATE"); got != "c.example.com" {
		t.Errorf("a new Env answers %q, want c.example.com: it shares the first Env's read", got)
	}
}

// TestValue_SeesTheEnvFileRewritten: a `go env -w` made after the first read
// is what the same Env answers next. Each rewrite changes the file's size, so
// the test does not depend on the filesystem's modification-time granularity.
func TestValue_SeesTheEnvFileRewritten(t *testing.T) {
	clearPrivateEnv(t)
	t.Setenv("GOPROXY", "")
	path := filepath.Join(t.TempDir(), "env")
	writeFile(t, path, "GOPROXY=https://proxy.example\n")
	t.Setenv("GOENV", path)
	env := goenv.New()
	if got := env.Value("GOPROXY"); got != "https://proxy.example" {
		t.Fatalf("Value(GOPROXY) = %q before the rewrite", got)
	}
	if env.NetworkForbidden() {
		t.Fatal("NetworkForbidden() = true before the rewrite")
	}
	if _, ok := env.NoProxy("corp.example.com/x"); ok {
		t.Fatal("NoProxy matched before GOPRIVATE was written")
	}

	writeFile(t, path, "GOPROXY=off\nGOPRIVATE=corp.example.com/*\n")
	if got := env.Value("GOPROXY"); got != "off" {
		t.Errorf("Value(GOPROXY) = %q after the rewrite, want off", got)
	}
	if !env.NetworkForbidden() {
		t.Error("NetworkForbidden() = false after GOPROXY=off was written")
	}
	if _, ok := env.NoProxy("corp.example.com/x"); !ok {
		t.Error("NoProxy does not match corp.example.com/x after GOPRIVATE was written")
	}
}

// TestValue_ReadsAnEnvFileCreatedLater: an absent file is the empty set until
// it appears, and the empty set again once it is removed.
func TestValue_ReadsAnEnvFileCreatedLater(t *testing.T) {
	t.Setenv("GOPROXY", "")
	path := filepath.Join(t.TempDir(), "env")
	t.Setenv("GOENV", path)
	env := goenv.New()
	if got := env.Value("GOPROXY"); got != "" {
		t.Fatalf("Value(GOPROXY) = %q with no env file", got)
	}
	writeFile(t, path, "GOPROXY=off\n")
	if got := env.Value("GOPROXY"); got != "off" {
		t.Errorf("Value(GOPROXY) = %q after the file was created, want off", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("removing the env file: %v", err)
	}
	if got := env.Value("GOPROXY"); got != "" {
		t.Errorf("Value(GOPROXY) = %q after the file was removed, want empty", got)
	}
}

// TestValue_FollowsTheEnvFileThroughASymlink: $GOENV naming a link is read
// through it, so a rewrite of the target and a repointed link are both seen.
func TestValue_FollowsTheEnvFileThroughASymlink(t *testing.T) {
	t.Setenv("GOPROXY", "")
	dir := t.TempDir()
	a, b, link := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "env")
	writeFile(t, a, "GOPROXY=https://a.example\n")
	writeFile(t, b, "GOPROXY=off\n")
	if err := os.Symlink(a, link); err != nil {
		t.Fatalf("linking the env file: %v", err)
	}
	t.Setenv("GOENV", link)
	env := goenv.New()
	if got := env.Value("GOPROXY"); got != "https://a.example" {
		t.Fatalf("Value(GOPROXY) = %q through the link", got)
	}

	writeFile(t, a, "GOPROXY=https://a2.example\n")
	if got := env.Value("GOPROXY"); got != "https://a2.example" {
		t.Errorf("Value(GOPROXY) = %q after the link's target was rewritten, want https://a2.example", got)
	}

	if err := os.Remove(link); err != nil {
		t.Fatalf("removing the link: %v", err)
	}
	if err := os.Symlink(b, link); err != nil {
		t.Fatalf("repointing the link: %v", err)
	}
	if got := env.Value("GOPROXY"); got != "off" {
		t.Errorf("Value(GOPROXY) = %q after the link was repointed, want off", got)
	}
}

// TestValue_AnEnvFileThatCannotBeStatIsEmpty: a path that cannot be stat'd for
// a reason other than absence answers as an unreadable file does.
func TestValue_AnEnvFileThatCannotBeStatIsEmpty(t *testing.T) {
	t.Setenv("GOPROXY", "")
	notADir := filepath.Join(t.TempDir(), "file")
	writeFile(t, notADir, "GOPROXY=off\n")
	t.Setenv("GOENV", filepath.Join(notADir, "env"))
	if got := goenv.New().Value("GOPROXY"); got != "" {
		t.Errorf("Value(GOPROXY) = %q from a path under a regular file, want empty", got)
	}
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// TestValue_EnvironmentWinsOverFile pins the go command's precedence: a
// variable set in the process environment is the answer, and the env file is
// not consulted for it.
func TestValue_EnvironmentWinsOverFile(t *testing.T) {
	writeEnvFile(t, "GOPROXY=off\n")
	t.Setenv("GOPROXY", "https://proxy.example.com")

	if got := goenv.New().Proxy(); got != "https://proxy.example.com" {
		t.Errorf("Proxy() = %q, want the environment's value", got)
	}
	if goenv.New().NetworkForbidden() {
		t.Error("NetworkForbidden() = true; the environment names a proxy and outranks the file")
	}
}

// TestValue_FileConsultedWhenUnset is member 5's whole point: `go env -w
// GOPROXY=off` sets nothing in the process environment, and a reader that only
// looked at os.Getenv saw an operator's declared air gap as "unset".
func TestValue_FileConsultedWhenUnset(t *testing.T) {
	writeEnvFile(t, "GOPROXY=off\nGOSUMDB=sum.golang.org\n")
	t.Setenv("GOPROXY", "")

	if got := goenv.New().Proxy(); got != "off" {
		t.Errorf("Proxy() = %q, want off read from the env file", got)
	}
	if !goenv.New().NetworkForbidden() {
		t.Error("NetworkForbidden() = false; `go env -w GOPROXY=off` must forbid the network")
	}
	if got := goenv.New().Value("GOSUMDB"); got != "sum.golang.org" {
		t.Errorf("Value(GOSUMDB) = %q, want the file's value", got)
	}
}

// TestValue_EmptyEnvironmentFallsThrough guards the distinction the go command
// draws: an empty variable is "this shell says nothing", not "this shell says
// empty", so the file still answers.
func TestValue_EmptyEnvironmentFallsThrough(t *testing.T) {
	writeEnvFile(t, "GOPRIVATE=corp.example.com\n")
	t.Setenv("GOPRIVATE", "")

	if got := goenv.New().Value("GOPRIVATE"); got != "corp.example.com" {
		t.Errorf("Value(GOPRIVATE) = %q, want the file's value", got)
	}
}

// TestValue_GOENVOff disables the env file entirely, as the go command does.
func TestValue_GOENVOff(t *testing.T) {
	t.Setenv("GOENV", "off")
	t.Setenv("GOPROXY", "")

	if got := goenv.New().Proxy(); got != "" {
		t.Errorf("Proxy() = %q, want empty: GOENV=off means no file is read", got)
	}
	if goenv.New().NetworkForbidden() {
		t.Error("NetworkForbidden() = true with no source naming off")
	}
}

// TestValue_AbsentFileIsNotAnError: the env file is optional, and a process
// without one must not behave differently from one whose file is empty.
func TestValue_AbsentFileIsNotAnError(t *testing.T) {
	noEnvFile(t)
	t.Setenv("GOPROXY", "")

	if got := goenv.New().Proxy(); got != "" {
		t.Errorf("Proxy() = %q, want empty", got)
	}
}

// TestParse_MalformedLinesIgnored: a hand-edited file must not make an egress
// decision unreadable. Lines without "=" and lines with an empty key are
// skipped; the rest still answer.
func TestParse_MalformedLinesIgnored(t *testing.T) {
	writeEnvFile(t, "\r\nnot-an-assignment\n=novalue\nGOPROXY=off\r\nGOFLAGS=-mod=mod\n")
	t.Setenv("GOPROXY", "")

	if got := goenv.New().Proxy(); got != "off" {
		t.Errorf("Proxy() = %q, want off", got)
	}
	if got := goenv.New().Value("GOFLAGS"); got != "-mod=mod" {
		t.Errorf("Value(GOFLAGS) = %q, want -mod=mod (a value containing '=' keeps it)", got)
	}
}

// TestFirstProxyEntry_Grammar pins Go's list grammar, including the case that
// decides whether the air gap is honoured: `off` first terminates the chain,
// while `off` after a URL is never reached.
func TestFirstProxyEntry_Grammar(t *testing.T) {
	for _, tc := range []struct{ list, want string }{
		{"", ""},
		{",,", ""},
		{"off", "off"},
		{" off ", "off"},
		{"off,https://proxy.example.com", "off"},
		{"https://proxy.example.com,off", "https://proxy.example.com"},
		{"https://a|https://b", "https://a"},
		{",off|direct", "off"},
		{"direct", "direct"},
	} {
		if got := goenv.FirstProxyEntry(tc.list); got != tc.want {
			t.Errorf("FirstProxyEntry(%q) = %q, want %q", tc.list, got, tc.want)
		}
	}
}

// TestNetworkForbidden_OnlyOff: `direct` is a different route to the network,
// not the absence of one, and must not be read as an air gap.
func TestNetworkForbidden_OnlyOff(t *testing.T) {
	noEnvFile(t)
	for _, tc := range []struct {
		proxy string
		want  bool
	}{
		{"off", true},
		{"OFF", false}, // the go command is case-sensitive here; so is this
		{"direct", false},
		{"", false},
		{"https://proxy.example.com", false},
		{"https://proxy.example.com,off", false},
		{"off,https://proxy.example.com", true},
	} {
		t.Setenv("GOPROXY", tc.proxy)
		if got := goenv.New().NetworkForbidden(); got != tc.want {
			t.Errorf("NetworkForbidden() with GOPROXY=%q = %v, want %v", tc.proxy, got, tc.want)
		}
	}
}

// BenchmarkNetworkForbidden measures what every egress decision pays when the
// env file has not changed: one stat and the cached map lookup.
func BenchmarkNetworkForbidden(b *testing.B) {
	b.Setenv("GOENV", filepath.Join(b.TempDir(), "absent"))
	b.Setenv("GOPROXY", "")
	env := goenv.New()
	for b.Loop() {
		_ = env.NetworkForbidden()
	}
}

// BenchmarkNetworkForbidden_EveryResolutionReadsTheFile measures the
// pessimistic case the cache exists to avoid: a resolution that has to open,
// read and parse the env file. It defeats the cache by alternating $GOENV
// between two files, so the per-op figure includes one os.Setenv as well as the
// read — an over-estimate, which is the safe direction for a cost claim.
func BenchmarkNetworkForbidden_EveryResolutionReadsTheFile(b *testing.B) {
	dir := b.TempDir()
	paths := [2]string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("GOPROXY=off\nGOFLAGS=-mod=mod\nGOSUMDB=sum.golang.org\n"), 0o600); err != nil {
			b.Fatalf("writing env file: %v", err)
		}
	}
	b.Setenv("GOPROXY", "")
	b.Setenv("GOENV", paths[0])
	env := goenv.New()
	var i int
	for b.Loop() {
		i++
		if err := os.Setenv("GOENV", paths[i%2]); err != nil {
			b.Fatalf("setting GOENV: %v", err)
		}
		_ = env.NetworkForbidden()
	}
}

// The TestDeclare cases: a command-line GOPROXY wins over the environment and
// the env file in both directions, a forbidding one is exported for children,
// and restoring puts back exactly what was there.

func TestDeclare_OffOverALiveEnvironment(t *testing.T) {
	noEnvFile(t)
	t.Setenv("GOPROXY", "https://proxy.example.com")
	restore, err := goenv.Declare("off")
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if !goenv.New().NetworkForbidden() || os.Getenv("GOPROXY") != "off" {
		t.Errorf("forbidden=%v GOPROXY=%q, want the air gap declared and exported", goenv.New().NetworkForbidden(), os.Getenv("GOPROXY"))
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if goenv.New().NetworkForbidden() || os.Getenv("GOPROXY") != "https://proxy.example.com" {
		t.Errorf("after restore: forbidden=%v GOPROXY=%q", goenv.New().NetworkForbidden(), os.Getenv("GOPROXY"))
	}
}

func TestDeclare_OffWithTheVariableUnset(t *testing.T) {
	noEnvFile(t)
	t.Setenv("GOPROXY", "")
	if err := os.Unsetenv("GOPROXY"); err != nil {
		t.Fatalf("unsetting GOPROXY: %v", err)
	}
	restore, err := goenv.Declare("off,https://proxy.example.com")
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if !goenv.New().NetworkForbidden() {
		t.Error("an off-first list did not forbid the network")
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, set := os.LookupEnv("GOPROXY"); set {
		t.Error("restore left GOPROXY set where it was unset")
	}
}

func TestDeclare_AProxyURLOverAnAirGappedEnvFile(t *testing.T) {
	writeEnvFile(t, "GOPROXY=off\n")
	t.Setenv("GOPROXY", "")
	restore, err := goenv.Declare("https://proxy.example.com")
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if goenv.New().NetworkForbidden() || goenv.New().Proxy() != "https://proxy.example.com" {
		t.Errorf("forbidden=%v proxy=%q, want the flag's proxy", goenv.New().NetworkForbidden(), goenv.New().Proxy())
	}
	if os.Getenv("GOPROXY") != "https://proxy.example.com" {
		t.Errorf("the flag's proxy was not exported to children: GOPROXY=%q", os.Getenv("GOPROXY"))
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !goenv.New().NetworkForbidden() {
		t.Error("after restore the env file's air gap is not back")
	}
}

func TestDeclare_AnEmptyValueDeclaresNothing(t *testing.T) {
	noEnvFile(t)
	t.Setenv("GOPROXY", "off")
	restore, err := goenv.Declare("  ")
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if !goenv.New().NetworkForbidden() {
		t.Error("an empty flag overrode the environment")
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
}

func TestDeclare_DirectLeavesTheEnvironmentInForce(t *testing.T) {
	noEnvFile(t)
	t.Setenv("GOPROXY", "off")
	restore, err := goenv.Declare("direct,https://proxy.example.com")
	if err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if goenv.New().Proxy() != "off" || !goenv.New().NetworkForbidden() || os.Getenv("GOPROXY") != "off" {
		t.Errorf("proxy=%q forbidden=%v GOPROXY=%q, want the environment's off in force", goenv.New().Proxy(), goenv.New().NetworkForbidden(), os.Getenv("GOPROXY"))
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
}
