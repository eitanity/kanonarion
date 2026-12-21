package gotoolchain_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"code.eitanity.com/kanonarion/internal/walk/adapters/buildlist/gotoolchain"
)

// requireToolchain skips a test that measures what a real go command does.
func requireToolchain(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go toolchain is not on PATH; this test measures real resolution")
	}
}

// TestSupportedTargets_ComesFromTheToolchainInHand pins the authority: the set
// of platforms is read off the installed Go, never compiled in, so a port added
// or dropped by a release moves this answer with it.
func TestSupportedTargets_ComesFromTheToolchainInHand(t *testing.T) {
	requireToolchain(t)

	got, err := gotoolchain.New("", gotoolchain.NewDistLists(), nil).SupportedTargets(context.Background())
	if err != nil {
		t.Fatalf("SupportedTargets: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("the toolchain named no platform")
	}
	want, err := exec.Command("go", "tool", "dist", "list").Output() // #nosec G204 -- fixed binary, literal arguments
	if err != nil {
		t.Fatalf("go tool dist list: %v", err)
	}
	lines := 0
	for _, b := range want {
		if b == '\n' {
			lines++
		}
	}
	if len(got) != lines {
		t.Errorf("SupportedTargets returned %d pairs; `go tool dist list` printed %d", len(got), lines)
	}
	host := false
	for _, tt := range got {
		if tt == goenv.Host() {
			host = true
		}
	}
	if !host {
		t.Errorf("the list does not contain this host's own platform %s", goenv.Host())
	}
}

// TestSupports_RefusesAPairTheToolchainDoesNotBuild is the fail-closed half. The
// toolchain refuses an unlisted pair on its own, but its sentence names neither
// half of the pair, so the refusal has to happen here to be readable.
func TestSupports_RefusesAPairTheToolchainDoesNotBuild(t *testing.T) {
	requireToolchain(t)
	r := gotoolchain.New("", gotoolchain.NewDistLists(), nil)
	unlisted, err := goenv.ParseTarget("windows/riscv64")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}

	ok, offered, err := r.Supports(context.Background(), unlisted)
	if err != nil {
		t.Fatalf("Supports: %v", err)
	}
	if ok {
		t.Errorf("%s reported as supported", unlisted)
	}
	if len(offered) == 0 {
		t.Error("the refusal carries no list of what the toolchain does offer")
	}
}

// TestSupports_UndeclaredAsksNothing is the friction guarantee, stated as a
// property rather than as a timing: the default path must not reach the
// toolchain at all. A go binary that does not exist would fail if it did.
func TestSupports_UndeclaredAsksNothing(t *testing.T) {
	r := gotoolchain.New(filepath.Join(t.TempDir(), "no-such-go"), gotoolchain.NewDistLists(), nil)

	ok, offered, err := r.Supports(context.Background(), goenv.Target{})
	if err != nil {
		t.Fatalf("an undeclared target asked the toolchain a question: %v", err)
	}
	if !ok || offered != nil {
		t.Errorf("Supports(undeclared) = (%t, %d pairs), want (true, no list)", ok, len(offered))
	}
}

// TestBuildEnvironment_RecordsTheDeclaredTargetNotTheInheritedOne is the leak
// this ticket closes, measured where the walk record's frame is produced: an
// export in the parent process must reach no resolution, and a declaration must
// reach every one.
func TestBuildEnvironment_RecordsTheDeclaredTargetNotTheInheritedOne(t *testing.T) {
	requireToolchain(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/frame\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatalf("writing go.mod: %v", err)
	}
	t.Setenv("GOOS", "windows")
	t.Setenv("GOARCH", "arm64")

	_, goos, goarch := gotoolchain.New("", gotoolchain.NewDistLists(), nil).BuildEnvironment(context.Background(), dir)
	if goos != goenv.Host().GOOS() || goarch != goenv.Host().GOARCH() {
		t.Errorf("with no target declared the probe recorded %s/%s; the inherited export chose the platform, "+
			"and the record cannot say so", goos, goarch)
	}

	declared, err := goenv.ParseTarget("wasip1/wasm")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}
	_, goos, goarch = gotoolchain.New("", gotoolchain.NewDistLists(), nil).WithTarget(declared).BuildEnvironment(context.Background(), dir)
	if goos != "wasip1" || goarch != "wasm" {
		t.Errorf("the declared target reached the probe as %s/%s, want wasip1/wasm", goos, goarch)
	}
}

// fakeGo writes an executable standing in for the go command, printing the given
// lines on stdout and exiting with code. It is how the failure seams below are
// reached without breaking the real toolchain.
func fakeGo(t *testing.T, stdout string, code int) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "go")
	script := "#!/bin/sh\nprintf '%s' '" + stdout + "'\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in that must be executable
		t.Fatalf("writing the stand-in go: %v", err)
	}
	return bin
}

// TestSupportedTargets_AToolchainThatCannotAnswerIsNotAnEmptyAnswer holds the
// three failure seams apart. Each one must refuse, because answering
// "unsupported" out of a probe that did not work would refuse every pair a
// caller could name.
func TestSupportedTargets_AToolchainThatCannotAnswerIsNotAnEmptyAnswer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
		code   int
		says   string
	}{
		{name: "non-zero exit", stdout: "", code: 1, says: "go tool dist list"},
		{name: "silence", stdout: "\n\n", code: 0, says: "named no platform"},
		{name: "not a pair", stdout: "linux-amd64\n", code: 0, says: "not a GOOS/GOARCH pair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gotoolchain.New(fakeGo(t, tc.stdout, tc.code), gotoolchain.NewDistLists(), nil).SupportedTargets(context.Background())
			if err == nil {
				t.Fatal("a toolchain that could not answer was read as an answer")
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("refusal %q does not say %q", err, tc.says)
			}
		})
	}
}

// TestSupportedTargets_IsAskedOncePerToolchain is the friction half of the
// validation: one operation validating several targets must not pay a
// subprocess each time, even through a second resolver built on the same cache.
// A second cache shares nothing, so it asks again. The stand-in records every
// invocation, so a call that reached it would show up.
func TestSupportedTargets_IsAskedOncePerToolchain(t *testing.T) {
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "go"), filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho call >> " + log + "\nprintf 'linux/amd64\\nwindows/amd64\\n'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in that must be executable
		t.Fatalf("writing the stand-in go: %v", err)
	}
	lists := gotoolchain.NewDistLists()
	calls := func() int {
		t.Helper()
		data, err := os.ReadFile(log) // #nosec G304 -- written by this test into its own t.TempDir()
		if err != nil {
			t.Fatalf("reading the call log: %v", err)
		}
		return strings.Count(string(data), "call")
	}
	for range 3 {
		if _, err := gotoolchain.New(bin, lists, nil).SupportedTargets(context.Background()); err != nil {
			t.Fatalf("SupportedTargets: %v", err)
		}
	}
	if got := calls(); got != 1 {
		t.Errorf("the toolchain was asked %d times; the list is memoised per toolchain", got)
	}

	if _, err := gotoolchain.New(bin, gotoolchain.NewDistLists(), nil).SupportedTargets(context.Background()); err != nil {
		t.Fatalf("SupportedTargets: %v", err)
	}
	if got := calls(); got != 2 {
		t.Errorf("the toolchain was asked %d times in all; a second cache holds none of the first's lists", got)
	}
}

// TestSupports_ReportsAProbeItCouldNotRun: a target that could not be checked is
// neither supported nor refused as unsupported — the caller is told the check
// failed.
func TestSupports_ReportsAProbeItCouldNotRun(t *testing.T) {
	declared, err := goenv.ParseTarget("windows/amd64")
	if err != nil {
		t.Fatalf("ParseTarget: %v", err)
	}

	ok, offered, err := gotoolchain.New(filepath.Join(t.TempDir(), "no-such-go"), gotoolchain.NewDistLists(), nil).
		Supports(context.Background(), declared)

	if err == nil {
		t.Fatal("a probe that could not run reported an answer")
	}
	if ok || offered != nil {
		t.Errorf("Supports = (%t, %d pairs) beside an error", ok, len(offered))
	}
}

// TestResolve_UnderATinyGoFrame holds the split the frame makes: every child
// runs the merged root's own go and sees TinyGo's environment, the list children
// alone get its tags, and the build list records the frame it was resolved under.
func TestResolve_UnderATinyGoFrame(t *testing.T) {
	frame, root := tinyGoFrame(t)
	pair, err := goenv.NewTarget("linux", "arm")
	if err != nil {
		t.Fatal(err)
	}
	bin, log := loggingFakeGo(t)
	if err = os.MkdirAll(filepath.Join(root, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(bin, filepath.Join(root, "bin", "go")); err != nil {
		t.Fatal(err)
	}

	bl, err := gotoolchain.New(filepath.Join(t.TempDir(), "not-the-frames-go"), gotoolchain.NewDistLists(), nil).WithTarget(pair).WithTinyGo(frame).Resolve(context.Background(), filepath.Dir(bin))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if bl.GOOS != "linux" || bl.GOARCH != "arm" || bl.GOARM != "6" || bl.TinyGoTarget != "pico" ||
		bl.TinyGoVersion != "0.42.0" || strings.Join(bl.TinyGoTags, ",") != "tinygo,pico" {
		t.Errorf("build list frame = %+v", bl)
	}
	if bl.TinyGo == nil || bl.TinyGo.Target != "pico" {
		t.Errorf("build list TinyGo facts = %+v, want the pico split recorded", bl.TinyGo)
	}
	raw, err := os.ReadFile(log) // #nosec G304 -- the test's own log
	if err != nil {
		t.Fatal(err)
	}
	assertTinyGoChildren(t, strings.Split(strings.TrimSpace(string(raw)), "\n"), root)
}

// assertTinyGoChildren holds each child to the frame: TinyGo's environment on
// every one but the probe of Go's own GOROOT, and the tags on the lists alone.
func assertTinyGoChildren(t *testing.T, calls []string, root string) {
	t.Helper()
	if len(calls) != 5 {
		t.Fatalf("children = %q, want list, mod graph, env, the package listing and Go's GOROOT", calls)
	}
	for _, c := range calls {
		// Go's own GOROOT is asked outside the frame: under it GOROOT is TinyGo's
		// merged tree, which is the thing being told apart from Go's.
		if strings.HasPrefix(c, "env GOROOT ") {
			if strings.Contains(c, "GOROOT="+root+" ") {
				t.Errorf("child %q asked Go's GOROOT under the TinyGo frame", c)
			}
			continue
		}
		if !strings.HasSuffix(c, "| GOROOT="+root+" GOARM=6 CGO_ENABLED=1") {
			t.Errorf("child %q did not see the TinyGo environment", c)
		}
		if tagged, isList := strings.Contains(c, "-tags=tinygo,pico"), strings.HasPrefix(c, "list "); tagged != isList {
			t.Errorf("child %q: tagged=%t, want tags on the list children only", c, tagged)
		}
	}
}

// tinyGoFrame is a pico frame over a GOROOT holding src.
func tinyGoFrame(t *testing.T) (goenv.TinyGo, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	frame, err := goenv.NewTinyGo("pico", "0.42.0", "go1.27.2", "linux", "arm", "6", root, root, "thumbv6m-unknown-unknown-eabi", []string{"tinygo", "pico"})
	if err != nil {
		t.Fatalf("NewTinyGo: %v", err)
	}
	return frame, root
}

// loggingFakeGo stands in for the go command, logging each call's arguments and
// the TinyGo variables it saw, and answering list, mod graph and env.
func loggingFakeGo(t *testing.T) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls.log")
	bin = filepath.Join(dir, "go")
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		`echo "$* | GOROOT=$GOROOT GOARM=$GOARM CGO_ENABLED=$CGO_ENABLED" >> ` + log + "\n" +
		`case "$*" in *-deps*) ;; list*) echo '{"Path":"example.com/frame","Main":true}' ;; "env GOROOT") echo ` + dir + ` ;; env*) printf 'go1.27.2\n%s\n%s\n' "$GOOS" "$GOARCH" ;; esac` + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in that must be executable
		t.Fatal(err)
	}
	return bin, log
}

// placeGo writes a stand-in go printing platforms at path by renaming it into
// place, as a toolchain upgrade replaces its binary.
func placeGo(t *testing.T, path string, platforms ...string) {
	t.Helper()
	tmp := path + ".new"
	script := "#!/bin/sh\nprintf '" + strings.Join(platforms, "\\n") + "\\n'\n"
	if err := os.WriteFile(tmp, []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in that must be executable
		t.Fatalf("writing the stand-in go: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("placing the stand-in go: %v", err)
	}
}

func supportedTargets(t *testing.T, bin string, lists *gotoolchain.DistLists) []string {
	t.Helper()
	got, err := gotoolchain.New(bin, lists, nil).SupportedTargets(context.Background())
	if err != nil {
		t.Fatalf("SupportedTargets: %v", err)
	}
	out := make([]string, len(got))
	for i, target := range got {
		out[i] = target.String()
	}
	return out
}

// TestSupportedTargets_AToolchainReplacedInPlaceIsAskedAgain: the list is held
// per binary as it stands on disk, so a go replaced at the same path or behind
// a link, or a link repointed at another, answers with its own list. Each replacement
// changes the script's size, so the test does not depend on the filesystem's
// modification-time granularity.
func TestSupportedTargets_AToolchainReplacedInPlaceIsAskedAgain(t *testing.T) {
	dir := t.TempDir()
	lists := gotoolchain.NewDistLists()

	bin := filepath.Join(dir, "go")
	placeGo(t, bin, "linux/amd64")
	if got := supportedTargets(t, bin, lists); strings.Join(got, " ") != "linux/amd64" {
		t.Fatalf("first list = %v", got)
	}
	placeGo(t, bin, "linux/amd64", "linux/riscv64")
	if got := supportedTargets(t, bin, lists); strings.Join(got, " ") != "linux/amd64 linux/riscv64" {
		t.Errorf("after the replacement the list is %v, want both platforms", got)
	}

	a, b, link := filepath.Join(dir, "go-a"), filepath.Join(dir, "go-b"), filepath.Join(dir, "go-link")
	placeGo(t, a, "linux/amd64")
	placeGo(t, b, "linux/amd64", "windows/amd64")
	if err := os.Symlink(a, link); err != nil {
		t.Fatalf("linking the stand-in go: %v", err)
	}
	if got := supportedTargets(t, link, lists); strings.Join(got, " ") != "linux/amd64" {
		t.Fatalf("list through the link = %v", got)
	}
	placeGo(t, a, "linux/amd64", "linux/arm64")
	if got := supportedTargets(t, link, lists); strings.Join(got, " ") != "linux/amd64 linux/arm64" {
		t.Errorf("after the link's target was replaced the list is %v, want the new one", got)
	}
	if err := os.Remove(link); err != nil {
		t.Fatalf("removing the link: %v", err)
	}
	if err := os.Symlink(b, link); err != nil {
		t.Fatalf("repointing the link: %v", err)
	}
	if got := supportedTargets(t, link, lists); strings.Join(got, " ") != "linux/amd64 windows/amd64" {
		t.Errorf("after the link was repointed the list is %v, want b's", got)
	}
}

// TestSupportedTargets_FollowsPATH: a go named by PATH is held by the binary
// PATH resolves it to, so a changed PATH asks the go it now leads to.
func TestSupportedTargets_FollowsPATH(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	placeGo(t, filepath.Join(a, "go"), "linux/amd64")
	placeGo(t, filepath.Join(b, "go"), "linux/amd64", "windows/amd64")
	lists := gotoolchain.NewDistLists()
	t.Setenv("PATH", a)
	if got := supportedTargets(t, "", lists); strings.Join(got, " ") != "linux/amd64" {
		t.Fatalf("list from the first PATH = %v", got)
	}
	t.Setenv("PATH", b)
	if got := supportedTargets(t, "", lists); strings.Join(got, " ") != "linux/amd64 windows/amd64" {
		t.Errorf("list after PATH changed = %v, want the second go's", got)
	}
}

// TestSupportedTargets_AnUnresolvableBinaryIsNotCached: a go that cannot be
// resolved is asked uncached and refuses with its own error; once it exists it
// is asked and answers.
func TestSupportedTargets_AnUnresolvableBinaryIsNotCached(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "go")
	lists := gotoolchain.NewDistLists()
	if _, err := gotoolchain.New(bin, lists, nil).SupportedTargets(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "go tool dist list") {
		t.Fatalf("an absent go answered %v, want the command's own error", err)
	}
	placeGo(t, bin, "linux/amd64")
	if got := supportedTargets(t, bin, lists); strings.Join(got, " ") != "linux/amd64" {
		t.Errorf("list once the go exists = %v", got)
	}
}
