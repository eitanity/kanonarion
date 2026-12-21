// Package tinygo asks the tinygo command what a TinyGo target means: its
// platform, build tags and the GOROOT it builds with. kanonarion keeps its own
// go list and govulncheck and runs them under the frame this returns.
package tinygo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"code.eitanity.com/kanonarion/internal/adapters/childproc"
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
)

// ErrNotOnPath is the refusal for a declaration with no tinygo to ask.
var ErrNotOnPath = errors.New("a TinyGo build target needs the tinygo command on PATH")

// UnknownTargetError is the refusal for a target the tinygo command has no
// definition of.
type UnknownTargetError struct{ Target string }

func (e *UnknownTargetError) Error() string {
	return fmt.Sprintf("tinygo does not know the target %q: run `tinygo targets` for the names it offers", e.Target)
}

// Probes memoises the frames the tinygo command defined. Each composition
// builds one, so two share nothing.
type Probes struct {
	mu     sync.Mutex
	frames map[string]goenv.TinyGo
}

// NewProbes returns a cache that holds no frame yet.
func NewProbes() *Probes { return &Probes{frames: map[string]goenv.TinyGo{}} }

// Probe returns the frame binary defines for target, merged from the Go
// toolchain tc. binary may be empty for "tinygo" on PATH. A success is memoised
// per resolved binary as it stands on disk, target and toolchain in p; a
// failure is not, since it describes the moment.
//
// info's goroot is never read: it names a root TinyGo does not build with, so
// GOROOT is taken from where `tinygo list` finds the runtime package.
func (p *Probes) Probe(ctx context.Context, binary, target string, tc goenv.OnDiskToolchain) (goenv.TinyGo, error) {
	if binary == "" {
		binary = "tinygo"
	}
	bin, err := exec.LookPath(binary)
	if err != nil {
		return goenv.TinyGo{}, ErrNotOnPath
	}
	if tc.Name == "" || tc.Root == "" {
		return goenv.TinyGo{}, errors.New("a TinyGo frame is resolved for a Go toolchain, and none was named")
	}
	// The binary's size and modification time are in the key, so a tinygo
	// replaced at the same path is asked again; one that cannot be stat'd is
	// asked uncached.
	info, statErr := os.Stat(bin)
	var key string
	if statErr == nil {
		size, mod := strconv.FormatInt(info.Size(), 10), strconv.FormatInt(info.ModTime().UnixNano(), 10)
		key = strings.Join([]string{bin, size, mod, target, tc.Name, tc.Root}, "\x00")
		if f, ok := p.load(key); ok {
			return f, nil
		}
	}
	f, err := probe(ctx, bin, target, tc)
	if err != nil {
		return goenv.TinyGo{}, err
	}
	if statErr == nil {
		p.store(key, f)
	}
	return f, nil
}

// probe asks tinygo the four questions a frame is made of.
func probe(ctx context.Context, bin, target string, tc goenv.OnDiskToolchain) (goenv.TinyGo, error) {
	// TinyGo merges from the go it finds, which follows GOTOOLCHAIN and the
	// directory it runs in; both are fixed so the frame is tc's wherever this runs.
	dir, err := os.MkdirTemp("", "kanonarion-tinygo-*")
	if err != nil {
		return goenv.TinyGo{}, fmt.Errorf("creating a directory to ask tinygo in: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	run := func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		return runIn(ctx, dir, toolchainEnv(os.Environ(), tc), bin, args...)
	}
	versionOut, err := run(ctx, bin, "version")
	if err != nil {
		return goenv.TinyGo{}, err
	}
	version, goVersion, host, err := parseVersion(versionOut)
	if err != nil {
		return goenv.TinyGo{}, err
	}
	infoOut, err := run(ctx, bin, "info", "-json", "-target="+target)
	if err != nil {
		// A non-zero exit is tinygo finding no definition of the target; one the
		// cancellation caused is not, and keeps its own error.
		var exit *exec.ExitError
		if errors.As(err, &exit) && ctx.Err() == nil {
			return goenv.TinyGo{}, &UnknownTargetError{Target: target}
		}
		return goenv.TinyGo{}, err
	}
	var info struct {
		GOOS       string   `json:"goos"`
		GOARCH     string   `json:"goarch"`
		GOARM      string   `json:"goarm"`
		LLVMTriple string   `json:"llvm_triple"`
		BuildTags  []string `json:"build_tags"`
	}
	if jerr := json.Unmarshal(infoOut, &info); jerr != nil {
		return goenv.TinyGo{}, fmt.Errorf("tinygo info -json -target=%s printed output that is not its JSON: %w", target, jerr)
	}
	listOut, err := run(ctx, bin, "list", "-target="+target, "-json", "runtime")
	if err != nil {
		return goenv.TinyGo{}, err
	}
	goroot, err := parseGOROOT(listOut)
	if err != nil {
		return goenv.TinyGo{}, fmt.Errorf("tinygo list -target=%s -json runtime: %w", target, err)
	}
	// TINYGOROOT holds TinyGo's own packages and target definitions; the call
	// graph analyses the first with bodies and reads the second for its C flags.
	rootOut, err := run(ctx, bin, "env", "TINYGOROOT")
	if err != nil {
		return goenv.TinyGo{}, err
	}
	f, err := goenv.NewTinyGo(target, version, goVersion, info.GOOS, info.GOARCH, info.GOARM, goroot,
		strings.TrimSpace(string(rootOut)), info.LLVMTriple, info.BuildTags)
	if err != nil {
		return goenv.TinyGo{}, fmt.Errorf("tinygo described the target %q incompletely: %w", target, err)
	}
	if goos, goarch, ok := strings.Cut(host, "/"); ok {
		f = f.WithHost(goos, goarch)
	}
	return f, nil
}

// Provides reports whether TinyGo supplies the import path pkg: a directory
// under the installed TinyGo's src when tinygo is on PATH, and otherwise one of
// the top-level paths TinyGo adds to the standard library.
func Provides(ctx context.Context, pkg string) bool {
	bin, err := exec.LookPath("tinygo")
	if err != nil {
		return gotoolchain.IsTinyGoOwnPackage(pkg)
	}
	if pkg == "" || path.Clean(pkg) != pkg || path.IsAbs(pkg) || strings.HasPrefix(pkg, "..") {
		return false
	}
	out, err := run(ctx, bin, "env", "TINYGOROOT")
	if err != nil {
		return gotoolchain.IsTinyGoOwnPackage(pkg)
	}
	info, err := os.Stat(filepath.Join(strings.TrimSpace(string(out)), "src", filepath.FromSlash(pkg)))
	return err == nil && info.IsDir()
}

// toolchainEnv runs a tinygo child's go as tc: its bin first on PATH, so no
// toolchain is downloaded, and GOTOOLCHAIN naming it.
func toolchainEnv(env []string, tc goenv.OnDiskToolchain) []string {
	path := filepath.Join(tc.Root, "bin")
	if prev := os.Getenv("PATH"); prev != "" {
		path += string(os.PathListSeparator) + prev
	}
	return append(env[:len(env):len(env)], "GOTOOLCHAIN="+tc.Name, "PATH="+path)
}

// run executes one probe. It inherits the caller's environment unchanged: these
// are TinyGo's own questions about itself, not analysis children.
func run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	return runIn(ctx, "", nil, bin, args...)
}

// runIn is run in dir under env; empty and nil inherit this process's.
func runIn(ctx context.Context, dir string, env []string, bin string, args ...string) ([]byte, error) {
	cmd := childproc.CommandContext(ctx, bin, args...) // #nosec G204 -- bin is the resolved tinygo binary, args are literals and the declared target
	cmd.Dir, cmd.Env = dir, env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("tinygo %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

var versionLine = regexp.MustCompile(`^tinygo version (\S+) (?:(\S+/\S+) )?.*using go version (go\S+)`)

// parseVersion reads `tinygo version 0.42.0 linux/amd64 (using go version
// go1.27.2 and LLVM version 22.1.4)` for the TinyGo and Go versions and the
// platform tinygo was built for, which may be absent.
func parseVersion(out []byte) (version, goVersion, host string, err error) {
	m := versionLine.FindStringSubmatch(strings.TrimSpace(string(out)))
	if m == nil {
		return "", "", "", fmt.Errorf("tinygo version printed %q, which names no TinyGo and Go version", strings.TrimSpace(string(out)))
	}
	return m[1], m[3], m[2], nil
}

// parseGOROOT is the parent of the src directory that holds the runtime
// package TinyGo lists.
func parseGOROOT(out []byte) (string, error) {
	var pkg struct{ Dir string }
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&pkg); err != nil {
		return "", fmt.Errorf("output is not a package's JSON: %w", err)
	}
	src := filepath.Dir(pkg.Dir)
	if pkg.Dir == "" || filepath.Base(src) != "src" {
		return "", fmt.Errorf("the runtime package is at %q, which is not under a GOROOT's src", pkg.Dir)
	}
	return filepath.Dir(src), nil
}

func (p *Probes) load(key string) (goenv.TinyGo, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.frames[key]
	return f, ok
}

func (p *Probes) store(key string, f goenv.TinyGo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.frames[key] = f
}
