package application

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/adapters/ziparchive"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
	domain2 "code.eitanity.com/kanonarion/internal/fetch/domain"
	"code.eitanity.com/kanonarion/internal/fetch/ports"
)

// toolMissingVCS reports the VCS tool as absent on every operation, wrapping the
// ports sentinel the way the gitexec adapter does.
type toolMissingVCS struct{}

func (toolMissingVCS) ResolveTag(context.Context, string, string) (string, error) {
	return "", fmt.Errorf("resolve: %w", ports.ErrVCSToolMissing)
}

func (toolMissingVCS) CheckoutToDir(context.Context, string, string, string) error {
	return fmt.Errorf("checkout: %w", ports.ErrVCSToolMissing)
}

// genericFailVCS fails without signalling tool-absence — the "ran but could not
// confirm" case that must stay UnverifiedNoVCS, not UnverifiedVCSToolMissing.
type genericFailVCS struct{}

func (genericFailVCS) ResolveTag(context.Context, string, string) (string, error) {
	return "", fmt.Errorf("network unreachable")
}

func (genericFailVCS) CheckoutToDir(context.Context, string, string, string) error {
	return fmt.Errorf("commit not found")
}

// A missing VCS tool on the tag-resolution path is classified as the distinct
// "tool missing" status, not the generic "checkout could not run" status.
func TestResolveGitRef_ToolMissing(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: toolMissingVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")

	_, status, _, _, _, _, _ := uc.resolveGitRef(context.Background(), slog.Default(), coord, ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)
	if status != domain2.UnverifiedVCSToolMissing {
		t.Errorf("status = %q, want UnverifiedVCSToolMissing", status)
	}
}

func TestResolveGitRef_GenericFailureStaysNoVCS(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: genericFailVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")

	_, status, _, _, _, _, _ := uc.resolveGitRef(context.Background(), slog.Default(), coord, ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)
	if status != domain2.UnverifiedNoVCS {
		t.Errorf("status = %q, want UnverifiedNoVCS", status)
	}
}

// A proxy Origin pointing at a dangerous transport (ext::) must never be
// trusted as Verified or reach the git subprocess. Resolution falls back to the
// inferred-URL path, where the tool-less fake reports the absence honestly.
func TestResolveGitRef_RejectsMaliciousOrigin(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: toolMissingVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")
	info := ports.ModuleInfo{Origin: &ports.ModuleOrigin{
		URL:  `ext::sh -c "touch /tmp/pwned"`,
		Hash: "--upload-pack=touch",
	}}

	gitRef, status, _, refusal, _, _, _ := uc.resolveGitRef(context.Background(), slog.Default(), coord, info, domain2.DefaultVCSHostAllowlist(), false)
	if status == domain2.Verified {
		t.Fatal("malicious Origin must not be trusted as Verified")
	}
	if strings.HasPrefix(gitRef.URL, "ext::") {
		t.Errorf("malicious Origin URL leaked into GitReference: %q", gitRef.URL)
	}
	// The refusal is returned separately from the detail, and it must survive
	// whatever the inferred fall-through goes on to do. Folded into detail it
	// was dropped whenever the fall-through resolved a ref, which is how a
	// refused Origin came to leave no trace in the record.
	if !strings.Contains(refusal, "refused") {
		t.Errorf("refusal %q does not explain the Origin was refused", refusal)
	}
	if !strings.Contains(refusal, "ext::") {
		t.Errorf("refusal %q should name the Origin it declined", refusal)
	}
}

// A well-formed proxy Origin on an allowlisted https host is still trusted.
func TestResolveGitRef_AcceptsValidOrigin(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: toolMissingVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")
	info := ports.ModuleInfo{Origin: &ports.ModuleOrigin{
		URL:  "https://github.com/foo/bar",
		Ref:  "refs/tags/v1.0.0",
		Hash: strings.Repeat("a", 40),
	}}

	gitRef, status, _, _, _, _, _ := uc.resolveGitRef(context.Background(), slog.Default(), coord, info, domain2.DefaultVCSHostAllowlist(), false)
	if status != domain2.Verified {
		t.Fatalf("valid Origin should resolve Verified, got %q", status)
	}
	if gitRef.URL != "https://github.com/foo/bar" {
		t.Errorf("GitReference URL = %q, want the Origin URL", gitRef.URL)
	}
}

// tagRecordingVCS records every ref it is asked to resolve, and refuses any ref
// carrying the +incompatible suffix the way a real remote does: no such ref
// exists, so ls-remote finds nothing.
type tagRecordingVCS struct {
	refs []string
}

func (v *tagRecordingVCS) ResolveTag(_ context.Context, _, ref string) (string, error) {
	v.refs = append(v.refs, ref)
	if strings.Contains(ref, "+incompatible") {
		return "", fmt.Errorf("tag not found: %s", ref)
	}
	return strings.Repeat("b", 40), nil
}

func (v *tagRecordingVCS) CheckoutToDir(context.Context, string, string, string) error {
	return fmt.Errorf("commit not found")
}

// A +incompatible module with no proxy Origin must be looked up under the tag
// the repository actually carries — the suffix is the go command's annotation
// for a pre-modules major version and no ref can hold it. Before the fix the
// ref was built by concatenating the full version, ls-remote found nothing, and
// the module degraded to checksum-database-only trust.
func TestResolveGitRef_IncompatibleStripsSuffixFromTagRef(t *testing.T) {
	vcs := &tagRecordingVCS{}
	uc := &FetchModuleUseCase{vcs: vcs}
	coord := coordinatetest.MustNew("github.com/Masterminds/sprig", "v2.22.0+incompatible")

	gitRef, status, detail, _, _, _, _ := uc.resolveGitRef(context.Background(), slog.Default(),
		coord, ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)

	if len(vcs.refs) != 1 {
		t.Fatalf("VCS was asked for %d refs (%v), want exactly one", len(vcs.refs), vcs.refs)
	}
	if vcs.refs[0] != "refs/tags/v2.22.0" {
		t.Errorf("resolved ref = %q, want refs/tags/v2.22.0 without the build-metadata suffix", vcs.refs[0])
	}
	if status != domain2.Verified {
		t.Errorf("status = %q (detail %q), want Verified", status, detail)
	}
	if gitRef.Ref != "refs/tags/v2.22.0" {
		t.Errorf("recorded GitReference.Ref = %q, want refs/tags/v2.22.0", gitRef.Ref)
	}
	// The stripping is for ref construction only: the coordinate the record is
	// keyed on still names the version the build actually resolved.
	if coord.Version() != "v2.22.0+incompatible" {
		t.Errorf("coordinate version = %q, want the unmodified v2.22.0+incompatible", coord.Version())
	}
}

// The same coordinate resolved from trusted proxy Origin metadata names the
// same ref — the proxy strips the suffix too, and the two paths must not
// disagree about which tag a module was built from.
func TestResolveGitRef_IncompatibleAgreesWithProxyOrigin(t *testing.T) {
	coord := coordinatetest.MustNew("github.com/docker/cli", "v28.2.2+incompatible")

	vcs := &tagRecordingVCS{}
	inferred, _, _, _, _, _, _ := (&FetchModuleUseCase{vcs: vcs}).resolveGitRef(context.Background(),
		slog.Default(), coord, ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)

	info := ports.ModuleInfo{Origin: &ports.ModuleOrigin{
		URL:  "https://github.com/docker/cli",
		Ref:  "refs/tags/v28.2.2",
		Hash: strings.Repeat("a", 40),
	}}
	fromOrigin, status, _, _, _, _, _ := (&FetchModuleUseCase{vcs: &tagRecordingVCS{}}).resolveGitRef(
		context.Background(), slog.Default(), coord, info, domain2.DefaultVCSHostAllowlist(), false)

	if status != domain2.Verified {
		t.Fatalf("proxy-Origin path status = %q, want Verified", status)
	}
	if fromOrigin.Ref != "refs/tags/v28.2.2" {
		t.Errorf("Origin path ref = %q, want the Origin's own refs/tags/v28.2.2", fromOrigin.Ref)
	}
	if inferred.Ref != fromOrigin.Ref {
		t.Errorf("inferred ref %q disagrees with proxy Origin ref %q for the same coordinate",
			inferred.Ref, fromOrigin.Ref)
	}
}

// An ordinary tagged version is passed through untouched, and a pseudo-version
// still resolves by its embedded commit rather than by any tag at all.
func TestResolveGitRef_NonIncompatibleVersionsUnchanged(t *testing.T) {
	tagged := &tagRecordingVCS{}
	taggedRef, _, _, _, _, _, _ := (&FetchModuleUseCase{vcs: tagged}).resolveGitRef(context.Background(),
		slog.Default(), coordinatetest.MustNew("github.com/foo/bar", "v1.8.1"),
		ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)
	if taggedRef.Ref != "refs/tags/v1.8.1" {
		t.Errorf("tagged ref = %q, want refs/tags/v1.8.1", taggedRef.Ref)
	}

	pseudo := &tagRecordingVCS{}
	pseudoRef, _, _, _, _, _, _ := (&FetchModuleUseCase{vcs: pseudo}).resolveGitRef(context.Background(),
		slog.Default(), coordinatetest.MustNew("github.com/foo/bar", "v0.0.0-20210101120000-abcdefabcdef"),
		ports.ModuleInfo{}, domain2.DefaultVCSHostAllowlist(), false)
	if len(pseudo.refs) != 0 {
		t.Errorf("pseudo-version asked the VCS for tags %v, want none", pseudo.refs)
	}
	if pseudoRef.CommitHash != "abcdefabcdef" {
		t.Errorf("pseudo-version commit = %q, want the embedded abcdefabcdef", pseudoRef.CommitHash)
	}
}

// A missing VCS tool on the checkout path is classified as the distinct "tool
// missing" status, and the detail carries the actionable message.
func TestCrossVerify_ToolMissing(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: toolMissingVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")

	status, detail, _, couldNotRun := uc.crossVerify(context.Background(), slog.Default(),
		coord, domain2.GitReference{URL: "https://github.com/foo/bar", CommitHash: strings.Repeat("a", 40)}, moduleLocation{}, domain2.ModuleHash{})
	if status != domain2.UnverifiedVCSToolMissing {
		t.Errorf("status = %q, want UnverifiedVCSToolMissing", status)
	}
	if !couldNotRun {
		t.Error("a missing tool must report the leg as one that could not run")
	}
	if !strings.Contains(detail, ports.ErrVCSToolMissing.Error()) {
		t.Errorf("detail %q does not carry the tool-missing classification", detail)
	}
}

func TestCrossVerify_GenericFailureStaysNoVCS(t *testing.T) {
	uc := &FetchModuleUseCase{vcs: genericFailVCS{}}
	coord := coordinatetest.MustNew("github.com/foo/bar", "v1.0.0")

	status, _, _, couldNotRun := uc.crossVerify(context.Background(), slog.Default(),
		coord, domain2.GitReference{URL: "https://github.com/foo/bar", CommitHash: strings.Repeat("a", 40)}, moduleLocation{}, domain2.ModuleHash{})
	if status != domain2.UnverifiedNoVCS {
		t.Errorf("status = %q, want UnverifiedNoVCS", status)
	}
	if couldNotRun {
		t.Error("a checkout that ran and failed is an answer, not a leg that could not run")
	}
}

// subdirLayoutVCS simulates a repo where the target module lives in a named
// subdirectory of the repo root (Go major-version-subdirectory convention).
// CheckoutToDir writes:
//   - root go.mod (rootModule) and root LICENSE
//   - subdir/go.mod (subModule) + stub Go file (no LICENSE in subdir)
//
// This mirrors real-world repos like gitlab.com/cznic/gc where the root has
// LICENSE and the v3/ subdir does not.
type subdirLayoutVCS struct {
	rootModule string
	subModule  string
	subdir     string
}

func (v subdirLayoutVCS) ResolveTag(_ context.Context, _, _ string) (string, error) {
	return strings.Repeat("a", 40), nil
}

func (v subdirLayoutVCS) CheckoutToDir(_ context.Context, _, _, dir string) error {
	rootGoMod := "module " + v.rootModule + "\ngo 1.20\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(rootGoMod), 0o600); err != nil {
		return fmt.Errorf("writing root go.mod: %w", err)
	}
	// Root-level LICENSE (no LICENSE in subdir — proxy copies this into the zip).
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("MIT License\n"), 0o600); err != nil {
		return fmt.Errorf("writing root LICENSE: %w", err)
	}
	sub := filepath.Join(dir, v.subdir)
	if err := os.MkdirAll(sub, 0o750); err != nil {
		return fmt.Errorf("creating subdir: %w", err)
	}
	subGoMod := "module " + v.subModule + "\ngo 1.20\n"
	if err := os.WriteFile(filepath.Join(sub, "go.mod"), []byte(subGoMod), 0o600); err != nil {
		return fmt.Errorf("writing sub go.mod: %w", err)
	}
	if err := os.WriteFile(filepath.Join(sub, "foo.go"), []byte("package foo\n"), 0o600); err != nil {
		return fmt.Errorf("writing stub go file: %w", err)
	}
	return nil
}

// TestCrossVerify_MajorVersionSubdir_Verified exercises the major-version-
// subdirectory case: the module lives in v3/ of the checked-out repo, not at
// the root. Without the subdir-detection fix, crossVerify would hash the root
// (which declares a different module path) and return UnverifiedHashMismatch.
// The fixture also includes a root LICENSE file (but no LICENSE in the subdir),
// mirroring the modernc.org/gc/v3 layout where the proxy copies the root
// LICENSE into the module zip via CreateFromVCS behaviour.
func TestCrossVerify_MajorVersionSubdir_Verified(t *testing.T) {
	coord := coordinatetest.MustNew("example.com/foo/v3", "v3.1.0")

	// Build a fixture directory that matches what subdirLayoutVCS.CheckoutToDir
	// will write, then compute the expected hash from the subdir WITH the copied
	// root LICENSE — matching what crossVerify now does after the fix.
	fixtureDir := t.TempDir()
	vcs := subdirLayoutVCS{rootModule: "example.com/foo", subModule: coord.Path(), subdir: "v3"}
	if err := vcs.CheckoutToDir(context.Background(), "", "", fixtureDir); err != nil {
		t.Fatalf("setting up fixture: %v", err)
	}

	// Replicate copyRootLicenseIfMissing so the expected hash matches.
	v3Dir := filepath.Join(fixtureDir, "v3")
	if err := os.WriteFile(filepath.Join(v3Dir, "LICENSE"),
		[]byte("MIT License\n"), 0o600); err != nil {
		t.Fatalf("copying root LICENSE into v3 for expected-hash computation: %v", err)
	}

	verifier := domain2.NewVerifier(ziparchive.Hasher{})
	expectedHash, err := verifier.HashDirAsModuleZip(v3Dir, coord)
	if err != nil {
		t.Fatalf("computing expected hash from subdir: %v", err)
	}

	uc := &FetchModuleUseCase{vcs: vcs, verifier: verifier}
	status, detail, hashed, _ := uc.crossVerify(context.Background(), slog.Default(),
		coord, domain2.GitReference{URL: "https://example.com/foo", CommitHash: strings.Repeat("a", 40)},
		originLocation(coord.Path(), ""), expectedHash)

	if status != domain2.Verified {
		t.Errorf("status = %q (detail: %q), want Verified", status, detail)
	}
	if hashed != "v3" {
		t.Errorf("hashed directory = %q, want v3", hashed)
	}
}

// TestCrossVerify_MajorVersionSubdir_RootHashMismatch confirms that the root
// directory hash differs from the expected (proxy) hash, proving the regression
// test would have caught the bug before the fix.
func TestCrossVerify_MajorVersionSubdir_RootHashMismatch(t *testing.T) {
	coord := coordinatetest.MustNew("example.com/foo/v3", "v3.1.0")

	fixtureDir := t.TempDir()
	vcs := subdirLayoutVCS{rootModule: "example.com/foo", subModule: coord.Path(), subdir: "v3"}
	if err := vcs.CheckoutToDir(context.Background(), "", "", fixtureDir); err != nil {
		t.Fatalf("setting up fixture: %v", err)
	}

	verifier := domain2.NewVerifier(ziparchive.Hasher{})

	// The proxy-equivalent hash: subdir + root LICENSE copied in.
	v3Dir := filepath.Join(fixtureDir, "v3")
	if err := os.WriteFile(filepath.Join(v3Dir, "LICENSE"),
		[]byte("MIT License\n"), 0o600); err != nil {
		t.Fatalf("copying root LICENSE for proxy-equivalent hash: %v", err)
	}
	proxyEquivHash, err := verifier.HashDirAsModuleZip(v3Dir, coord)
	if err != nil {
		t.Fatalf("computing proxy-equivalent hash: %v", err)
	}

	// The root hash is what crossVerify produced before the fix.
	rootHash, err := verifier.HashDirAsModuleZip(fixtureDir, coord)
	if err != nil {
		t.Fatalf("computing root hash: %v", err)
	}

	if proxyEquivHash.Equal(rootHash) {
		t.Error("root hash should differ from the proxy-equivalent subdir hash; " +
			"the pre-fix code path would not have produced a detectable mismatch")
	}
}
