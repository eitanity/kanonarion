package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestSkipVCSVerify_AWalkStartsNoGit: over a project whose proxy names the
// origin of one module and not of the other, a skipped walk runs no git at all.
func TestSkipVCSVerify_AWalkStartsNoGit(t *testing.T) {
	fx := buildPrivateFixture(t)
	info := filepath.Join(filepath.Dir(fx.project), "proxy", "example.org", "pub", "@v", "v1.0.0.info")
	writePrivateFixtureFile(t, info, `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z","Origin":{"VCS":"git",`+
		`"URL":"https://git.example.org/pub","Ref":"refs/tags/v1.0.0","Hash":"`+strings.Repeat("a", 40)+`"}}`)
	remote := func(r privateRun) (n int) {
		for _, a := range r.git {
			if strings.Contains(a, "ls-remote") || strings.Contains(a, "fetch") {
				n++
			}
		}
		return n
	}
	args := []string{"walk", "--gomod", "./go.mod", "--no-progress"}
	if r := fx.run(t, fx.project, append(args, "--skip-vcs-verify")...); remote(r) != 0 || len(r.git) != 0 {
		t.Errorf("git ran under --skip-vcs-verify: %v", r.git)
	}
	if _, _, _, detail, ok := fx.corpRecord(t); !ok || !strings.HasSuffix(detail, "VCS cross-verification skipped") {
		t.Errorf("record %v, detail %q; want the leg recorded as skipped", ok, detail)
	}
	if r := fx.run(t, fx.project, args...); remote(r) == 0 {
		t.Errorf("control: without the flag git ran %v, want it asked", r.git)
	}
}
