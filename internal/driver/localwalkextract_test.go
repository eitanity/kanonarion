package driver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/coordinate"

	extractapp "code.eitanity.com/kanonarion/internal/extract/application"
	extractdomain "code.eitanity.com/kanonarion/internal/extract/domain"

	walkapp "code.eitanity.com/kanonarion/internal/walk/application"
	walkdomain "code.eitanity.com/kanonarion/internal/walk/domain"
)

// fakeWalk records the request it received and returns a canned result/error.
type fakeWalk struct {
	gotReq walkapp.WalkRequest
	rec    walkdomain.WalkRecord
	err    error
}

func (f *fakeWalk) Execute(_ context.Context, req walkapp.WalkRequest) (walkapp.ExecuteWalkResult, error) {
	f.gotReq = req
	if f.err != nil {
		return walkapp.ExecuteWalkResult{}, f.err
	}
	return walkapp.ExecuteWalkResult{Record: f.rec}, nil
}

// fakeExtract records the request it received and returns a canned run/error.
type fakeExtract struct {
	gotReq extractapp.ExtractRequest
	run    extractdomain.ExtractionRun
	err    error
}

func (f *fakeExtract) Execute(_ context.Context, req extractapp.ExtractRequest) (extractdomain.ExtractionRun, error) {
	f.gotReq = req
	if f.err != nil {
		return extractdomain.ExtractionRun{}, f.err
	}
	return f.run, nil
}

// newDriver builds a driver over the fakes with the canonical default stages.
func newDriver(w *fakeWalk, e *fakeExtract) *LocalWalkExtractUseCase {
	uc := &LocalWalkExtractUseCase{
		walkFor:       func(string) (walkRunner, error) { return w, nil },
		extract:       e,
		defaultStages: []string{"license", "interface", "callgraph", "example"},
	}
	return uc
}

// writeGoMod writes a go.mod with the given module path into a fresh temp dir.
func writeGoMod(t *testing.T, modulePath string) string {
	t.Helper()
	dir := t.TempDir()
	content := "module " + modulePath + "\n\ngo 1.23\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing go.mod: %v", err)
	}
	return dir
}

func TestRun_HappyPath(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "walk-123"}}
	e := &fakeExtract{run: extractdomain.ExtractionRun{ID: "run-456"}}
	uc := newDriver(w, e)

	res, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Walk request: project-rooted at the local module, version "local".
	if w.gotReq.Target.Path() != "example.com/widget" {
		t.Errorf("walk target path = %q, want example.com/widget", w.gotReq.Target.Path())
	}
	if w.gotReq.Target.Version() != coordinate.LocalVersion {
		t.Errorf("walk target version = %q, want %q", w.gotReq.Target.Version(), coordinate.LocalVersion)
	}
	if !w.gotReq.ProjectMode {
		t.Error("walk request should set ProjectMode")
	}
	if len(w.gotReq.MainModuleGoMod) == 0 {
		t.Error("walk request should carry the main module go.mod bytes")
	}
	if w.gotReq.Scope != walkdomain.WalkScopeComplete {
		t.Errorf("walk scope = %q, want complete", w.gotReq.Scope)
	}

	// Extract request: keyed by the walk ID, default stages.
	if e.gotReq.WalkID != "walk-123" {
		t.Errorf("extract WalkID = %q, want walk-123", e.gotReq.WalkID)
	}
	wantStages := []string{"license", "interface", "callgraph", "example"}
	if !reflect.DeepEqual(e.gotReq.Stages, wantStages) {
		t.Errorf("extract stages = %v, want %v", e.gotReq.Stages, wantStages)
	}

	// Result threads both records through.
	if res.Walk.ID != "walk-123" || res.Extraction.ID != "run-456" {
		t.Errorf("result = walk %q / run %q, want walk-123 / run-456", res.Walk.ID, res.Extraction.ID)
	}
}

func TestRun_ForwardsForceAndExplicitStages(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
	e := &fakeExtract{run: extractdomain.ExtractionRun{ID: "r"}}
	uc := newDriver(w, e)

	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{
		Dir:    dir,
		Force:  true,
		Stages: []string{"license"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !w.gotReq.Force {
		t.Error("Force should propagate to the walk request")
	}
	if !e.gotReq.Force {
		t.Error("Force should propagate to the extract request")
	}
	if !reflect.DeepEqual(e.gotReq.Stages, []string{"license"}) {
		t.Errorf("extract stages = %v, want [license]", e.gotReq.Stages)
	}
}

func TestRun_AnalyseLocalRootForwardsProjectDir(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
	e := &fakeExtract{run: extractdomain.ExtractionRun{ID: "r"}}
	uc := newDriver(w, e)

	if _, err := uc.Run(context.Background(), LocalWalkExtractRequest{
		Dir:              dir,
		AnalyseLocalRoot: true,
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !w.gotReq.AnalyseLocalRoot {
		t.Error("AnalyseLocalRoot should propagate to the walk request")
	}
	wantDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	if w.gotReq.ProjectDir != wantDir {
		t.Errorf("ProjectDir = %q, want the absolute working-tree dir %q", w.gotReq.ProjectDir, wantDir)
	}
}

func TestRun_DefaultLeavesRootUnanalysed(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
	e := &fakeExtract{run: extractdomain.ExtractionRun{ID: "r"}}
	uc := newDriver(w, e)

	if _, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if w.gotReq.AnalyseLocalRoot {
		t.Error("AnalyseLocalRoot must default off (root stays skipped per current behaviour)")
	}
}

// The walk is the CLI's go.mod walk whether or not the project's own packages
// are analysed: it is built for the project directory, which records where it
// happened and resolves through the toolchain there.
func TestRun_WalksTheProjectDirWhateverAnalyseLocalRootSays(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	wantDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	for _, analyse := range []bool{false, true} {
		w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
		var builtFor string
		uc := newDriver(w, &fakeExtract{run: extractdomain.ExtractionRun{ID: "r"}})
		uc.walkFor = func(projectDir string) (walkRunner, error) {
			builtFor = projectDir
			return w, nil
		}
		if _, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir, AnalyseLocalRoot: analyse}); err != nil {
			t.Fatalf("AnalyseLocalRoot=%t: Run: %v", analyse, err)
		}
		if builtFor != wantDir || w.gotReq.ProjectDir != wantDir || w.gotReq.ResolutionDir != wantDir {
			t.Errorf("AnalyseLocalRoot=%t: walk built for %q, ProjectDir %q, ResolutionDir %q; want %q for all three",
				analyse, builtFor, w.gotReq.ProjectDir, w.gotReq.ResolutionDir, wantDir)
		}
		if w.gotReq.AnalyseLocalRoot != analyse {
			t.Errorf("AnalyseLocalRoot = %t, want %t", w.gotReq.AnalyseLocalRoot, analyse)
		}
	}
}

// A walk that cannot be built (an unreadable go.sum, a refused GOSUMDB) stops
// the run before anything is walked or extracted.
func TestRun_WalkBuildErrorPropagates(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	e := &fakeExtract{}
	uc := newDriver(&fakeWalk{}, e)
	uc.walkFor = func(string) (walkRunner, error) { return nil, errors.New("go.sum unreadable") }

	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir})
	if err == nil || !strings.Contains(err.Error(), "go.sum unreadable") {
		t.Fatalf("Run error = %v, want the walk-build error", err)
	}
	if e.gotReq.WalkID != "" {
		t.Error("extract must not run when the walk could not be built")
	}
}

// NewLocalWalkExtractUseCase hands walkFor's walk to Run.
func TestNewLocalWalkExtractUseCase_BuildsTheWalkPerRun(t *testing.T) {
	var built []string
	uc := NewLocalWalkExtractUseCase(func(projectDir string) (*walkapp.ExecuteWalkUseCase, error) {
		built = append(built, projectDir)
		return nil, errors.New("stop")
	}, nil, nil)
	dir := writeGoMod(t, "example.com/widget")
	for range 2 {
		if _, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir}); err == nil {
			t.Fatal("Run succeeded; want the walk-build error")
		}
	}
	if len(built) != 2 {
		t.Errorf("walk built %d times over two runs, want once per run", len(built))
	}
}

func TestRun_EmptyDirDefaultsToCwd(t *testing.T) {
	dir := writeGoMod(t, "example.com/here")
	t.Chdir(dir) // go1.24 testing helper: restores cwd after the test.

	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
	e := &fakeExtract{run: extractdomain.ExtractionRun{ID: "r"}}
	uc := newDriver(w, e)

	if _, err := uc.Run(context.Background(), LocalWalkExtractRequest{}); err != nil {
		t.Fatalf("Run with empty Dir: %v", err)
	}
	if w.gotReq.Target.Path() != "example.com/here" {
		t.Errorf("target path = %q, want example.com/here (cwd go.mod)", w.gotReq.Target.Path())
	}
}

func TestRun_MissingGoModErrors(t *testing.T) {
	uc := newDriver(&fakeWalk{}, &fakeExtract{})
	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: t.TempDir()})
	if err == nil {
		t.Fatal("expected error when go.mod is absent")
	}
}

func TestRun_GoModWithoutModulePathErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("go 1.23\n"), 0o600); err != nil {
		t.Fatalf("writing go.mod: %v", err)
	}
	uc := newDriver(&fakeWalk{}, &fakeExtract{})
	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir})
	if err == nil {
		t.Fatal("expected error when go.mod declares no module path")
	}
}

func TestRun_WalkErrorPropagates(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{err: errors.New("walk boom")}
	e := &fakeExtract{}
	uc := newDriver(w, e)

	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir})
	if err == nil {
		t.Fatal("expected the walk error to propagate")
	}
	if e.gotReq.WalkID != "" {
		t.Error("extract must not run after a walk failure")
	}
}

func TestRun_ExtractErrorPropagates(t *testing.T) {
	dir := writeGoMod(t, "example.com/widget")
	w := &fakeWalk{rec: walkdomain.WalkRecord{ID: "w"}}
	e := &fakeExtract{err: errors.New("extract boom")}
	uc := newDriver(w, e)

	_, err := uc.Run(context.Background(), LocalWalkExtractRequest{Dir: dir})
	if err == nil {
		t.Fatal("expected the extract error to propagate")
	}
}

func TestNewLocalWalkExtractUseCase_CopiesDefaultStages(t *testing.T) {
	stages := []string{"license", "interface"}
	uc := NewLocalWalkExtractUseCase(nil, nil, stages)
	stages[0] = "mutated"
	if uc.defaultStages[0] != "license" {
		t.Errorf("constructor did not copy default stages; got %q after caller mutation", uc.defaultStages[0])
	}
}
