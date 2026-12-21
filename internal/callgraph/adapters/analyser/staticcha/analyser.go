package staticcha

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/version"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"code.eitanity.com/kanonarion/internal/adapters/childproc"
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"code.eitanity.com/kanonarion/internal/adapters/interrupt"
	"code.eitanity.com/kanonarion/internal/callgraph/domain"
	cgports "code.eitanity.com/kanonarion/internal/callgraph/ports"
	"code.eitanity.com/kanonarion/internal/coordinate"
	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

const analyserVersion = "0.1.0"

// Analyser implements cgports.CallGraphAnalyser using CHA.
type Analyser struct {
	pipelineVersion string
	goBinary        string
	logger          *slog.Logger
	// moduleCache builds the GOMODCACHE an isolated analysis resolves from. Nil
	// leaves the host's own cache in force, which is what a composition root that
	// wires no store can offer.
	moduleCache cgports.ModuleCache
	// realModcacheDir is --from-modcache: an existing module cache the operator
	// named. It wins over moduleCache and nothing is materialised.
	realModcacheDir string
	// progress receives one line each time the analysis moves on. A parent that
	// spawned this process reads those lines to tell a working subprocess from a stalled
	// one, and shows them to the operator; nil narrates nothing.
	progress io.Writer
	// target and tinygo are the declared build frame; zero declares none. See
	// frame.go.
	target goenv.Target
	tinygo goenv.TinyGo
	// ignoredFiles receives a working tree's ignored Go files; nil drops them.
	ignoredFiles func(root string, pkgs []IgnoredPackage)
	// env resolves the Go environment a toolchain escalation searches.
	env *goenv.Env
}

// New constructs an Analyser.
func New(env *goenv.Env, pipelineVersion string, goBinary string, logger *slog.Logger) *Analyser {
	return &Analyser{pipelineVersion: pipelineVersion, goBinary: goBinary, logger: logger, env: env}
}

// WithModuleCache gives the analyser a materialiser for the module cache each
// isolated analysis reads. Without one the analysis resolves against whatever
// the host's own cache happens to hold, which under GOPROXY=off decides whether
// a module can be analysed at all.
func (a *Analyser) WithModuleCache(mc cgports.ModuleCache) *Analyser {
	a.moduleCache = mc
	return a
}

// WithRealModcache points the analysis at an existing module cache — the
// operator's own, named by --from-modcache — instead of one built per analysis.
//
// It materialises nothing, on the vuln scan's precedent: an operator who has
// pointed at a populated cache has already answered the question materialisation
// exists to answer, and duplicating that cache per module would be work with
// nothing to show for it.
func (a *Analyser) WithRealModcache(dir string) *Analyser {
	a.realModcacheDir = dir
	return a
}

// WithProgress narrates the analysis's phase transitions to w.
//
// It is the child half of the subprocess stall detector — see
// cgports.ProgressPrefix — and the same lines are what an operator running this
// by hand sees, because "which phase is it in" is one question with one answer.
func (a *Analyser) WithProgress(w io.Writer) *Analyser {
	a.progress = w
	return a
}

// WithIgnoredFiles hands fn the Go files a working tree's standard-frame load
// left out, for a statement about the files only another frame builds.
func (a *Analyser) WithIgnoredFiles(fn func(root string, pkgs []IgnoredPackage)) *Analyser {
	a.ignoredFiles = fn
	return a
}

// step reports that the analysis has moved on, naming the module so a parent
// running several children can tell them apart.
func (a *Analyser) step(coord coordinate.ModuleCoordinate, text string) {
	if a.progress == nil {
		return
	}
	_, _ = fmt.Fprintf(a.progress, "%s%s: %s\n", cgports.ProgressPrefix, coord, text)
}

// AnalyserMetadata returns the algorithm and version of this implementation.
func (a *Analyser) AnalyserMetadata() cgports.AnalyserMetadata {
	return cgports.AnalyserMetadata{
		Algorithm: domain.AlgorithmCHA,
		Version:   analyserVersion,
		Frame:     a.declaredFrame(),
	}
}

func (a *Analyser) logMem(ctx context.Context, phase string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	a.logger.DebugContext(ctx, "callgraph_memory_telemetry",
		slog.String("phase", phase),
		slog.Uint64("alloc_mb", m.Alloc/1024/1024),
		slog.Uint64("total_alloc_mb", m.TotalAlloc/1024/1024),
		slog.Uint64("sys_mb", m.Sys/1024/1024),
		slog.Uint64("heap_alloc_mb", m.HeapAlloc/1024/1024),
		slog.Uint64("heap_objects", m.HeapObjects),
		slog.Int("num_gc", int(m.NumGC)),
	)
}

// Analyse extracts the call graph from a module zip using CHA.
func (a *Analyser) Analyse(
	ctx context.Context,
	zipPath string,
	coord coordinate.ModuleCoordinate,
	inputs domain.AnalysisInputs,
) (rec domain.CallGraphRecord, err error) {
	// Which x/tools parsed this module is stamped on EVERY record this method
	// returns, successes and failures alike, and it is stamped here rather than at
	// each return because a return path added tomorrow would otherwise leave one
	// silently unnamed. A LoadFailed record needs it most: the library refusing to
	// type-check a construct it predates is precisely the loud half of the failure
	// this axis exists to explain.
	defer func() { rec.Analyser = observedAnalyser(); rec.Frame = a.frameOr(rec.Frame) }()
	a.logMem(ctx, "start")
	a.step(coord, "unpacking the module")
	tempDir, err := os.MkdirTemp("", "kanonarion-cg-*")
	if err != nil {
		return domain.CallGraphRecord{}, fmt.Errorf("creating temp dir: %w", err)
	}
	defer func() {
		if rerr := os.RemoveAll(tempDir); rerr != nil {
			a.logger.WarnContext(ctx, "callgraph_temp_cleanup_failed",
				slog.String("error", rerr.Error()),
				slog.String("dir", tempDir),
			)
		}
	}()

	modulePrefix := coord.Path() + "@" + coord.Version() + "/"
	if eerr := extractModuleZip(zipPath, modulePrefix, tempDir); eerr != nil {
		// The zip is the module: bytes that will not unpack are a property of what
		// was published, and unpacking them again tomorrow fails identically.
		return a.sourced(a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			domain.FailureCauseModule, "extracting module zip: "+eerr.Error()), domain.SynthesisedGoMod{}, nil, inputs.Source, tempDir), nil
	}

	// A module published from a monorepo carries replace directives pointing at
	// its sibling directories. They apply to no consumer's build — a replace is
	// ignored outside the main module — but this analysis IS a build whose main
	// module is the extracted one, and neither the siblings nor the module's own
	// nested modules are in the zip. Dropping them before the load is what makes
	// the module resolve here the way it resolves for everyone else; the record
	// then says which ones went. See dropLocalReplaces.
	dropped, err := dropLocalReplaces(tempDir, coord.Path())
	if err != nil {
		// Rewriting a file in a directory this process just created is the run, not
		// the module: the same zip on a working filesystem loads.
		return a.sourced(a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			domain.FailureCauseEnvironment, "preparing the extracted go.mod: "+err.Error()),
			domain.SynthesisedGoMod{}, nil, inputs.Source, tempDir), nil
	}
	if len(dropped) > 0 {
		a.logger.InfoContext(ctx, "callgraph_local_replaces_dropped",
			slog.String("module", coord.Path()),
			slog.String("version", coord.Version()),
			slog.Int("dropped", len(dropped)),
			slog.String("directives", domain.DroppedReplacesSummary(dropped)),
		)
	}

	// A module published before Go modules ships no go.mod, and an extraction of
	// it loads outside any module: nothing carries the module's import path, so
	// nothing is recognised as the target and the graph comes back empty. Writing
	// one is what makes the module loadable at all — and makes the analysed tree
	// something other than the published tree, which the record then says.
	// Why nothing was written, when nothing was written for a reason the load is
	// then going to fail on. It travels to the record because the load's own
	// account of that failure is a symptom — "directory prefix . does not contain
	// main module" says nothing about a missing require list — and a reader given
	// only the symptom cannot act.
	declined := ""
	synth, err := synthesiseGoMod(tempDir, coord, inputs)
	switch {
	case errors.Is(err, errGoModPresent):
		// The module ships its own go.mod. Whatever happens next is a statement
		// about the module as published; nothing here is allowed to mask it.
		synth = domain.SynthesisedGoMod{}
	case errors.Is(err, errNeedsDependencyResolution):
		// A pre-modules module whose own packages import third-party code needs a
		// require list, and the requesting build list could not pin every one of
		// them. The load proceeds exactly as it did before this file existed, so
		// the record it produces is unchanged — deliberately. Naming the cause on
		// the record would classify the failure as the module's fault, which makes
		// it CACHEABLE, and a permanently-cached failure is the last thing to hand
		// the work that will eventually resolve those dependencies. The reason is
		// logged instead.
		synth = domain.SynthesisedGoMod{}
		declined = err.Error()
		a.logger.InfoContext(ctx, "callgraph_gomod_synthesis_declined",
			slog.String("module", coord.Path()),
			slog.String("version", coord.Version()),
			slog.String("reason", err.Error()),
			slog.String("build_list_source", inputs.Source),
			slog.Int("build_list_size", len(inputs.BuildList)),
		)
	case err != nil:
		// Failing to write into a directory this process just created is the run,
		// not the module: the same zip on a working filesystem extracts and loads.
		return a.sourced(a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			domain.FailureCauseEnvironment, "synthesising go.mod: "+err.Error()), domain.SynthesisedGoMod{}, dropped, inputs.Source, tempDir), nil
	default:
		a.logger.InfoContext(ctx, "callgraph_gomod_synthesised",
			slog.String("module", coord.Path()),
			slog.String("version", coord.Version()),
			slog.String("go_directive", synth.GoDirective),
			slog.Bool("vendor_tree_present", synth.VendorTreePresent),
			slog.Int("pinned_requires", len(synth.Requires)),
			slog.String("build_list_source", inputs.Source),
		)
	}

	if ctx.Err() != nil {
		return a.sourced(a.failRecord(coord, domain.CallGraphStatusCancelled, domain.CompletenessUnknown,
			domain.FailureCauseEnvironment, "cancelled before load"), synth, dropped, inputs.Source, tempDir), nil
	}

	goModCache, cleanupCache, err := a.prepareModuleCache(ctx, tempDir, coord)
	if err != nil {
		return domain.CallGraphRecord{}, err
	}
	defer cleanupCache()

	rec, err = a.analyseDir(ctx, tempDir, coord, synth, nil, modeModuleZip, goModCache)
	if err != nil {
		return rec, err
	}
	return a.sourced(withDeclinedSynthesis(rec, declined), synth, dropped, inputs.Source, tempDir), nil
}

// withDeclinedSynthesis prefixes a failed record's detail with the reason no
// go.mod was written for a module that ships none.
//
// Only a failure carries it. A module that loaded anyway needed no file and has
// nothing to explain; a module that failed did so BECAUSE it was loaded outside
// any module, and the loader's account of that ("directory prefix . does not
// contain main module or its selected dependencies") names a consequence three
// steps downstream of the cause. The refusal itself names the imports that could
// not be pinned and the build list that failed to pin them, which is the fact a
// reader has to act on.
//
// The record's FAILURE CAUSE is CLEARED. A refusal for want of require
// directives is not a property of the artefact — a build list can arrive
// tomorrow — and the load, knowing nothing about the refusal, files the empty
// target set it then meets as the module's fault. That is what makes the failure
// cacheable, and a cacheable failure here is a permanent wrong answer for a
// module the store already holds the versions for. An unattributed cause is the
// truthful value: nothing has been established about these bytes.
func withDeclinedSynthesis(r domain.CallGraphRecord, declined string) domain.CallGraphRecord {
	if declined == "" || !domain.RecordIsFailure(r) {
		return r
	}
	detail := "no go.mod was synthesised: " + declined +
		" — name a walk that resolved them: kanonarion callgraph " + r.Coordinate.String() + " --from-walk <walk-id>"
	if r.FailureDetail != "" {
		detail += "; the load then reported: " + r.FailureDetail
	}
	r.FailureDetail = detail
	r.FailureCause = domain.FailureCauseUnrecorded
	return r
}

// sourced stamps a record as built from a fetched module zip, and states how the
// tree it read related to the bytes that were published: the go.mod kanonarion
// wrote where the zip carried none, and the replace directives it removed
// because they name directories outside the extracted tree.
//
// It is applied on every return path of Analyse, including the failures. A
// record that says nothing about what it read cannot be told apart from one
// written before the field existed, and a failed analysis of a zip is still an
// answer about that zip — including a failure of a tree kanonarion had to add a
// file to, where the caveat is exactly as load-bearing as it is on a success.
//
// It is also where the staging directory leaves the record, and for the same
// reason: this is the one point every zip analysis passes through, so a return
// path added tomorrow cannot carry a path out of it. See moduleRelative for why
// a per-run directory inside the record is a defect rather than noise. The
// working-tree path does not come through here — its root is a real place a
// reader can open, and the record states it as a fact of its own.
func (a *Analyser) sourced(
	r domain.CallGraphRecord,
	synth domain.SynthesisedGoMod,
	dropped []domain.DroppedReplace,
	buildListSource, stagingRoot string,
) domain.CallGraphRecord {
	r.AnalysisSource = domain.AnalysisSourceModuleZip
	r.SynthesisedGoMod = synth
	r.DroppedReplaces = dropped
	r.BuildListSource = buildListSource
	r.FailureDetail = moduleRelative(r.FailureDetail, stagingRoot)
	return r
}

// AnalyseDir runs the same CHA pipeline as Analyse but against an on-disk Go
// module working tree instead of a fetched module zip. It is used for
// local-analysis ingestion so kanonarion can answer callers/callees for its own
// internal packages. coord.Path must be the module path declared in the
// directory's go.mod; coord.Version is coordinate.LocalVersion, the marker for a
// module nothing published.
//
// The record it returns names its source as a working tree, carries a digest of
// that tree, and states WHERE the tree was.
//
// The digest is computed AFTER the analysis, from the loader's own file list, so
// it describes the bytes that were ANALYSED rather than the bytes that were on
// disk beforehand — which is the claim the field is supposed to make. A load
// that resolved no files at all still has to identify the tree it failed on, and
// falls back to scanning it; the two carry different scheme prefixes, because
// they are different claims.
//
// The root is recorded alongside, and is a different question from the digest.
// The digest says WHICH TREE this is; the root says WHERE it was, which is what
// a reader standing in a checkout is actually asking when they query it. See
// CallGraphRecord.AnalysisRoot.
func (a *Analyser) AnalyseDir(ctx context.Context, dir string, coord coordinate.ModuleCoordinate) (rec domain.CallGraphRecord, err error) {
	// Stamped on every return path, for the reason Analyse states.
	defer func() { rec.Analyser = observedAnalyser(); rec.Frame = a.frameOr(rec.Frame) }()
	a.logMem(ctx, "start")
	root, err := analysisRoot(dir)
	if err != nil {
		// Infrastructure, not a property of the module: a tree whose own location
		// cannot be resolved cannot be told apart from another checkout by a reader
		// standing in one of them.
		return domain.CallGraphRecord{}, fmt.Errorf("locating working tree %s: %w", dir, err)
	}
	// Cancellation is observed inside analyseDir (packages.Load honours ctx,
	// plus explicit ctx.Err checkpoints), so no pre-check is needed here.
	// A working tree is analysed exactly as it is on disk: it is the caller's own
	// module and already declares itself, so nothing is synthesised into it and
	// the record carries the zero value.
	var read []string
	// A working tree resolves from the developer's own module cache: it is their
	// build being described, and a cache materialised from the store would be a
	// different one. See loadenv.go for the same split on the workspace.
	rec, err = a.analyseDir(ctx, dir, coord, domain.SynthesisedGoMod{}, &read, modeWorktree, "")
	if err != nil {
		return rec, err
	}
	digest, err := treeDigest(root, read)
	if err != nil {
		// A tree that cannot be read cannot be identified, and a worktree record
		// with no digest is one that silently merges with every other checkout of
		// the same module path.
		return domain.CallGraphRecord{}, fmt.Errorf("identifying working tree %s: %w", dir, err)
	}
	rec.AnalysisSource = domain.AnalysisSourceWorktree
	rec.WorktreeDigest = digest
	rec.AnalysisRoot = root
	return rec, nil
}

// TreeIdentity establishes which tree dir currently is without analysing it: the
// root the analysis would run in, and a scan digest of the tree's contents.
//
// The digest is the SCANNED one — every .go file under the root plus go.mod and
// go.sum — because that is the only kind computable before a load has happened.
// It carries its own scheme prefix, and nothing compares it against the analysed
// digest AnalyseDir stamps; see worktree.go for why the two are different claims.
//
// ctx is accepted so the signature does not have to change when a tree large
// enough to want cancellation turns up; the walk itself is filesystem-bound and
// short, and honouring cancellation halfway through would produce a digest of
// part of a tree, which is worse than finishing.
func (a *Analyser) TreeIdentity(_ context.Context, dir string) (domain.WorktreeIdentity, error) {
	root, err := analysisRoot(dir)
	if err != nil {
		return domain.WorktreeIdentity{}, fmt.Errorf("locating working tree %s: %w", dir, err)
	}
	digest, err := worktreeDigest(root)
	if err != nil {
		return domain.WorktreeIdentity{}, fmt.Errorf("identifying working tree %s: %w", dir, err)
	}
	return domain.WorktreeIdentity{Root: root, ScanDigest: digest, Frame: a.declaredFrame()}, nil
}

// analysisRoot resolves dir to the absolute, symlink-free path the record states
// it analysed.
//
// Symlinks are evaluated so that one tree reached by two names is one root. The
// alternative — recording whatever spelling the caller typed — would make a
// query run through /home/me/work/project miss every generation analysed at the
// path that symlink resolves to, which is the same tree.
func analysisRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", dir, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolving symlinks in %s: %w", abs, err)
	}
	return resolved, nil
}

// treeDigest identifies the tree at root, preferring what the loader read.
//
// read is empty exactly when the load resolved no packages — a failed analysis —
// and the tree is then scanned instead. The fallback is never silent: it carries
// its own scheme prefix, so a reader can see that this record identifies its tree
// by a proxy for what was analysed rather than by what was analysed.
func treeDigest(root string, read []string) (string, error) {
	if len(read) == 0 {
		return worktreeDigest(root)
	}
	// go.mod and go.sum are not package source and the loader does not list them,
	// but they decide the build list the graph was constructed against, so a change
	// to either is a change to what was analysed.
	for _, name := range []string{"go.mod", "go.sum"} {
		path := filepath.Join(root, name)
		if _, err := os.Stat(path); err == nil {
			read = append(read, path)
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("stating %s for worktree digest: %w", name, err)
		}
	}
	return analysedTreeDigest(root, read)
}

// analyseDir runs the analysis, and runs it a second time under a toolchain
// already unpacked on this host when the first run refused for want of a newer
// one.
//
// Every analysis child is pinned so it can never download a toolchain, which
// leaves a module whose go directive exceeds the installed toolchain unanalysable
// even on a host where a toolchain that satisfies it is sitting on disk. That is
// a common and temporary state on any machine tracking Go releases, and the
// module is not at fault for it.
//
// The retry is driven by the failure rather than by a prediction, because the go
// command is the only thing that knows what the load actually needed: the
// requirement can be raised by the module's own go line, by its toolchain line,
// or by a dependency several levels down, and its own sentence names the version
// in every one of those cases. Predicting it here would mean reimplementing
// minimum version selection to guess an answer that arrives for free.
//
// It happens at most once. The second run either loads or reports what it found,
// and nothing about it can produce a third requirement the second toolchain does
// not satisfy — the shim directory offers every toolchain on the host at once and
// the go command picks from the whole set.
func (a *Analyser) analyseDir(
	ctx context.Context,
	tempDir string,
	coord coordinate.ModuleCoordinate,
	synth domain.SynthesisedGoMod,
	read *[]string,
	mode analysisMode,
	goModCache string,
) (domain.CallGraphRecord, error) {
	toolchains := a.env.NewToolchainsFor(a.tinygo)
	defer func() {
		if cerr := toolchains.Close(); cerr != nil {
			a.logger.WarnContext(ctx, "callgraph_toolchain_cleanup_failed", slog.String("error", cerr.Error()))
		}
	}()

	rec, err := a.analyseDirOnce(ctx, tempDir, coord, synth, read, mode, goModCache, toolchains)
	if err != nil {
		return rec, err
	}
	if stoppedLoad(ctx, &rec) {
		return rec, nil
	}
	retry, refusal := toolchains.Escalate(rec.FailureDetail)
	if refusal != "" {
		rec.FailureDetail = refusal
		return rec, nil
	}
	if !retry {
		return rec, nil
	}
	a.logger.InfoContext(ctx, "callgraph_toolchain_selected",
		slog.String("module", coord.Path()),
		slog.String("version", coord.Version()),
		slog.String("toolchain", toolchains.Selected()),
	)
	rec, err = a.analyseDirOnce(ctx, tempDir, coord, synth, read, mode, goModCache, toolchains)
	if err == nil {
		stoppedLoad(ctx, &rec)
	}
	return rec, err
}

// stoppedLoad restates a load failure the run's cancellation caused as the
// Cancelled record it is, and reports whether it did. A go command the
// cancellation killed says nothing about whether the module loads.
func stoppedLoad(ctx context.Context, rec *domain.CallGraphRecord) bool {
	if rec.OverallStatus != domain.CallGraphStatusLoadFailed || !interrupt.Stopped(ctx) {
		return false
	}
	rec.OverallStatus = domain.CallGraphStatusCancelled
	rec.Completeness = domain.CompletenessUnknown
	rec.FailureCause = domain.FailureCauseEnvironment
	rec.FailureDetail = "cancelled during load: " + rec.FailureDetail
	return true
}

// analyseDirOnce holds the shared post-extraction analysis pipeline: load
// packages from dir, build SSA, run CHA, and walk the graph into a
// CallGraphRecord. dir is either an extracted-zip temp dir (Analyse) or a
// local working tree (AnalyseDir).
//
// toolchains carries the toolchain this analysis has settled on. It selects the
// installed one on the first pass and, when that pass refused for want of a
// newer Go this host actually has, names that one on the second.
//
// synth describes any go.mod written into tempDir before the load. It reaches
// here because it changes how the load must run — a synthesised file beside a
// vendor tree would otherwise auto-select vendor mode — not merely because it is
// recorded.
//
// read, when non-nil, is filled with the absolute paths the loader resolved, for
// the caller that identifies the analysed tree by them. It is an out-parameter
// rather than a second result because every failure return here is a RECORD —
// a load that failed is an answer about the module, not an error — and threading
// a second value through a dozen of them would obscure that.
//
// mode selects the environment, the load pattern and the membership rule — see
// analysisMode. A published zip's go.work is dev-time configuration that does
// not apply, a working tree's is the build, and the standard library is neither.
func (a *Analyser) analyseDirOnce(
	ctx context.Context,
	tempDir string,
	coord coordinate.ModuleCoordinate,
	synth domain.SynthesisedGoMod,
	read *[]string,
	mode analysisMode,
	goModCache string,
	toolchains *goenv.Toolchains,
) (rec domain.CallGraphRecord, err error) {
	fset := token.NewFileSet()

	// The frame is stamped on every record this returns, in the same breath as
	// the toolchain: the declared one until the loader's own go command answers.
	frame := a.declaredFrame()
	defer func() { rec.Frame = frame }()

	// The environment every Go child of this analysis is given. It is assigned
	// after setupGoEnv below and captured by reference here, because both the
	// classification and the toolchain stamp must ask about the environment the
	// LOADER was handed: every analysis environment pins GOTOOLCHAIN=local, and a
	// probe left to inherit this process's would auto-switch and answer about a
	// toolchain nothing ran.
	var env []string

	// classifyLoad names the cause of a load failure raised below. The directory
	// is bound once, here, rather than passed at each call site: every load in
	// this function reads tempDir, and a classification asked about any other
	// directory is precisely the defect the probe exists to avoid — it would
	// report a usable toolchain for a load that had none, and file the run's
	// failure as the module's property.
	classifyLoad := func(detail string) domain.FailureCause {
		// The offline posture a pinned synthesis imposes is this host's, not the
		// module's. A dependency absent from the local module cache fails the load
		// with GOPROXY=off in the message, and filing that as the module's fault
		// would cache a warm-cache problem as a permanent property of published
		// bytes — the same permanence this stage keeps off the synthesis-refusal
		// path for the same reason.
		if isOfflineCacheMiss(detail) {
			return domain.FailureCauseEnvironment
		}
		// Same shape, and the probe cannot see it either.
		if goenv.IsToolchainTooOld(detail) {
			return domain.FailureCauseEnvironment
		}
		// The source is newer than the Go this binary was built with: a newer
		// kanonarion re-measures it, so it is never the module's finding.
		if _, ok := gotoolchain.ReadAnalyserLimit(detail); ok {
			return domain.FailureCauseEnvironment
		}
		return a.classifyLoadFailure(ctx, tempDir, env)
	}

	envCleanup, err := a.setupGoEnv(ctx)
	if err != nil {
		// Preparing PATH and GOROOT for the analysis is entirely about the run;
		// the module has not been touched at this point.
		return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			domain.FailureCauseEnvironment, err.Error()), nil
	}
	defer envCleanup()

	// After setupGoEnv, never before: it installs the analysis PATH and clears
	// GOROOT, and an earlier snapshot hands the child a toolchain other than the
	// one it is exec'd as.
	// Exclusive, not an override: a working tree never has the extracted-module
	// environment built for it at all. The two postures disagree about the one
	// thing this branch decides — an extracted zip's go.work is packaging and is
	// disabled, a working tree's is the build and is honoured — and building both
	// leaves a reader unable to tell which one the child was handed.
	// The declared frame goes on last, after the toolchain, so a TinyGo GOROOT
	// is the one the child sees.
	env = a.applyFrame(toolchains.Apply(childEnv(mode, tempDir, goModCache)))
	// A go command the cancellation kills cannot remove its own work directory,
	// so every child of this analysis gets a temp root removed when it returns.
	scratch, removeScratch := childproc.Scratch()
	defer removeScratch()
	env = append(env, scratch...)

	// Which toolchain ran is stamped on EVERY record this function returns,
	// successes and failures alike, because a graph carries the toolchain's own
	// stdlib and vendored trees and a record that cannot say which one built it
	// cannot be told apart from one written before the field existed. It is asked
	// in the loader's own directory and with the loader's own environment, so it
	// names the toolchain that is about to be driven rather than the one this
	// process was compiled by or the one an unpinned probe would switch to.
	toolchain := probeToolchainVersion(ctx, tempDir, env)
	defer func() { rec.Toolchain = toolchain }()

	// Where that toolchain keeps the standard library and the files it generates.
	// Asked of the loader's own directory and environment, in the same breath and
	// for the same reason as the version above: these are the roots a resolved
	// path is rendered against, and roots read off a different toolchain would
	// render against directories the load never touched. See sourceRoots.
	dirs := a.probeSourceDirs(ctx, tempDir, env)
	frame = a.measuredFrame(dirs)
	// Every failure detail returned from here on is rendered against the same
	// roots as a position: the module cache is a per-run temp directory, and a
	// record naming it differs on every run of one module. See relText.
	roots := newSourceRoots(tempDir, goModCache, dirs)
	textRoots := detailRoots(roots, mode)
	defer func() { rec.FailureDetail = textRoots.relText(rec.FailureDetail) }()

	// New Architecture: Multi-pass load to bypass go/packages memory limitations.
	// Step 1: Discover ALL packages in the transitive dependency graph (metadata only).
	// This ensures we know about every package that might be imported.
	cfgMeta := &packages.Config{
		Mode:       packages.NeedName | packages.NeedImports | packages.NeedDeps,
		Dir:        tempDir,
		Context:    ctx,
		Env:        env,
		BuildFlags: a.buildFlags(),
		Tests:      false,
	}

	a.step(coord, "loading package metadata")
	pkgsMeta, err := packages.Load(cfgMeta, metaPattern(mode))
	if err != nil {
		// A Load error is the driver failing, and the driver is the go command. It
		// is raised both by a module whose graph will not resolve and by a PATH with
		// no usable toolchain on it, so which one this is has to be established
		// rather than read off the message.
		return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			classifyLoad(err.Error()), "meta load: "+err.Error()), nil
	}
	a.logMem(ctx, "meta_loaded")
	a.step(coord, fmt.Sprintf("package metadata loaded (%d packages)", len(pkgsMeta)))

	// Every error the driver attached to a package rather than returning. A load
	// that resolved nothing still returns a nil error when the go command reported
	// its failures this way, so these strings are the only account of what went
	// wrong — and they were being discarded, which is how nineteen coordinates
	// came to be recorded with a failure line that named no cause at all.
	metaErrs := metaLoadErrors(pkgsMeta)

	if len(pkgsMeta) == 0 {
		detail := noPackagesDetail(frame, metaErrs)
		return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			classifyLoad(detail), detail), nil
	}

	// The membership test asks the tree what module it is, not the coordinate. A
	// fork republished under a new path that never rewrote its module directive
	// still declares — and its consumers still import — the original path, and
	// testing against the coordinate matched none of its own packages.
	target := analysedCoordinate(mode, tempDir, coord)

	// The pattern list for the syntax load below. This is deliberately NOT the
	// membership rule, and the prefix here is not a fifth spelling of it: this
	// decides what to BUILD, and moduleMembership decides what a built package is
	// CLAIMED to be. Building wide and claiming narrowly is the safe pairing —
	// a nested module's packages are built with bodies, so its dispatch is
	// resolved rather than lost, and every node it contributes is then attributed
	// to the module the toolchain says it came from. Narrowing this test instead
	// would drop those bodies, which is a change to the graph's fidelity and a
	// separate decision from correcting who owns a node.
	targetPkgPaths := selectTargetPackages(mode, pkgsMeta, target)

	if len(targetPkgPaths) == 0 {
		// The loader ran, returned packages, and not one of them belongs to the
		// module under analysis. Loading on would register nothing and report "no
		// packages successfully loaded", which names neither what was sought nor
		// what was found nor what the toolchain said about it.
		detail := describeEmptyTargetSet(target, pkgsMeta, metaErrs)
		return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessMetadataOnly,
			classifyLoad(detail), detail), nil
	}

	build, err := a.loadAndBuildSSA(ctx, fset, tempDir, target, targetPkgPaths, env, mode)
	if err != nil {
		// The only error this returns is a syntax-load failure, which is again the
		// go command failing; same question, same way of answering it.
		return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessFailed,
			classifyLoad(err.Error()), err.Error()), nil
	}
	if read != nil {
		*read = build.SourceFiles
	}
	prog := build.Prog
	allLoadErrs := build.LoadErrs
	failedPkgs := build.FailedPkgs

	// Step 4: Final Cleanup and Call Graph Construction
	runtime.GC()
	a.logMem(ctx, "all_packages_processed")

	if build.Registered() == 0 {
		failed := stateCgoGap(a.noPackageTypeCheckedRecord(coord, target, tempDir, targetPkgPaths, allLoadErrs, metaErrs, build), build.CgoGaps, len(allLoadErrs))
		return stateLibcAbsence(failed, allLoadErrs), nil
	}

	if ctx.Err() != nil {
		return a.failRecord(coord, domain.CallGraphStatusCancelled, domain.CompletenessUnknown,
			domain.FailureCauseEnvironment, "cancelled after load"), nil
	}

	a.logger.InfoContext(ctx, "callgraph_load_completed",
		slog.Int("target_pkg_count", len(build.TargetPkgs)),
		slog.Int("test_pkg_count", len(build.TestPkgs)),
		slog.Int("load_errors", len(allLoadErrs)),
	)

	// Step 3: Call Graph Construction (CHA)
	//
	// The function set is computed once, here, and every later pass reads that
	// same set. It is not an optimisation: the SSA library's own enumeration
	// answers differently on successive calls to one unchanged program, so a
	// pass that enumerates for itself analyses a different program from the one
	// before it. See functionset.go.
	a.logMem(ctx, "pre_cha")
	a.step(coord, "closing the function set")
	funcs := closedFunctionSet(prog)
	ordered := orderedFunctions(funcs)
	a.logger.InfoContext(ctx, "callgraph_function_set_closed", slog.Int("function_count", len(ordered)))
	a.step(coord, fmt.Sprintf("building the call graph (%d functions)", len(ordered)))
	cg := chaCallGraph(funcs)
	a.logMem(ctx, "post_cha")

	// Ensure GC can reclaim memory before starting walk
	runtime.GC()

	// Pre-filter to the caller nodes walkGraph records — module functions plus
	// dependency functions built with real bodies — to save memory during walk.
	mem := build.Membership
	recordedCallers := recordedCallerNodes(cg, mem)

	// Ensure GC can reclaim memory before starting walk
	runtime.GC()

	// How a resolved file path is written into the record. The extracted module's
	// own files stay module-relative, a dependency's are written relative to the
	// module cache and the standard library's relative to GOROOT, so nothing about
	// where this host keeps them reaches the record — and a file in the build
	// cache is given no position at all, because a content-addressed entry names
	// nothing a reader can open and moves whenever it is rebuilt. See sourceRoots.
	a.step(coord, fmt.Sprintf("walking the call graph (%d caller nodes)", len(recordedCallers)))
	nodes, edges, overallStatus := a.walkGraph(ctx, cg, recordedCallers, mem, fset, roots, build.Embeds)

	// Attach body-level capability facts. These are properties of a
	// function's own body — unsafe.Pointer conversions, assembly/linkname
	// leaves — that the call graph and package sink map cannot witness. Scan
	// only the packages that appear as graph nodes so the extra syntax load is
	// bounded by the graph rather than the full dependency set.
	a.step(coord, fmt.Sprintf("attaching body facts (%d nodes)", len(nodes)))
	a.attachBodyFacts(ctx, nodes, tempDir, env)

	// Recover client-side interface-dispatch edges CHA drops when the sole
	// implementer's body was never built into SSA (type-only dep / unbuilt
	// package). Runs after body facts so those only scan built module bodies;
	// devirtualized leaf targets carry no onward edges.
	nodes, edges = a.devirtualizeSingleImplementer(ctx, prog, ordered, mem, fset, roots, nodes, edges)

	// Record the function values the code takes but does not call. A method
	// registered with a router is passed, never called, so CHA sees nothing —
	// and a handler an HTTP request drives on every hit ends up with no in-edge.
	// Runs after devirtualisation so an edge a call already witnesses keeps the
	// call's key rather than being recorded twice under two kinds.
	nodes, edges = a.collectReferenceEdges(ctx, prog, ordered, mem, fset, roots, nodes, edges)

	// Under a TinyGo frame the compiler, //go:linkname and interrupt.New supply
	// edges and entry points the source's calls do not show.
	tg := newTinyGoGraph(mem, fset, roots, nodes, edges)
	loweringGap := a.addTinyGoEdges(ctx, prog, ordered, tg, build.Linknames)
	nodes, edges = tg.nodes, tg.edges

	// Stamped once every node exists, so a node any pass added carries its
	// directive too.
	attachExportDirectives(nodes, build.ExportDirectives)

	// Stamped once every node exists, for the same reason: a dependency calls a
	// module method through a value it was handed, in a body this graph lacks.
	a.attachDependencyDispatch(ctx, prog, ordered, mem, fset, roots, nodes)

	// Record the type-level relation: which of the module's concrete types
	// satisfy which of its interfaces. An interface method has no callers — calls
	// go to implementations — so the edge collections cannot answer "what must
	// change with this port", and a grep for the method name cannot tell an
	// implementation from a call.
	a.step(coord, "extracting the interface relation")
	ifaces, impls := a.extractInterfaces(ctx, prog, mem, fset, roots)

	// A failed package (or any load error) means the graph is incomplete;
	// never report Extracted when some target package did not resolve. Keeping
	// FailedPackages and the Partial status in lock-step is what lets the query
	// layer trust FailedPackages as the completeness signal.
	if (len(allLoadErrs) > 0 || len(failedPkgs) > 0) && overallStatus == domain.CallGraphStatusExtracted {
		overallStatus = domain.CallGraphStatusPartial
	}

	rec = a.newCallGraphRecord(coord, build, nodes, edges, ifaces, impls, overallStatus, allLoadErrs, failedPkgs)
	rec = stateGraphIncompleteness(rec, overallStatus, mode, tempDir, metaErrs, allLoadErrs, failedPkgs, build, mem)
	rec = stateCgoGap(rec, build.CgoGaps, len(allLoadErrs))
	rec = stateLibcAbsence(rec, allLoadErrs)
	rec = stateLoweringGap(rec, loweringGap)
	// The last thing the analysis says. What follows is the caller sealing and
	// storing the record, which on a large graph is the longest stretch after this
	// point; a reader watching a run should see where it got to before it goes
	// quiet.
	a.step(coord, fmt.Sprintf("graph assembled (%d nodes, %d edges); storing", len(nodes), len(edges)))
	return rec, nil
}

// stateLoweringGap makes a record that lacks one edge class Partial and leads
// its detail with why. The cause stays the load's: the gap is kanonarion's own
// limit, read from the detail as an analyser limit is (domain.ReadTinyGoLoweringGap).
func stateLoweringGap(rec domain.CallGraphRecord, gap string) domain.CallGraphRecord {
	if gap == "" {
		return rec
	}
	if rec.OverallStatus == domain.CallGraphStatusExtracted {
		rec.OverallStatus = domain.CallGraphStatusPartial
	}
	rec.FailureDetail = strings.TrimSuffix(gap+"; "+rec.FailureDetail, "; ")
	return rec
}

// stateCgoGap leads a record's detail with the cgo translation's gap. With no
// compile error beside it the module's cause is withdrawn: the gap is
// kanonarion's, read from the detail as a lowering gap is.
func stateCgoGap(rec domain.CallGraphRecord, gaps map[string]*cgoGap, compileErrs int) domain.CallGraphRecord {
	if len(gaps) == 0 {
		return rec
	}
	clauses := make([]string, 0, len(gaps))
	for _, pkg := range slices.Sorted(maps.Keys(gaps)) {
		clauses = append(clauses, domain.CgoTranslationGapClause(pkg, gaps[pkg].refusals, gaps[pkg].mixed))
	}
	rec.FailureDetail = strings.TrimSuffix(strings.Join(clauses, "; ")+"; "+rec.FailureDetail, "; ")
	if compileErrs == 0 && rec.FailureCause == domain.FailureCauseModule {
		rec.FailureCause = domain.FailureCauseUnrecorded
	}
	return rec
}

// stateLibcAbsence files a record as the environment's when clang refused a
// preamble because TinyGo had not built the target's libc, leading the detail
// with each such refusal it does not already quote.
func stateLibcAbsence(rec domain.CallGraphRecord, loadErrs []string) domain.CallGraphRecord {
	var lead []string
	for _, e := range loadErrs {
		if _, ok := domain.ReadTinyGoLibcAbsence(e); !ok {
			continue
		}
		rec.FailureCause = domain.FailureCauseEnvironment
		if !strings.Contains(rec.FailureDetail, e) {
			lead = append(lead, e)
		}
	}
	if len(lead) > 0 {
		rec.FailureDetail = strings.TrimSuffix(strings.Join(lead, "; ")+"; "+rec.FailureDetail, "; ")
	}
	return rec
}

// newCallGraphRecord assembles the record over a walked graph.
func (a *Analyser) newCallGraphRecord(coord coordinate.ModuleCoordinate, build ssaBuildResult, nodes []domain.CallNode, edges []domain.CallEdge, ifaces []domain.InterfaceType, impls []domain.InterfaceImplementation, overallStatus domain.CallGraphStatus, allLoadErrs, failedPkgs []string) domain.CallGraphRecord {
	return domain.CallGraphRecord{
		SchemaVersion: domain.CallGraphSchemaVersion,
		Ecosystem:     fetchdomain.EcosystemGo,
		Coordinate:    coord,
		Algorithm:     domain.AlgorithmCHA,
		Completeness:  buildCompleteness(build),
		// Only production packages decide the artifact kind: the test binary main
		// go/packages synthesises is not a command this module ships. The set is
		// complete on the same terms the Partial downgrade above uses, so a graph
		// that reports library is one whose whole package set was seen.
		ArtifactKind:    artifactKind(build.TargetPkgs, len(allLoadErrs) == 0 && len(failedPkgs) == 0),
		Nodes:           nodes,
		Edges:           edges,
		Interfaces:      ifaces,
		Implementations: impls,
		TestScope:       build.TestScope,
		TestScopeDetail: build.TestScopeDetail,
		// The axis was walked: whatever references exist in this graph are the
		// ones the code takes. A record that does not say this was produced
		// before references were extracted, and an empty callers answer over it
		// is unproven rather than absent.
		ReferenceScope:  domain.ReferenceScopeAnalysed,
		OverallStatus:   overallStatus,
		NodeCount:       len(nodes),
		EdgeCount:       len(edges),
		PipelineVersion: a.pipelineVersion,
	}
}

// noPackagesDetail is the failure detail for a metadata load that found no
// packages, carrying the loader's own errors when it gave any.
func noPackagesDetail(frame domain.BuildFrame, metaErrs []string) string {
	// The loader ran and found nothing to analyse: a fact about what the module
	// ships in this frame — unless the loader also said why, in which case that is
	// the finding. The frame is the record's, which is what build constraints read.
	detail := "no packages found for " + frame.String() +
		" (the module ships no Go source, or build constraints exclude every file it does ship)"
	if len(metaErrs) > 0 {
		detail += "; the loader reported: " + joinFirst(metaErrs, 3)
	}
	return detail
}

// noPackageTypeCheckedRecord is the failure record for a load whose target
// packages resolved but none of which type-checked.
func (a *Analyser) noPackageTypeCheckedRecord(coord, target coordinate.ModuleCoordinate, tempDir string, targetPkgPaths, allLoadErrs, metaErrs []string, build ssaBuildResult) domain.CallGraphRecord {
	// Named target packages, and not one of them type-checked. Whatever the
	// syntax load said comes first; the metadata load's own errors are the
	// fallback, and only with neither is there nothing to report but the count.
	detail := fmt.Sprintf("none of the %d package(s) under %s type-checked", len(targetPkgPaths), target.Path())
	switch {
	case len(allLoadErrs) > 0:
		detail += ": " + joinFirst(allLoadErrs, 3)
	case len(metaErrs) > 0:
		detail += "; the loader reported: " + joinFirst(metaErrs, 3)
	}
	// Metadata resolved and not one package type-checked from it. The toolchain
	// demonstrably ran — it produced the metadata — so this is the module,
	// unless the load could not reach a dependency the local cache does not
	// hold, which is this host and not these bytes.
	cause := domain.FailureCauseModule
	if isOfflineCacheMiss(detail) {
		cause = domain.FailureCauseEnvironment
	}
	detail = leadWithDependencyError(detail, build.DependencyErrors)
	// The loader's own account of a module it could not obtain, read off the
	// dependency it failed on. It leads, because everything else here is its
	// symptom, and it moves the cause: a build this host could not assemble is
	// not a statement about the module's sources.
	if unobtainable := describeUnobtainableModules(tempDir, build.UnobtainableImports); unobtainable != "" {
		detail = unobtainable + "; " + detail
		cause = domain.FailureCauseEnvironment
	}
	return a.failRecord(coord, domain.CallGraphStatusLoadFailed, domain.CompletenessMetadataOnly,
		cause, detail)
}

// stateGraphIncompleteness stamps what an assembled graph's incompleteness is a
// statement about, and the package sets it was built over.
func stateGraphIncompleteness(rec domain.CallGraphRecord, overallStatus domain.CallGraphStatus, mode analysisMode, tempDir string, metaErrs, allLoadErrs, failedPkgs []string, build ssaBuildResult, mem moduleMembership) domain.CallGraphRecord {
	// A walk cut short by cancellation is the run ending, not the module being
	// unanalysable, and the record it leaves must not be served as though the
	// module had been measured. Every other status reaching here carries a graph,
	// so it states no cause.
	if overallStatus == domain.CallGraphStatusCancelled {
		rec.FailureCause = domain.FailureCauseEnvironment
	}
	if len(allLoadErrs) > 0 {
		rec.FailureDetail = joinFirst(allLoadErrs, 3)
	}
	// A graph exists, so what remains is to say what its incompleteness is a
	// statement about — the module, or this host. See classifyIncompleteGraph.
	if overallStatus == domain.CallGraphStatusPartial {
		rec = classifyIncompleteGraph(rec, tempDir, metaErrs, allLoadErrs, build.UnobtainableImports, build.DependencyErrors)
	}
	// FailedPackages scopes the incompleteness to the exact packages that did
	// not typecheck, so an answer read out of this Partial graph can name the
	// packages it does not cover, instead of leaving a reader to infer the size
	// of the gap from node and edge totals.
	rec.FailedPackages = failedPkgs
	// Every package this analysis admitted to the module by path prefix, because
	// the toolchain placed it in no module at all. Empty is the ordinary case and
	// says the loader named every in-module package itself; non-empty is the
	// reconstruction, stated rather than hidden inside the membership answer.
	rec.PrefixAttributedPackages = mem.prefixAttributed()
	// Which standard-library packages this build links, for the consuming side of
	// a joined read: a traversal that continues into the standard library's own
	// graph has to know which of the toolchain's packages are in the binary at
	// all, and an edge into one that is not describes a function the program does
	// not contain. The standard library's own graph records none — every package
	// in it is in it by definition, and the field is a claim about a CONSUMER.
	if mode != modeStdlib {
		rec.StdlibPackages = mem.stdlibPackages()
		rec.DependencyPackages = mem.dependencyPackages()
	}
	// Every module other than this one whose packages this analysis built with
	// bodies. The selection above is deliberately wider than membership, so this
	// is what stops BUILT_WITH_BODIES being claimed uniformly over code belonging
	// to modules the record does not name.
	rec.ForeignModulesBuilt = build.ForeignModulesBuilt
	return rec
}

// classifyIncompleteGraph says what a Partial graph's incompleteness is a
// statement about, and leads the detail with the fact a reader can act on.
//
// It is a function of the two error sets and the imports the load could not
// obtain, and nothing else. It is separated from the pipeline that produced them
// because it is the one place the cause axis is decided for a graph that exists,
// and a rule spelled inside a five-hundred-line method is one nobody reads before
// adding a sixth branch to it.
//
// The default is the module. Reaching here means the toolchain demonstrably ran —
// it produced a graph — and the packages that did not typecheck did so on their
// own sources, which is a stable finding worth keeping rather than rediscovering
// at full analysis cost. The limit of that claim is that a type error the
// analysed sources produce only under THIS toolchain version is filed as the
// module's; the axis is classified from what the run can observe, never
// re-derived by reading the stored prose.
func classifyIncompleteGraph(
	rec domain.CallGraphRecord,
	tempDir string,
	metaErrs, allLoadErrs, unobtainableImports, dependencyErrs []string,
) domain.CallGraphRecord {
	// A dependency the local module cache does not hold is the one incompleteness
	// whose cause is not visible in the type errors. Every load runs offline, so
	// the packages importing it fail to type-check and the errors they produce
	// name the import — "could not import x" — and never the reason. The reason is
	// in the go command's own sentence about its offline posture, and it is the
	// only thing that tells a reader to warm the cache rather than go looking for
	// a fault in the module.
	//
	// It is written to the CAUSE as well as to the detail. The detail is prose a
	// reader acts on; the cause is the axis RecordIsCacheable reads, and a reason
	// that reaches only the prose leaves the record served back on every later run
	// — including the run made after the cache was warmed, which is the one run
	// that would have measured the module completely.
	miss := firstOfflineCacheMiss(metaErrs)
	if miss != "" {
		rec.FailureDetail = strings.TrimPrefix(rec.FailureDetail+"; ", "; ") +
			"the loader reported: " + miss
	}
	rec.FailureCause = domain.FailureCauseModule
	// The marker is looked for in both error sets. The metadata load is where it
	// usually appears, and the sentence above is taken from there because that is
	// the one worth quoting; a syntax load that meets the same cold cache states
	// it too, and a cause read from only one of the two would depend on which pass
	// happened to hit the missing module first.
	if miss != "" || firstOfflineCacheMiss(allLoadErrs) != "" {
		rec.FailureCause = domain.FailureCauseEnvironment
	}
	// Same shape one step over: the type errors name the import and never the
	// reason, and here the go command named the condition and its own remedy. It
	// leads, because what follows it is its symptom; the cause does not move,
	// because the gap is in the tree and not on this host.
	if sum := firstMissingChecksum(metaErrs, allLoadErrs); sum != "" && miss == "" {
		// The go command lays its remedy out over a second line; this is stored prose.
		sum = strings.Join(strings.Fields(sum), " ")
		rec.FailureDetail = strings.TrimSuffix("the loader reported: "+sum+"; "+rec.FailureDetail, "; ")
	}
	rec.FailureDetail = leadWithDependencyError(rec.FailureDetail, dependencyErrs)
	// Last, so it leads whatever the branches above assembled. A module this host
	// could not supply is the CAUSE of every "could not import" line that follows
	// it, and it is the only line that names something a reader can go and get. It
	// is also the one reading that survives a test-only dependency: the metadata
	// load runs with tests off, so a missing test framework reaches neither of the
	// error sets above, and every module short of one was filed as failing to
	// compile on its own sources.
	if unobtainable := describeUnobtainableModules(tempDir, unobtainableImports); unobtainable != "" {
		rec.FailureDetail = strings.TrimSuffix(unobtainable+"; "+rec.FailureDetail, "; ")
		rec.FailureCause = domain.FailureCauseEnvironment
	}
	// Leads everything: a binary that cannot read the source makes every other
	// error suspect. It is read from every error, not the three the detail keeps,
	// and kept in the detail so the remedy can name it.
	if line, ok := analyserLimitLine(metaErrs, allLoadErrs); ok {
		if !strings.Contains(rec.FailureDetail, line) {
			rec.FailureDetail = strings.TrimSuffix(line+"; "+rec.FailureDetail, "; ")
		}
		rec.FailureCause = domain.FailureCauseEnvironment
	}
	return rec
}

// analyserLimitLine returns the error stating the highest Go the source needs
// beyond this binary's build, if any error states one.
func analyserLimitLine(sets ...[]string) (string, bool) {
	var best string
	var top gotoolchain.AnalyserLimit
	for _, set := range sets {
		for _, d := range set {
			l, ok := gotoolchain.ReadAnalyserLimit(d)
			if ok && (best == "" || version.Compare(l.Required, top.Required) > 0) {
				best, top = d, l
			}
		}
	}
	return best, best != ""
}

// buildCompleteness reads the module-level fidelity off the load result, at the
// point the result is known.
//
// Reaching this function means at least one package was registered from syntax —
// the caller has already returned METADATA_ONLY when none was. What remains is
// the distinction between having bodies and having only types, and the load
// result is the only place it survives: an ssa.Program with registered packages
// and no built bodies looks exactly like one with built-but-empty packages to
// every consumer downstream, so collapsing the two here would discard a fidelity
// difference at the moment it is known.
//
// Per-package build failures with at least one success are still
// BUILT_WITH_BODIES at module level: the scope of the incompleteness is carried
// in FailedPackages, and the caller forces OverallStatus to Partial for it.
func buildCompleteness(build ssaBuildResult) domain.CompletenessLevel {
	if build.BodiesBuilt == 0 {
		return domain.CompletenessTypeOnly
	}
	return domain.CompletenessBuiltWithBodies
}

// artifactKind classifies the analysed module from the production packages it
// owns. The distinction cannot be recovered from an import path, so it is
// captured here, at load time, and carried on the record — reachability rooting
// depends on it.
//
// Application needs one witness: a package main defining func main. Library
// needs the whole set, because it is the claim that no such package exists, and
// complete is what says the set is whole. Without it a command may sit in a
// package that did not resolve, so the answer is that the kind was not
// established rather than the library the load was never in a position to see.
func artifactKind(targetPkgs []*ssa.Package, complete bool) domain.ArtifactKind {
	for _, p := range targetPkgs {
		if p == nil || p.Pkg == nil {
			// A package the classifier cannot read is one it cannot rule out.
			complete = false
			continue
		}
		if p.Pkg.Name() == "main" && p.Func("main") != nil {
			return domain.ArtifactApplication
		}
	}
	if !complete || len(targetPkgs) == 0 {
		return domain.ArtifactNotEstablished
	}
	return domain.ArtifactLibrary
}

// failRecord builds a no-graph record for a fatal extraction outcome. completeness
// is the fidelity the module reached before failing: FAILED when nothing usable
// loaded, METADATA_ONLY when package metadata loaded but no SSA was built, and
// Unknown for a transient outcome (cancellation) that makes no fidelity claim.
//
// cause says what the failure is a statement about — the module, or this run.
// Every failure path names it, so a record written by this generation can never
// be the unattributed failure the cache gate has to treat as unknown.
func (a *Analyser) failRecord(
	coord coordinate.ModuleCoordinate,
	status domain.CallGraphStatus,
	completeness domain.CompletenessLevel,
	cause domain.FailureCause,
	detail string,
) domain.CallGraphRecord {
	return domain.CallGraphRecord{
		SchemaVersion: domain.CallGraphSchemaVersion,
		Ecosystem:     fetchdomain.EcosystemGo,
		Coordinate:    coord,
		Algorithm:     domain.AlgorithmCHA,
		Completeness:  completeness,
		// Nothing was classified, so the kind is stated as unestablished. The zero
		// value would say "library", which is the failure reported as a finding.
		ArtifactKind:    domain.ArtifactNotEstablished,
		OverallStatus:   status,
		FailureCause:    cause,
		FailureDetail:   detail,
		PipelineVersion: a.pipelineVersion,
	}
}

// firstOfflineCacheMiss returns the first of details that is the go command
// saying a module it needed was absent from the local cache and it was not
// permitted to fetch one, or "" if none is. It exists so the reason can be
// carried onto a record whose own errors describe only the consequence.
func firstOfflineCacheMiss(details []string) string {
	for _, d := range details {
		if isOfflineCacheMiss(d) {
			return d
		}
	}
	return ""
}

// firstMissingChecksum returns that sentence from whichever error set carried it.
func firstMissingChecksum(sets ...[]string) string {
	for _, set := range sets {
		for _, d := range set {
			if domain.IsMissingChecksumEntry(d) {
				return d
			}
		}
	}
	return ""
}

// detailRoots are the roots a failure detail is rendered against. A working
// tree's root is a real place a reader can open and stays named; see sourced.
func detailRoots(roots sourceRoots, mode analysisMode) sourceRoots {
	if mode != modeModuleZip {
		roots.module = ""
	}
	return roots
}

// leadWithDependencyError puts the go command's first error about a dependency
// ahead of detail: the type errors that follow name the import, never why it
// failed. Absent from detail only; a sentence already quoted is not repeated.
func leadWithDependencyError(detail string, dependencyErrs []string) string {
	if len(dependencyErrs) == 0 || strings.Contains(detail, dependencyErrs[0]) {
		return detail
	}
	return strings.TrimSuffix("the loader reported: "+dependencyErrs[0]+"; "+detail, "; ")
}

func joinFirst(ss []string, n int) string {
	if len(ss) > n {
		ss = ss[:n]
	}
	return strings.Join(ss, "; ")
}

// Ensure Analyser implements cgports.CallGraphAnalyser at compile time.
var _ cgports.CallGraphAnalyser = (*Analyser)(nil)
