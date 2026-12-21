package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/driver"
	"code.eitanity.com/kanonarion/internal/recordstamp"

	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
	application2 "code.eitanity.com/kanonarion/internal/vuln/application"
	vuldomain "code.eitanity.com/kanonarion/internal/vuln/domain"
	walkdomain "code.eitanity.com/kanonarion/internal/walk/domain"
	walkports "code.eitanity.com/kanonarion/internal/walk/ports"
	"github.com/spf13/cobra"
)

// vulnScanFlags holds every flag the vuln-scan command registers. They live in
// one struct, rather than in a local variable each, so that a flag one of the
// command's three dispatch paths never receives is visible per field rather
// than only as a missing argument.
type vulnScanFlags struct {
	force              bool
	fresh              bool
	enableReachability bool
	callGraphWorkers   int
	goBinary           string
	operator           string
	moduleCoord        string
	binaryModePrePass  bool
	tool               bool
	project            bool
	gomod              string
	policyPath         string
	noVendor           bool
	noProgress         bool
	target             buildTargetFlags
	// excludeTests is parsed only so the refusal can name it. A scope scan
	// re-walks when the manifest has drifted; see
	// refuseTestScopeOnRecordingCommand.
	excludeTests bool
}

func newVulnScanCmd(stdout, stderr io.Writer) *cobra.Command {
	var f vulnScanFlags

	cmd := &cobra.Command{
		Use: "vuln-scan [walk-id]",
		Annotations: map[string]string{
			annotationWalkIDArgs:  "0",
			annotationStoreIntent: StoreIntentCreate,
			annotationNetworkUse:  NetworkAlways,
		},
		Short: "Scan all modules in a walk for vulnerabilities (no args: code deps of ./go.mod)",
		Long: `Scan every module in a walk against the advisory database.

Beside the result, on stderr, vuln-scan states the toolchain axis: the Go
toolchain version the walk was built by, the advisory snapshot it was judged
against, and either that no toolchain advisory covers it or the ones that do.
The advisory database keys the toolchain (cmd/go, the compiler, the linker)
separately from stdlib and no project imports it, so no module scan can reach
it. It is reported on its own and counted in no roll-up.`,
		Example: `  kanonarion vuln-scan
  kanonarion vuln-scan 01KQDBVW092ER1HNXZ60X27CMD
  kanonarion vuln-scan --module github.com/gin-gonic/gin@v1.6.2
  kanonarion vuln-scan --binary-pre-pass 01KQDBVW092ER1HNXZ60X27CMD
  kanonarion vuln-scan --tool
  kanonarion vuln-scan --tool --gomod ./go.mod
  kanonarion vuln-scan --target windows/amd64`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rerr := refuseInapplicableFlags("vuln-scan --tinygo", binaryPrePassUnderTinyGo(f)); rerr != nil {
				return rerr
			}
			// With neither a walk-id nor --module the scan is the project in
			// the current directory, as it is for inspect, context and audit.
			bare := f.moduleCoord == "" && len(args) == 0
			goModScope := f.gomod != "" || f.tool || f.project || bare
			if goModScope {
				if len(args) > 0 {
					return fmt.Errorf("a go.mod scope scan (--gomod/--tool/--project) and a positional walk-id are mutually exclusive")
				}
				return withAdvisoryRemedy(cmd.Context(), runVulnScanScope(cmd.Context(), f, stdout, stderr), scanOffline(f.fresh))
			}
			if f.moduleCoord != "" && len(args) > 0 {
				return fmt.Errorf("--module and a positional walk-id are mutually exclusive")
			}
			if f.moduleCoord != "" {
				return withAdvisoryRemedy(cmd.Context(), runVulnScanByModule(cmd.Context(), f, stdout, stderr), scanOffline(f.fresh))
			}
			return withAdvisoryRemedy(cmd.Context(), runVulnScanByWalkID(cmd.Context(), args[0], f, stdout, stderr), scanOffline(f.fresh))
		},
	}

	cmd.Flags().BoolVar(&f.force, "force", false, "force re-scan even if results exist")
	cmd.Flags().BoolVar(&f.fresh, "fresh", false, "refresh the vulnerability advisory database: download a new snapshot only if an advisory listed for a module in this walk has changed")
	cmd.Flags().BoolVar(&f.enableReachability, "reachability", false, "enable call-graph reachability analysis")
	cmd.Flags().IntVar(&f.callGraphWorkers, "callgraph-workers", 1, "max concurrent on-demand callgraph subprocesses (SSA-heavy; keep low)")
	cmd.Flags().BoolVar(&f.binaryModePrePass, "binary-pre-pass", false, "fast binary-mode pre-pass; source mode only for affected modules")
	cmd.Flags().StringVar(&f.goBinary, "go-binary", "", "path to 'go' binary if not in PATH")
	cmd.Flags().StringVar(&f.operator, "operator", os.Getenv("USER"), "operator identifier (defaults to $USER)")
	cmd.Flags().StringVar(&f.moduleCoord, "module", "", "look up the latest walk ROOTED AT <module@version> (its own target, not a walk that merely contains it as a dependency) and scan it; such a walk records no target platform, and the scan says so")
	cmd.Flags().BoolVar(&f.tool, "tool", false, "scan the tooling supply chain: the latest tool-scoped project walk for this GOOS/GOARCH (requires prior walk --tool)")
	cmd.Flags().BoolVar(&f.project, "project", false, "scan the complete set: the latest complete-scope project walk for this GOOS/GOARCH (requires prior walk --project)")
	cmd.Flags().StringVar(&f.gomod, "gomod", "", "scan the latest project walk for this go.mod's scope and this GOOS/GOARCH (default: ./go.mod); default scope is code")
	cmd.Flags().StringVar(&f.policyPath, "policy", "", "path to depth policy YAML (default: search upward for .kanonarion/policy.yaml)")
	cmd.Flags().BoolVar(&f.noVendor, "no-vendor", false,
		"analyse the fetched artefacts even when the project is vendored (default: analyse vendor/, the source the project compiles)")
	registerNoProgressFlag(cmd, &f.noProgress)
	registerCallgraphTimeoutFlag(cmd)
	registerRecordedTestScopeFlag(cmd, &f.excludeTests)
	registerBuildTargetFlags(cmd, &f.target)

	return cmd
}

// runVulnScanByWalkID is the vuln-scan command's positional dispatch path. A
// named walk is scanned as it stands, so the flags that select a walk for the
// caller are refused by name rather than parsed and dropped.
func runVulnScanByWalkID(ctx context.Context, walkID string, f vulnScanFlags, stdout, stderr io.Writer) error {
	refused := append(vulnScanModuleFlag(f), vulnScanGoModScopeFlags(f)...)
	refused = append(refused, testScopeNoScopeFlag(f.excludeTests)...)
	if rerr := refuseInapplicableFlags("vuln-scan <walk-id>", refused); rerr != nil {
		return rerr
	}
	if rerr := refuseTinyGoWalkByID(ctx, walkID, f.goBinary, stderr); rerr != nil {
		return rerr
	}
	return runVulnScan(ctx, walkID, f.force, f.fresh, f.enableReachability, f.callGraphWorkers, f.binaryModePrePass, jsonOut, f.goBinary, f.operator, "", f.policyPath, application2.ServeSurfaceVulnScan, f.noVendor, f.noProgress, true, stdout, stderr)
}

// refuseTinyGoWalkByID refuses a walk recorded under a TinyGo frame before any
// child runs: the frame reaches the scanner only through --tinygo on the
// manifest path, so a walk-id scan would analyse it under the host's frame.
// A walk that cannot be read is left to the scan, which reports it.
func refuseTinyGoWalkByID(ctx context.Context, walkID, goBinary string, stderr io.Writer) error {
	rec, ok := readWalkByID(ctx, walkID, goBinary, stderr)
	env := rec.Graph.BuildEnv
	if !ok || env.TinyGoTarget == "" {
		return nil
	}
	gomod := "<path>"
	if rec.ProjectDir != "" {
		gomod = filepath.Join(rec.ProjectDir, "go.mod")
	}
	return &exitError{code: ExitConfig, msg: fmt.Sprintf(
		"vuln-scan <walk-id> cannot scan a walk recorded under %s: a TinyGo frame reaches the scan only through the manifest; run vuln-scan --gomod %s --tinygo %s",
		walkdomain.TinyGoFrameText(env.TinyGoTarget, env.GOOS, env.GOARCH), gomod, env.TinyGoTarget)}
}

// readWalkByID is the stored walk, or false when the store or the walk cannot
// be read.
func readWalkByID(ctx context.Context, walkID, goBinary string, stderr io.Writer) (walkdomain.WalkRecord, bool) {
	logger := buildLogger(logLevel, stderr)
	ctr, cleanup, err := NewContainer(storeRoot, "", goBinary, false, activeConfig, logger)
	if err != nil {
		return walkdomain.WalkRecord{}, false
	}
	defer func() {
		if cerr := cleanup(); cerr != nil {
			logger.Warn("vuln-scan: store cleanup failed", "error", cerr)
		}
	}()
	rec, err := ctr.QueryWalks.GetWalk(ctx, walkID)
	return rec, err == nil
}

// runVulnScanScope finds the latest succeeded project walk for the requested
// dependency scope (the single record produced by `walk --gomod [--tool|--project]`)
// and scans it. The project walk is rooted at the local main module, so its
// closure is the scope's full set in one record — one scan, not one per module.
//
// It is the command's go.mod dispatch path, so it resolves the scope and the
// go.mod itself: both are decisions this path alone makes, and both must be
// made in the order the refusals below expect.
func runVulnScanScope(ctx context.Context, f vulnScanFlags, stdout, stderr io.Writer) error {
	if f.moduleCoord != "" {
		return fmt.Errorf("a go.mod scope scan and --module are mutually exclusive")
	}
	if rerr := refuseTestScopeOnRecordingCommand("vuln-scan --gomod/--tool/--project", f.excludeTests); rerr != nil {
		return rerr
	}
	scope, serr := scopeFromFlags(f.tool, f.project)
	if serr != nil {
		return serr
	}
	gomodPath, err := resolveGoModPath(f.gomod)
	if err != nil {
		return err
	}
	// The platform this scan is about: it selects the project walk to scan and
	// is the platform govulncheck analyses for, since build constraints decide
	// which files are in the package graph at all.
	if terr := resolveBuildTarget(ctx, f.target, f.goBinary, filepath.Dir(gomodPath)); terr != nil {
		return terr
	}
	// The scope path resolves the project walk and scans it in source mode; the
	// pre-pass is a lens on a named walk and this path has never passed it on.
	// Refuse it rather than accept it and scan without it.
	if rerr := refuseInapplicableFlags("vuln-scan --gomod/--tool/--project",
		binaryPrePassFlag(f.binaryModePrePass)); rerr != nil {
		return rerr
	}

	modulePath, err := readGoModulePath(gomodPath)
	if err != nil {
		return err
	}

	logger := buildLogger(logLevel, stderr)
	ctr, cleanup, err := NewContainer(storeRoot, "", f.goBinary, false, activeConfig, logger)
	if err != nil {
		return fmt.Errorf("initialising store: %w", err)
	}
	defer func() {
		if cerr := cleanup(); cerr != nil {
			logger.Warn("vuln-scan: store cleanup failed", "error", cerr)
		}
	}()

	coord, err := coordinate.NewModuleCoordinate(modulePath, coordinate.LocalVersion)
	if err != nil {
		return fmt.Errorf("building project coordinate: %w", err)
	}
	// Build constraints select files per platform and govulncheck's reachability
	// follows those files, so a scan run in this environment must read a walk
	// resolved for this environment. The toolchain is part of that environment:
	// it pins the standard library the walk records, so a walk resolved by
	// another one is judged against another stdlib. Without either axis the
	// newest walk answered, whichever build produced it.
	env := currentWalkBuildEnv(ctx, f.goBinary, filepath.Dir(gomodPath), logger)
	selected, err := selectProjectWalkToScan(ctx, ctr.QueryWalks, coord, scope, env, gomodPath)
	if err != nil {
		return err
	}

	// The walk was found by the project's module path, and a module path is not
	// content: on a local coordinate the working tree moves under the name. Prove
	// the walk still describes this manifest before anything is served from it.
	walkID, err := scanWalkForCurrentManifest(ctx, ctr, selected, gomodPath, scope, f, stderr)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(progressWriter(stderr, f.noProgress), "scanning %s project walk %s (%s under %s)\n",
		scope, walkID, selected.BuildFrame(), selected.Toolchain())
	return runVulnScan(ctx, walkID, f.force, f.fresh, f.enableReachability, f.callGraphWorkers, false, jsonOut, f.goBinary, f.operator, filepath.Dir(gomodPath), f.policyPath, application2.ServeSurfaceVulnScan, f.noVendor, f.noProgress, true, stdout, stderr)
}

// scanWalkForCurrentManifest returns the walk this scan may answer from: the
// selected one when the manifest still resolves to it, and a walk of the
// manifest as it stands now when it does not.
//
// The drifted case re-walks rather than refusing, and re-walks whether or not
// --force was passed: a caller whose go.mod moved does not want an error, they
// want the answer for the build they have. The walk machinery reuses an
// identical analysis by identity, so a manifest edited and reverted converges
// back onto the original walk — and onto its stored scan run — without a
// re-measurement.
//
// The drift statement goes to stderr rather than the progress stream: it is the
// reason this run measured instead of serving, and --no-progress silences
// narration, not reasons.
func scanWalkForCurrentManifest(
	ctx context.Context,
	ctr *Container,
	selected walkports.WalkSummary,
	gomodPath string,
	scope depScope,
	f vulnScanFlags,
	stderr io.Writer,
) (string, error) {
	drift, _, err := manifestDriftAgainstWalk(ctx, ctr.QueryWalks, selected.ID, gomodPath, scope)
	if err != nil {
		return "", err
	}
	if !drift.drifted() {
		_, _ = fmt.Fprintf(stderr, "%s\n", drift.agreement(selected.ID))
		return selected.ID, nil
	}

	_, _ = fmt.Fprintf(stderr, "%s\n", drift.reason(selected.ID))
	_, _ = fmt.Fprintf(stderr, "re-walking %s before scanning: no stored run describes this build\n", gomodPath)

	progress := newWalkProgressReporter(stderr, f.noProgress, activeConfig, logLevel)
	// allowPartial: a project whose dependencies cannot all be fetched still gets
	// scanned for the ones that can, exactly as `audit` and `inspect` treat their
	// own walks. A hard failure still stops here.
	result, werr := runWalkProject(ctx, gomodPath, f.force, true, 0, f.operator, f.policyPath, false, scope,
		walkdomain.WalkDepthFull, false, false, progress, ctr.ExecuteWalk, nil, io.Discard, stderr)
	if werr != nil {
		return "", werr
	}
	if result.Record.ID == "" {
		return "", fmt.Errorf("re-walking %s produced no walk record", gomodPath)
	}
	_, _ = fmt.Fprintf(stderr, "walk %s now describes %s\n", result.Record.ID, gomodPath)
	return result.Record.ID, nil
}

// selectProjectWalkToScan returns the succeeded project walk of the requested
// scope that was resolved in env, or a refusal naming that build and the command
// that produces such a walk.
//
// The build is part of the question, not a preference: it is never relaxed to
// "some other build's walk of the same project" on a miss. A reachability answer
// computed over another platform's file set is not a weaker answer to this
// question, it is an answer to a different one — and a walk resolved by another
// toolchain names another standard library, so serving it reports the advisories
// of a Go release this project does not compile with.
func selectProjectWalkToScan(
	ctx context.Context,
	qw QueryWalksUseCase,
	coord coordinate.ModuleCoordinate,
	scope depScope,
	env walkBuildEnv,
	gomodPath string,
) (walkports.WalkSummary, error) {
	walkScope := walkScopeFor(scope)
	succeeded := walkdomain.WalkSucceeded
	platform := env.platform
	walks, err := qw.ListWalks(ctx, walkports.WalkFilter{
		Target:        &coord,
		Scope:         &walkScope,
		OverallStatus: &succeeded,
		BuildEnv:      &platform,
		Toolchain:     env.toolchainFilter(),
		TinyGoVersion: env.tinyGoVersionFilter(),
		Limit:         1,
	})
	if err != nil {
		return walkports.WalkSummary{}, fmt.Errorf("listing %s project walks for %s: %w", scope, coord.Path(), err)
	}
	if len(walks) == 0 {
		return walkports.WalkSummary{}, noProjectWalkError{fmt.Errorf("no succeeded %s project walk for %s on %s — run: kanonarion walk --gomod %s%s%s",
			scope, coord.Path(), env, gomodPath, scopeWalkFlagHint(scope), targetFlagHint())}
	}
	return walks[0], nil
}

// scopeWalkFlagHint returns the `walk` flag that produces a walk of the given
// scope, for use in "run walk first" diagnostics.
func scopeWalkFlagHint(scope depScope) string {
	switch scope {
	case scopeTool:
		return " --tool"
	case scopeComplete:
		return " --project"
	default:
		return ""
	}
}

// vcsHostScopedScan is a scan use case that accepts a per-run VCS forge
// allowlist. It is asserted rather than added to ScanWalkUseCase so the narrow
// CLI interface (and the fakes that satisfy it) stay unchanged; the assertion
// only has to succeed when a policy actually enforces a list.
type vcsHostScopedScan interface {
	WithVCSHosts(fetchdomain.VCSHostAllowlist) *application2.ScanWalkUseCase
}

// applyScanVCSHosts binds the operator's fetch-stage VCS forge allowlist to a
// scan's pre-fetch.
//
// A vuln-scan that finds a module missing from the fact store fetches it, and
// that fetch cross-verifies against a forge. Without this, which allowlist
// applied depended on whether walk or vuln-scan reached the coordinate first.
// Resolution goes through loadPolicy — the same path walk, fetch and audit use
// — so both sources reach it: the depth policy file and the store config's
// fetch_policy block, with the policy file winning where both speak.
//
// An enforcing policy that cannot be applied fails the scan. Continuing would
// cross-verify against forges the operator excluded and record the result as if
// their policy had been honoured.
func applyScanVCSHosts(ctx context.Context, scan ScanWalkUseCase, policyPath string, stderr io.Writer) error {
	hosts, err := resolveFetchVCSHosts(ctx, policyPath, stderr)
	if err != nil {
		return err
	}
	if !hosts.IsEnforcing() {
		return nil
	}
	vc, ok := scan.(vcsHostScopedScan)
	if !ok {
		return fmt.Errorf(
			"policy sets allowed_vcs_hosts but the scan cannot apply it: %T does not implement WithVCSHosts", scan)
	}
	vc.WithVCSHosts(hosts)
	return nil
}

// ---- what a scan states about itself ----

// vulnScanRunFacts is what a run says about itself, for a caller that has to
// state it in a document of its own. `inspect` prints the context document and
// forwards this scan's narration to stderr, so without these it can report the
// modules it analysed and nothing about the run that analysed them.
type vulnScanRunFacts struct {
	RunID    string
	Snapshot vulnScanSnapshotJSON
	// Reused is true when a stored run answered and nothing was re-scanned.
	Reused    bool
	Toolchain vulnScanToolchainJSON
	// Reachability is how much of the run's answer is a function of the project's
	// source, and whether this invocation is what read it. It is counted here,
	// where the records pass through, and never recounted by a caller: `audit`
	// states the same fact in its own document, and a second count over the same
	// run is a second thing to be wrong.
	Reachability vulnScanReachability
	// Counts is the run's module tally, so `audit` can say how much of a partial
	// run was analysed without re-reading the run.
	Counts vuldomain.WalkScanCounts
}

// vulnScanSnapshotJSON names the advisory database generation an answer was
// judged against. Both fields are emitted empty rather than omitted: no snapshot
// is a fact about the evidence, and an absent key states nothing.
type vulnScanSnapshotJSON struct {
	Source  string `json:"source"`
	Version string `json:"version"`
	// Origin is the mirror the bytes came from; absent for vuln.go.dev itself.
	Origin string `json:"origin,omitempty"`
}

func vulnScanSnapshotOf(s vuldomain.DatabaseSnapshot) vulnScanSnapshotJSON {
	return vulnScanSnapshotJSON{Source: s.Source(), Version: s.Version(), Origin: s.Origin()}
}

// vulnScanToolchainJSON is the toolchain axis on the machine surface: the same
// judgment the reader is shown on stderr, as data.
//
// The unjudged case is the reason this exists. A judgment that could not be made
// is the most important statement this command produces, and until now it reached
// the person and not the document — where a missing key and a null both read as
// "nothing to report", which is the one thing it does not mean. So every field is
// present on every run, Judged says outright whether anything was judged, and
// Reason says what stopped it.
type vulnScanToolchainJSON struct {
	// Judged is false when no judgment was made; Reason then says why.
	Judged bool `json:"judged"`
	// Status is the judgment's own word: clear, affected, withdrawn, or unjudged.
	Status string `json:"status"`
	// Version is the build toolchain the walk recorded. Empty where the walk
	// recorded none, which is the commonest reason nothing could be judged.
	Version string `json:"version"`
	// Snapshot is the advisory database generation it was judged against.
	Snapshot vulnScanSnapshotJSON `json:"snapshot"`
	// Reason is why nothing was judged; empty on a judgment that was made.
	Reason string `json:"reason"`
	// AdvisoriesJudged is how many toolchain advisories the snapshot listed, so a
	// clear says what it was measured against and not only its conclusion.
	AdvisoriesJudged int `json:"advisories_judged"`
	// Covering and WithdrawnCovering are the advisory ids that cover this
	// toolchain, standing and retracted. Always arrays, never null.
	Covering          []string `json:"covering"`
	WithdrawnCovering []string `json:"withdrawn_covering"`
	// Statement is the sentence the reader is shown, carried verbatim so the
	// document and the screen say the same thing in the same words.
	Statement string `json:"statement"`
	// TinyGo is, on a TinyGo walk only, the TinyGo release in the same shape:
	// never judged, since no advisory source kanonarion reads covers it.
	TinyGo *vulnScanToolchainJSON `json:"tinygo,omitempty"`
}

// vulnScanToolchainAxis states the toolchain judgment for a run: on stderr when
// this run narrates itself, and as the section a document carries.
//
// One derivation feeds both, so the sentence a person reads and the fields a
// machine reads are the same judgment rather than two that could disagree. A
// caller wanting neither keeps the shared reporter, which derives nothing extra.
func vulnScanToolchainAxis(ctx context.Context, ctr *Container, run vuldomain.WalkScanRun, narrate, wantRunFacts bool, stderr io.Writer) (vulnScanToolchainJSON, error) {
	if !wantRunFacts {
		if !narrate {
			return vulnScanToolchainJSON{}, nil
		}
		return vulnScanToolchainJSON{}, reportToolchainAxis(ctx, ctr, run, stderr)
	}
	j := scanRunToolchainJudgment(ctx, ctr, run)
	if narrate {
		if err := writeToolchainJudgment(stderr, j); err != nil {
			return vulnScanToolchainJSON{}, err
		}
	}
	return toolchainSectionOf(j), nil
}

// scanRunToolchainJudgment derives the judgment for a run the same way the
// stderr report does: the run names the walk it judged and the snapshot it was
// judged against, and both are read locally. A walk that cannot be loaded is an
// unjudged toolchain naming that as the reason, never a silent absence.
func scanRunToolchainJudgment(ctx context.Context, ctr *Container, run vuldomain.WalkScanRun) vuldomain.ToolchainJudgment {
	rec, err := ctr.QueryWalks.GetWalk(ctx, run.WalkID)
	if err != nil {
		return vuldomain.ToolchainJudgment{
			Snapshot: run.Snapshot,
			Status:   vuldomain.ToolchainUnjudged,
			Reason:   fmt.Sprintf("the walk it was built by could not be loaded (%v)", err),
		}
	}
	return judgeWalkToolchain(ctx, ctr, rec, storedSnapshotFor(ctx, ctr, run))
}

// toolchainSectionOf projects a judgment onto the machine surface, rendering its
// statement through the same writer the reader sees.
func toolchainSectionOf(j vuldomain.ToolchainJudgment) vulnScanToolchainJSON {
	tinygo := j.TinyGo
	j.TinyGo = nil
	var statement strings.Builder
	if err := writeToolchainJudgment(&statement, j); err != nil {
		// The renderer writes to a buffer that cannot fail; a failure here would
		// still leave the fields below stating the judgment.
		statement.Reset()
	}
	return vulnScanToolchainJSON{
		Judged:            j.Status != vuldomain.ToolchainUnjudged,
		Status:            string(j.Status),
		Version:           j.Version,
		Snapshot:          vulnScanSnapshotOf(j.Snapshot),
		Reason:            j.Reason,
		AdvisoriesJudged:  j.Judged,
		Covering:          toolchainAdvisoryIDs(j.Covering),
		WithdrawnCovering: toolchainAdvisoryIDs(j.WithdrawnCovering),
		Statement:         strings.TrimRight(statement.String(), "\n"),
		TinyGo:            tinygoToolchainSection(tinygo, j.Snapshot),
	}
}

// tinygoToolchainSection is the TinyGo release in the toolchain section's shape,
// nil on any other walk.
func tinygoToolchainSection(t *vuldomain.TinyGoToolchain, snapshot vuldomain.DatabaseSnapshot) *vulnScanToolchainJSON {
	if t == nil {
		return nil
	}
	return &vulnScanToolchainJSON{
		Status:            string(vuldomain.ToolchainUnjudged),
		Version:           t.Version,
		Snapshot:          vulnScanSnapshotOf(snapshot),
		Reason:            vuldomain.TinyGoToolchainReason,
		Covering:          []string{},
		WithdrawnCovering: []string{},
		Statement:         tinygoToolchainLine(*t),
	}
}

// unjudgedToolchainSection is the section for a run that never happened, so the
// document says the toolchain was not judged and why rather than leaving the key
// out and reading as a clear.
func unjudgedToolchainSection(reason string) vulnScanToolchainJSON {
	return toolchainSectionOf(vuldomain.ToolchainJudgment{Status: vuldomain.ToolchainUnjudged, Reason: reason})
}

// toolchainAdvisoryIDs lists the advisory ids, never nil: an empty array says
// none covered it, where null says nothing.
func toolchainAdvisoryIDs(advs []vuldomain.ToolchainAdvisory) []string {
	ids := make([]string, 0, len(advs))
	for _, a := range advs {
		ids = append(ids, a.ID)
	}
	return ids
}

// vulnScanRunDocument is `vuln-scan --json`: the run record and its reachability
// basis, plus the toolchain axis this run judged.
//
// The document below it is embedded, not nested, so every key a consumer reads
// today keeps its place and the change is one added key.
type vulnScanRunDocument struct {
	vulnScanDocument
	Toolchain vulnScanToolchainJSON `json:"toolchain"`
	// Reuse is what a served run rests on; null on a run this invocation
	// measured.
	Reuse *vulnScanReuseJSON `json:"reuse"`
}

// vulnScanReuseJSON is the --json twin of the reuse line: the newer snapshot
// the run was found current against (null when it was judged against the
// newest), and the flag that measures again.
type vulnScanReuseJSON struct {
	CurrentAgainst *reuseAcrossJSON `json:"current_against"`
	Remedy         string           `json:"remedy"`
}

// narrateRun controls whether this run states the things it says about itself
// as a whole — that a stored run was served, and what the toolchain axis says.
// It is false only for `audit`, which narrates the derivation and the toolchain
// axis in statements of its own and would otherwise say each of them twice.
//
// surface names the command the caller reached this through. It is what a served
// run is attributed to in the assurance log, and it is a parameter rather than
// something derived here because the same function is the scan behind three
// different commands, and "who asked" is the only part of a served answer that
// is not already in the store.
func runVulnScan(ctx context.Context, walkID string, force, fresh, enableReachability bool, callGraphWorkers int, binaryModePrePass, jsonOut bool, goBinary, operator, projectDir, policyPath, surface string, noVendor, noProgress, narrateRun bool, stdout, stderr io.Writer) error {
	_, err := runVulnScanReporting(ctx, walkID, force, fresh, enableReachability, callGraphWorkers,
		binaryModePrePass, jsonOut, goBinary, operator, projectDir, policyPath, surface,
		noVendor, noProgress, narrateRun, false, stdout, stderr)
	return err
}

// runVulnScanReporting is the scan, returning what the run states about itself.
//
// wantRunFacts says the caller reads those facts back as data — `inspect` does,
// because they belong in the document it prints and it cannot read them off the
// stderr it forwarded. --json implies it: a document that omits the toolchain
// judgment is the defect this reports.
func runVulnScanReporting(ctx context.Context, walkID string, force, fresh, enableReachability bool, callGraphWorkers int, binaryModePrePass, jsonOut bool, goBinary, operator, projectDir, policyPath, surface string, noVendor, noProgress, narrateRun, wantRunFacts bool, stdout, stderr io.Writer) (vulnScanRunFacts, error) {
	// Asked from two sides, one question: a run that writes a document needs its
	// facts as surely as a caller that asked for them.
	wantRunFacts = wantRunFacts || jsonOut
	logger := buildLogger(logLevel, stderr)

	if goBinary != "" {
		goDir := filepath.Dir(goBinary)
		binDir, err := os.MkdirTemp("", "kanonarion-bin-*")
		if err == nil {
			if lerr := linkGoBinary(binDir, goBinary); lerr != nil {
				_ = os.RemoveAll(binDir)
				return vulnScanRunFacts{}, lerr
			}
			goDir = binDir
			defer func() { _ = os.RemoveAll(binDir) }()
		}

		if err := useGoDir(goDir); err != nil {
			return vulnScanRunFacts{}, err
		}
	}

	callgraphNarration = callgraphNarrationFor(stderr, noProgress, activeConfig.Preferences.Progress)
	ctr, cleanup, err := NewContainer(storeRoot, "", goBinary, false, activeConfig, logger)
	if err != nil {
		return vulnScanRunFacts{}, fmt.Errorf("initialising store: %w", err)
	}
	defer func() {
		if cerr := cleanup(); cerr != nil {
			logger.Warn("vuln-scan: store cleanup failed", "error", cerr)
		}
	}()
	// Generations the scan's writes set aside are statements, so they go to
	// stderr beside the progress, under --json as well.
	ctr.SetAside.to(stderr)

	// Progress preamble goes to stderr so stdout is a clean data channel —
	// under --json, callers pipe stdout straight into jq and a preamble line
	// breaks parsing.
	// Before any fetch: an unusable policy must stop the run here.
	if aerr := applyScanVCSHosts(ctx, ctr.ScanWalk, policyPath, stderr); aerr != nil {
		return vulnScanRunFacts{}, aerr
	}

	// The narration stream, which --no-progress silences. Only the per-module
	// lines and this preamble travel on it: the scan's warnings and its result
	// keep their own writers, so a silenced run still says what went wrong. A
	// walk of any size emits one of these lines per module — 321 on a project
	// scan — and that stream is the reason the flag exists.
	progressOut := progressWriter(stderr, noProgress)

	// The stage itself — refresh, then serve the stored run that already
	// answers unless --force, else measure — is the driver's, so the library's
	// coordinate analysis decides reuse exactly as this command does. Serving
	// and narration stay here.
	rollups := newVulnScanRollups()
	// Counted off the same per-module feed the roll-ups are built from, so the
	// figure covers every record this run wrote rather than the subset that
	// reached a roll-up.
	reach := vulnScanReachability{SourceReadByThisRun: true}
	var served vulnScanRunFacts
	run, reused, err := driver.ScanWalk(ctx, ctr.ScanWalk, driver.WalkScan{
		WalkID:            walkID,
		Force:             force,
		Fresh:             fresh,
		Reachability:      enableReachability,
		CallGraphWorkers:  callGraphWorkers,
		BinaryModePrePass: binaryModePrePass,
		Operator:          operator,
		// The project directory goes with the reuse question: a stored run may
		// be served only while that directory still builds what the walk
		// resolved.
		ProjectDir: projectDir,
		NoVendor:   noVendor,
		Surface:    surface,
		Progress: func(coord coordinate.ModuleCoordinate, record vuldomain.VulnerabilityRecord, current, total int) {
			// Only the line is suppressed; the bucketing below always runs, because
			// the roll-ups it feeds are the result, printed to stdout.
			writeVulnScanProgress(record, coord, current, total, progressOut)
			rollups.add(coord, record)
			reach.Answers += recordReachabilityVerdicts(record)
		},
	}, driver.ScanHooks{
		Refreshed: func(refresh application2.SnapshotRefresh, rerr error) error {
			if _, werr := fmt.Fprintf(stderr, "%s\n", advisoryRefreshLine(refresh, rerr)); werr != nil {
				return fmt.Errorf("writing output: %w", werr)
			}
			return nil
		},
		Serve: func(prior application2.ReusedRun) error {
			var serr error
			served, serr = serveStoredScanRun(ctx, prior, ctr, jsonOut, narrateRun, wantRunFacts, surface, stdout, stderr)
			return serr
		},
		Scanning: func() { _, _ = fmt.Fprintf(progressOut, "Scanning walk %s...\n", walkID) },
	})
	if reused {
		return served, err
	}
	var scanFailed *driver.ScanFailedError
	if errors.As(err, &scanFailed) {
		return vulnScanRunFacts{}, stepError(ctx, "vuln scan", scanFailed.Err)
	}
	if err != nil {
		return vulnScanRunFacts{}, err
	}

	// The toolchain axis goes to stderr, beside the result. It is also the
	// document's, under --json: a judgment stated only to a person leaves the
	// machine reader unable to tell "not judged" from "nothing to report".
	toolchain, terr := vulnScanToolchainAxis(ctx, ctr, run, narrateRun, wantRunFacts, stderr)
	if terr != nil {
		return vulnScanRunFacts{}, terr
	}

	if perr := printFreshScanResult(ctx, ctr.NegativeSearch, run, rollups, reach, toolchain,
		withTinyGoCodeOf(ctx, ctr.QueryWalks, run.WalkID, nativeRollupOver(ctx, ctr.QueryNative, nativeWalkCoords(ctx, ctr.QueryWalks, run.WalkID))), jsonOut, stdout); perr != nil {
		return vulnScanRunFacts{}, perr
	}
	return vulnScanRunFacts{RunID: run.ID, Snapshot: vulnScanSnapshotOf(run.Snapshot), Reused: false,
			Toolchain: toolchain, Reachability: reach, Counts: run.Counts},
		vulnScanCoverageExit(run)
}

// useGoDir puts goDir first on PATH and clears GOROOT, so every child the scan
// starts runs the named go binary.
func useGoDir(goDir string) error {
	currentPath := os.Getenv("PATH")
	newPath := goDir + string(os.PathListSeparator) + currentPath
	if err := os.Setenv("PATH", newPath); err != nil {
		return fmt.Errorf("setting PATH: %w", err)
	}
	if err := os.Unsetenv("GOROOT"); err != nil {
		return fmt.Errorf("unsetting GOROOT: %w", err)
	}
	return nil
}

// advisoryRefreshLine renders what a --fresh refresh established, in one line.
//
// Every outcome is said in its own words, and each says the basis it rests on
// rather than only its conclusion. Two of them are claims that the stored answer
// is still current, and a claim of currency with no stated basis is the thing
// this whole report exists to avoid: "unchanged" is a statement about the
// database's generation, while "unchanged for this walk" is a statement about a
// measured comparison over a named number of modules, and a reader has to be
// able to tell which one they were given.
//
// err is the refresh's own failure; when it is set the refresh value is unused.
func advisoryRefreshLine(r application2.SnapshotRefresh, err error) string {
	if err != nil {
		return fmt.Sprintf("advisory database: refresh failed (%v); the stored database is unchanged and this run is judged against it", err)
	}
	source, version := r.Snapshot.Source(), r.Snapshot.Version()
	// A configured mirror is what was asked, so the line names it beside the
	// database it mirrors.
	via := ""
	if mirror := activeConfig.VulnDB.Mirror(); mirror != "" {
		via = " (mirror " + mirror + ")"
	}
	switch {
	case r.StampErr != nil:
		return fmt.Sprintf("advisory database: %s%s published generation unreadable (%v); downloaded the database, now at %s",
			source, via, r.StampErr, version)
	case r.IndexErr != nil:
		return fmt.Sprintf("advisory database: %s%s advanced %s -> %s, but the advisories could not be compared (%v); downloaded the new database",
			source, via, r.PriorVersion, r.PublishedVersion, r.IndexErr)
	case r.Outcome == application2.RefreshUnchanged:
		return fmt.Sprintf("advisory database: checked %s%s and found it unchanged at %s; nothing was downloaded and the stored snapshot was kept",
			source, via, version)
	case r.Outcome == application2.RefreshIndexUnchanged:
		return fmt.Sprintf(
			"advisory database: %s%s advanced %s -> %s; the advisories listed for all %d modules in this walk are identical between the two, so the run judged against %s remains current for this walk; nothing was downloaded",
			source, via, r.PriorVersion, r.PublishedVersion, r.ModulesCompared, r.PriorVersion)
	case r.PriorVersion == "":
		return fmt.Sprintf("advisory database: no snapshot was stored; downloaded %s@%s%s", source, version, via)
	default:
		return fmt.Sprintf("advisory database: %s%s advanced %s -> %s and the advisories changed for a module in this walk; downloaded the new database",
			source, via, r.PriorVersion, version)
	}
}

// vulnScanRollups buckets per-module scan verdicts into the sections the report
// prints. It is filled identically whether the verdicts came from a scan running
// now or from the records a stored run wrote, so a served report is assembled by
// the same code as a measured one and cannot drift from it.
type vulnScanRollups struct {
	affected     []vulnScanAffected
	withdrawn    []vulnScanAffected
	inconclusive []vulnScanAffected
	failed       []string
	unscannable  *unscannableRollup
}

func newVulnScanRollups() *vulnScanRollups {
	return &vulnScanRollups{unscannable: newUnscannableRollup()}
}

// add buckets one module's record.
//
// Bucketed by axis, not by the collapsed word, so a module can appear in both
// roll-ups. A metadata-only record that matched an advisory is both a finding
// and a coverage gap; routing on the single word put it in the affected list and
// silently left it out of the coverage roll-up, which is where the reader learns
// the match was never checked for reachability.
func (r *vulnScanRollups) add(coord coordinate.ModuleCoordinate, record vuldomain.VulnerabilityRecord) {
	coverage, findings := vuldomain.RecordAxes(record)
	// Three findings values, three destinations. A withdrawn module is not
	// affected and must leave the affected roll-up; it is also not silent and
	// must not thereby leave the report.
	switch findings {
	case vuldomain.FindingsRecordAffected:
		r.affected = append(r.affected, vulnScanAffected{coord: coord.Path() + "@" + coord.Version(), record: record})
	case vuldomain.FindingsRecordWithdrawn:
		r.withdrawn = append(r.withdrawn, vulnScanAffected{coord: coord.Path() + "@" + coord.Version(), record: record})
	case vuldomain.FindingsRecordInconclusive:
		r.inconclusive = append(r.inconclusive, vulnScanAffected{coord: coord.Path() + "@" + coord.Version(), record: record})
	case vuldomain.FindingsRecordClean:
		// No advisory matched: neither findings roll-up names it.
	}
	// Every Unscannable is bucketed, not just the out-of-toolchain one: the same
	// advisory matching ran for all of them, so a record that appeared in no
	// roll-up was being hidden from the reader on the strength of its reason code
	// alone.
	switch coverage {
	case vuldomain.CoverageFailedScan:
		r.failed = append(r.failed, coord.Path()+"@"+coord.Version())
	case vuldomain.CoverageUnscannable:
		r.unscannable.add(record.UnscanReason, coord.Path()+"@"+coord.Version(), record.UnscannableReason)
	case vuldomain.CoverageAnalysed:
		// Analysed: the findings bucket above is the whole answer.
	}
}

// printFreshScanResult prints a scan this process just ran. Its records come
// from the scan, not from the store, so they have not been through the read-time
// call-graph search every stored read passes through; they are searched here so
// the scan states the rung a later read of the same records states. The search
// sets only an unserialised field, so nothing stored changes.
func printFreshScanResult(ctx context.Context, searcher negativeSearcher, run vuldomain.WalkScanRun, rollups *vulnScanRollups, reach vulnScanReachability, toolchain vulnScanToolchainJSON, native *nativeWalkRollup, jsonOut bool, stdout io.Writer) error {
	rollups.searchNegatives(ctx, searcher)
	return printVulnScanResult(run, rollups.affected, rollups.withdrawn, rollups.inconclusive, rollups.failed, rollups.unscannable, reach, toolchain, native, jsonOut, stdout)
}

// searchNegatives puts the affected and withdrawn records through searcher,
// leaving them as they are when there is no searcher to apply.
func (r *vulnScanRollups) searchNegatives(ctx context.Context, searcher negativeSearcher) {
	if searcher == nil {
		return
	}
	for _, bucket := range [][]vulnScanAffected{r.affected, r.withdrawn} {
		for i := range bucket {
			searcher.Search(ctx, &bucket[i].record)
		}
	}
}

// serveStoredScanRun reports a scan run that already exists instead of
// re-deriving it, and states on stderr that it did.
//
// The statement goes to stderr for the same reason the verification-coverage
// aggregate does: stdout is the data channel a --json caller pipes into jq, and
// the provenance of the answer is a report about the run, not part of it. The
// run's own JSON is unchanged and already carries its id, its dates and its
// snapshot, so a machine reader can see the answer's age without a new field.
//
// The roll-ups are rebuilt from the records THAT RUN wrote, so the report is the
// one that run produced rather than a fresh summary over whatever each module's
// latest verdict has since become.
func serveStoredScanRun(ctx context.Context, reused application2.ReusedRun, ctr *Container, jsonOut, announce, wantRunFacts bool, surface string, stdout, stderr io.Writer) (vulnScanRunFacts, error) {
	// Witnessed before the answer is assembled, and never after: a serving that
	// failed to report still happened, and the ledger's whole use here is that
	// "when did we last check" survives a run that measured nothing. A failed
	// append fails the serving rather than handing back an untraced answer.
	run := reused.Run
	if err := ctr.ScanWalk.ServeReusableRun(run, surface); err != nil {
		return vulnScanRunFacts{}, fmt.Errorf("witnessing the served scan run: %w", err)
	}

	// Generations this build cannot reproduce are left out of the report and
	// stated on stderr beside it; an altered row still refuses.
	var aside setAsideRows
	recs, err := ctr.QueryVuln.ListRecordsForRun(ctx, run.ID)
	if err = aside.take(err); err != nil {
		return vulnScanRunFacts{}, fmt.Errorf("reading the reused scan run's records: %w", err)
	}
	aside.write(stderr)

	rollups := newVulnScanRollups()
	for _, rec := range recs {
		rollups.add(rec.Coordinate, rec)
	}

	// How much of this answer is a function of the project's own source, counted
	// from the records the run wrote — the same count the statement and the JSON
	// field both report, taken once.
	reach := vulnScanReachability{Answers: reachabilityVerdicts(recs)}

	if announce {
		if _, werr := fmt.Fprintf(stderr, "%s\n", reusedScanLine(reused, reach.Answers)); werr != nil {
			return vulnScanRunFacts{}, fmt.Errorf("writing output: %w", werr)
		}
	}

	// The toolchain judgment is derived on a served report exactly as on a
	// measured one: it is read from the stored snapshot the run names, so reuse
	// costs it nothing and cannot silently drop it.
	toolchain, terr := vulnScanToolchainAxis(ctx, ctr, run, announce, wantRunFacts, stderr)
	if terr != nil {
		return vulnScanRunFacts{}, terr
	}

	if perr := printVulnScanRun(run, &vulnScanReuseJSON{CurrentAgainst: reuseAcrossOf(reused), Remedy: "--force"}, rollups.affected, rollups.withdrawn, rollups.inconclusive, rollups.failed, rollups.unscannable, reach, toolchain,
		withTinyGoCodeOf(ctx, ctr.QueryWalks, run.WalkID, nativeRollupOver(ctx, ctr.QueryNative, nativeWalkCoords(ctx, ctr.QueryWalks, run.WalkID))), jsonOut, stdout); perr != nil {
		return vulnScanRunFacts{}, perr
	}
	return vulnScanRunFacts{RunID: run.ID, Snapshot: vulnScanSnapshotOf(run.Snapshot), Reused: true,
			Toolchain: toolchain, Reachability: reach, Counts: run.Counts},
		vulnScanCoverageExit(run)
}

// vulnScanCoverageExit maps the run's COVERAGE axis onto the process exit code.
//
// The exit code has to carry the same statement the headline does. A scan that
// left part of the build list unanalysed — including, in the worst case, a scan
// whose target could not be loaded and which therefore measured nothing at all —
// exited 0, which is the one signal an automation caller reads without parsing
// prose, and it said the work completed.
//
// ExitPartial and ExitFailed, not ExitPolicy: this is the "did the work
// complete" question the 0/1/2/3 band answers, not a gate firing on real
// findings. And the gate is on coverage alone. A complete run that found
// vulnerabilities has completed its work and reports them; whether that should
// fail a build is a policy question this command is not the one to answer.
func vulnScanCoverageExit(run vuldomain.WalkScanRun) error {
	unanalysed := run.Counts.Unscannable + run.Counts.Failed
	switch run.CoverageStatus {
	case vuldomain.CoverageFailed:
		return &exitError{code: ExitFailed, msg: fmt.Sprintf(
			"no module in the walk was analysed (%d of %d unanalysed); the scan established nothing",
			unanalysed, run.Counts.Total)}
	case vuldomain.CoveragePartial:
		return &exitError{code: ExitPartial, msg: fmt.Sprintf(
			"%d of %d modules were not analysed; the scan's coverage is incomplete",
			unanalysed, run.Counts.Total)}
	case vuldomain.CoverageComplete:
		return nil
	default:
		// A coverage value this binary does not know is not a statement that the
		// run completed. It degrades to Partial rather than to OK, for the same
		// reason the tally counts an unrecognised per-module coverage as failed.
		return &exitError{code: ExitPartial, msg: fmt.Sprintf(
			"the run reports an unrecognised coverage status %q; its completeness cannot be established",
			run.CoverageStatus)}
	}
}

// reachabilityLocalHint is the intent-aware direction shown for modules that are
// metadata-only because their isolated build resolved a version outside the
// project's build. It points at the command that answers the project-rooted
// reachability question; it directs, it does not run anything.
const reachabilityLocalHint = "for project-rooted reachability, run: kanonarion reachability --local <project-dir>"

// vulnScanStatusLabel returns the human display label for a per-module scan
// line. Every Unscannable reason resolves through the display table rather than
// falling through to the raw status string: the same advisory matching ran for
// all of them, so telling the reader nothing for one module and explaining
// another is a difference in presentation that no difference in analysis backs.
// The stored status and JSON stay Unscannable; only the human label changes.
// Whether the module was analysed is asked of the coverage axis: a metadata-only
// record that matched an advisory summarises as Affected, so gating on the word
// printed a bare "Affected" and told the reader nothing about the module never
// having been analysed. When both axes have something to say the line carries
// both, findings first — the coverage caveat qualifies the finding, it does not
// replace it.
func vulnScanStatusLabel(record vuldomain.VulnerabilityRecord) string {
	coverage, findings := vuldomain.RecordAxes(record)
	if coverage != vuldomain.CoverageUnscannable {
		return string(record.OverallStatus)
	}
	label := unscanLabelFor(record)
	// Both findings words that report a matched advisory keep it in front of the
	// coverage caveat. A withdrawn match under a coverage gap is still something the
	// module was found to carry, and dropping to the bare coverage label would be
	// the same silence that hid an Affected match before it.
	switch findings {
	case vuldomain.FindingsRecordAffected:
		return string(vuldomain.StatusAffected) + " — " + label
	case vuldomain.FindingsRecordWithdrawn:
		return string(vuldomain.StatusWithdrawn) + " — " + label
	case vuldomain.FindingsRecordInconclusive:
		return string(vuldomain.StatusInconclusive) + " — " + label
	case vuldomain.FindingsRecordClean:
		return label
	}
	return label
}

// writeVulnScanProgress writes one per-module progress line (and, for a scan
// fault, its reason) to w, which must be stderr. It is the single place the
// progress callback writes so tests can verify the routing without going
// through NewContainer.
//
// An Unscannable module contributes only its status line here. The explanation,
// the direction, and the scanner's free-text reason are properties of the reason
// code, byte-identical for every module carrying it, so they are printed once in
// the end-of-run roll-up instead of once per module. A scan fault keeps its
// per-module reason: that text is the one genuinely per-module signal in the
// stream, and it was the text being buried by the repeated boilerplate.
func writeVulnScanProgress(record vuldomain.VulnerabilityRecord, coord coordinate.ModuleCoordinate, current, total int, w io.Writer) {
	status := vulnScanStatusLabel(record)
	if record.Reused {
		// A reused record was served from the cache, not freshly scanned; label
		// it so the line does not read as a fresh scan that never happened.
		status += " (reused — same snapshot)"
	}
	_, _ = fmt.Fprintf(w, "  [%d/%d] %s@%s — %s\n", current, total, coord.Path(), coord.Version(), status)
	coverage, _ := vuldomain.RecordAxes(record)
	if coverage == vuldomain.CoverageFailedScan && record.ErrorDetail != "" {
		_, _ = fmt.Fprintf(w, "      reason: %s\n", record.ErrorDetail)
	}
}

// vulnScanAffected holds the display coordinate and record for a module that
// was found to have vulnerabilities during a walk scan.
type vulnScanAffected struct {
	coord  string
	record vuldomain.VulnerabilityRecord
}

// scanCompletionSummary renders both scan axes for the "Scan completed" line,
// printing each only when it says something: coverage names the unanalysed count
// unless it is Complete, findings names the affected count unless it is Clean.
// The two answer different questions, so neither suppresses the other —
// a run that is both Partial and Affected reports both.
func scanCompletionSummary(run vuldomain.WalkScanRun) string {
	unanalysed := run.Counts.Unscannable + run.Counts.Failed
	var coverage string
	switch run.CoverageStatus {
	case vuldomain.CoveragePartial:
		coverage = fmt.Sprintf("Partial coverage (%d of %d unanalysed)", unanalysed, run.Counts.Total)
	case vuldomain.CoverageFailed:
		coverage = fmt.Sprintf("Failed coverage (%d of %d unanalysed)", unanalysed, run.Counts.Total)
	default:
		coverage = "Complete"
	}
	findings := "Clean"
	switch run.FindingsStatus {
	case vuldomain.FindingsAffected:
		findings = fmt.Sprintf("Affected (%d)", run.Counts.Affected)
		if n := run.Counts.Inconclusive; n > 0 {
			findings += fmt.Sprintf(", %d module(s) not established", n)
		}
	case vuldomain.FindingsInconclusive:
		findings = fmt.Sprintf("Inconclusive (%d module(s) not established)", run.Counts.Inconclusive)
	case vuldomain.FindingsClean:
	}
	return coverage + ", " + findings
}

// writeTinyGoNote names, under a judged stdlib finding of a TinyGo build, the
// affected packages TinyGo supplies.
func writeTinyGoNote(w io.Writer, f vuldomain.VulnerabilityFinding) {
	if f.TinyGoNote != "" {
		_, _ = fmt.Fprintf(w, "      under TinyGo: %s\n", f.TinyGoNote)
	}
}

// writeInconclusiveSection lists the modules whose findings were not
// established. Not established is neither a finding nor a clear, so it has its
// own section and its own word on the summary line.
func writeInconclusiveSection(w io.Writer, inconclusive []vulnScanAffected) {
	if len(inconclusive) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "Not established under the TinyGo frame (%d module(s), counted neither as findings nor as clean):\n", len(inconclusive))
	for _, a := range inconclusive {
		_, _ = fmt.Fprintf(w, "  %s\n", a.coord)
		for _, f := range a.record.Findings {
			if f.NotEstablished {
				_, _ = fmt.Fprintf(w, "    %s: %s — %s\n", f.ID, f.TinyGoNote, f.Summary)
			}
		}
	}
}

// printVulnScanResult writes the scan result to stdout. Progress output has
// already been written to stderr by the Progress callback. This function owns
// only the final result channel: JSON under --json, or a findings summary
// followed by the status line in text mode.
//
// Under --json the document is the run record plus reach and the toolchain axis:
// the run's stored shape is unchanged and the keys are added beside it, so a
// consumer that cannot read the stderr statements still learns what the
// reachability verdicts rest on and what the toolchain was judged to be.
func printVulnScanResult(run vuldomain.WalkScanRun, affected, withdrawn, inconclusive []vulnScanAffected, failedCoords []string, unscannable *unscannableRollup, reach vulnScanReachability, toolchain vulnScanToolchainJSON, native *nativeWalkRollup, jsonOut bool, stdout io.Writer) error {
	return printVulnScanRun(run, nil, affected, withdrawn, inconclusive, failedCoords, unscannable, reach, toolchain, native, jsonOut, stdout)
}

// printVulnScanRun is printVulnScanResult for a served run, whose document
// also states what the serving rests on.
func printVulnScanRun(run vuldomain.WalkScanRun, reuse *vulnScanReuseJSON, affected, withdrawn, inconclusive []vulnScanAffected, failedCoords []string, unscannable *unscannableRollup, reach vulnScanReachability, toolchain vulnScanToolchainJSON, native *nativeWalkRollup, jsonOut bool, stdout io.Writer) error {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(vulnScanRunDocument{
			vulnScanDocument: vulnScanDocument{
				WalkScanRun: run, Reachability: reach,
				StartedAt: recordstamp.Format(run.StartedAt), CompletedAt: recordstamp.Format(run.CompletedAt),
				Native: native,
			},
			Toolchain: toolchain,
			Reuse:     reuse,
		}); err != nil {
			return fmt.Errorf("encoding JSON output: %w", err)
		}
		return nil
	}

	// Findings summary — only Affected modules appear on stdout.
	if len(affected) > 0 {
		_, _ = fmt.Fprintf(stdout, "Findings (%d affected):\n", len(affected))
		for _, a := range affected {
			_, _ = fmt.Fprintf(stdout, "  %s\n", a.coord)
			for _, f := range a.record.Findings {
				aliases := ""
				if len(f.Aliases) > 0 {
					aliases = " (" + strings.Join(f.Aliases, ", ") + ")"
				}
				fixedIn := ""
				if f.FixedIn != "" {
					fixedIn = ", fixed in " + f.FixedIn
				}
				reachability := reachabilityLabel(f, " [not reachable in call graph]")
				_, _ = fmt.Fprintf(stdout, "    %s%s%s%s: %s\n", f.ID, aliases, fixedIn, reachability, f.Summary)
				writeTinyGoNote(stdout, f)
			}
		}
	}

	// Its own section, after the findings and outside the affected count. A module
	// whose advisory was retracted has a history the reader needs — it was reported
	// affected until the retraction became readable — and naming it only on the
	// progress line, which scrolls past, is the silence the retraction exists to
	// break. It carries no fix or reachability line: neither applies to an advisory
	// that no longer stands, and printing them would invite acting on them.
	if len(withdrawn) > 0 {
		_, _ = fmt.Fprintf(stdout, "Withdrawn advisories (%d, not counted as findings):\n", len(withdrawn))
		for _, a := range withdrawn {
			_, _ = fmt.Fprintf(stdout, "  %s\n", a.coord)
			for _, f := range a.record.Findings {
				if !f.IsWithdrawn() {
					continue
				}
				_, _ = fmt.Fprintf(stdout, "    %s: retracted upstream %s — %s\n",
					f.ID, f.WithdrawnAt.UTC().Format(time.RFC3339), f.Summary)
			}
		}
	}

	writeInconclusiveSection(stdout, inconclusive)

	_, _ = fmt.Fprintf(stdout, "Scan completed: %s  Run ID: %s\n", scanCompletionSummary(run), run.ID)
	// Listed whenever any module failed, not only on a Partial run. A run is
	// Affected as soon as one module has findings and Failed when every module
	// failed, so gating on Partial dropped the failed list from the summary in
	// exactly the two runs where a scan fault matters most — the same "appears in
	// no roll-up" defect the Unscannable sections below fix.
	if len(failedCoords) > 0 {
		_, _ = fmt.Fprintf(stdout, "Failed modules (%d):\n", len(failedCoords))
		for _, c := range failedCoords {
			_, _ = fmt.Fprintf(stdout, "  %s\n", c)
		}
	}
	// A Partial run is often caused only by out-of-toolchain modules, which are
	// expected, not failures. One section per reason names every Unscannable
	// module, so the counts are readable without scrolling the progress stream
	// and no record is left out of the summary for want of a display mapping.
	// Sections stay separate rather than merged because the direction line
	// belongs to one reason only.
	writeUnscannableRollup(unscannable, stdout)

	// Last, and outside every count above: a native component is not a finding
	// and must never be added to one. What it is, is the part of this binary the
	// scan did not cover — stated here so the findings list above cannot be read
	// as covering it.
	//
	// The coverage line, not the exceptions alone. A scan where no module was
	// examined has no exception to print, and printing nothing said the findings
	// covered the whole build when nothing had looked.
	if nerr := writeNativeCoverageSummary(stdout, native); nerr != nil {
		return nerr
	}

	return nil
}

// writeUnscannableRollup prints one section per Unscannable reason present in
// the run: a heading carrying the count and the reason's explanation, the
// distinct scanner reasons behind it, the coordinates, and the reason's
// direction line where one exists.
//
// This section is where the once-per-reason text lives. The per-module stream
// carries only the varying part — the status label and the progress counter —
// so the explanation, the scanner detail and the direction each appear once per
// run however many modules carry the reason.
func writeUnscannableRollup(rollup *unscannableRollup, w io.Writer) {
	if rollup == nil || rollup.empty() {
		return
	}
	for _, section := range rollup.sections() {
		// A fanned-out project fault is one condition, not one per module. State
		// it once with the count of modules it took down and print no coordinate
		// list: N coordinates under a heading reads as N findings, which is the
		// opposite of what a single operator-side input fault is.
		if section.display.oneFault {
			_, _ = fmt.Fprintf(w, "%s; all %d modules unscannable\n", section.display.heading, len(section.coords))
			for _, d := range section.detailsToPrint() {
				_, _ = fmt.Fprintf(w, "  reason: %s\n", d.text)
			}
			continue
		}
		heading := fmt.Sprintf("%s (%d):", section.display.heading, len(section.coords))
		if section.display.explanation != "" {
			heading += " " + section.display.explanation
		}
		_, _ = fmt.Fprintf(w, "%s\n", heading)
		// The scanner's free text is printed only where the reason has no curated
		// explanation. Where one exists it says the same thing in fewer words, and
		// printing both restores the redundancy this roll-up exists to remove.
		//
		// Detail and direction precede the coordinates. They belong to the heading
		// and are read with it; printing the direction past a hundred coordinates
		// orphans it from the explanation it answers.
		for _, d := range section.detailsToPrint() {
			// The count is given only when this text covers part of the section.
			// Where one text covers every coordinate the heading has already stated
			// the number, and repeating it three words later says nothing new.
			if d.count < len(section.coords) {
				_, _ = fmt.Fprintf(w, "  reason: %s (%s)\n", d.text, pluralModules(d.count))
			} else {
				_, _ = fmt.Fprintf(w, "  reason: %s\n", d.text)
			}
		}
		if section.display.hint != "" {
			_, _ = fmt.Fprintf(w, "  → %s\n", section.display.hint)
		}
		for _, c := range section.coords {
			_, _ = fmt.Fprintf(w, "  %s\n", c)
		}
	}
}

// pluralModules renders a module count for a roll-up detail line. A section
// whose modules split across several scanner messages needs the count on each,
// and "1 modules" in that list reads as a defect in the tool rather than a
// property of the run.
func pluralModules(n int) string {
	if n == 1 {
		return "1 module"
	}
	return fmt.Sprintf("%d modules", n)
}

func runVulnScanByModule(ctx context.Context, f vulnScanFlags, stdout, stderr io.Writer) error {
	// --module scans the walk rooted at a published coordinate: there is no
	// project tree behind it to vendor, and the pre-pass never travelled down
	// this path either. The go.mod scope flags select a different path
	// entirely, and are refused here rather than left for a dispatch change to
	// drop silently.
	refused := binaryPrePassFlag(f.binaryModePrePass)
	if f.noVendor {
		refused = append(refused, inapplicableFlag{
			flag:  "--no-vendor",
			where: "vuln-scan <walk-id> or a go.mod scope scan",
		})
	}
	refused = append(refused, vulnScanGoModScopeFlags(f)...)
	refused = append(refused, testScopeNoScopeFlag(f.excludeTests)...)
	if rerr := refuseInapplicableFlags("vuln-scan --module", refused); rerr != nil {
		return rerr
	}

	logger := buildLogger(logLevel, stderr)

	coord, err := parseCoordinate(f.moduleCoord)
	if err != nil {
		return fmt.Errorf("invalid module coordinate %q: %w", f.moduleCoord, err)
	}

	ctr, cleanup, err := NewContainer(storeRoot, "", f.goBinary, false, activeConfig, logger)
	if err != nil {
		return fmt.Errorf("initialising store: %w", err)
	}
	defer func() {
		if cerr := cleanup(); cerr != nil {
			logger.Warn("vuln-scan: walk store cleanup failed", "error", cerr)
		}
	}()

	// Deliberately NOT platform-filtered, unlike the project-scope entry. A walk
	// rooted at a published coordinate is resolved through the module path, which
	// records no build environment at all — measured on the real store: of 92
	// walks, the 20 with no frame are exactly the module-rooted ones, and both
	// sites that write a BuildEnv sit under the project resolver. Filtering here
	// would refuse every module-rooted walk there is, forever, so the frame is
	// stated rather than required.
	summaries, err := ctr.QueryWalks.ListWalks(ctx, walkports.WalkFilter{
		Target: &coord,
		Limit:  1,
	})
	if err != nil {
		return fmt.Errorf("listing walks for %s: %w", f.moduleCoord, err)
	}
	if len(summaries) == 0 {
		// The filter is Target, so this searched walks ROOTED AT the coordinate, not
		// walks that contain it — and a module is contained by every walk of every
		// project that depends on it. Saying "no walk found" asserted the wider fact
		// from the narrower search, and reads as "this module has never been walked"
		// for a coordinate sitting in a walk that was scanned minutes earlier. The
		// message states what was searched and names the two ways forward.
		return fmt.Errorf("no walk is rooted at %s (searched walks whose target is that coordinate; "+
			"a walk that merely contains it as a dependency is not one). Either walk it as its own target:\n"+
			"  kanonarion walk %s\n"+
			"or scan the walk that already contains it, by ID:\n"+
			"  kanonarion vuln-scan <walk-id>", f.moduleCoord, f.moduleCoord)
	}

	walkID := summaries[0].ID
	// A module-rooted walk carries no frame, so this reads
	// "not-platform-scoped" in practice. It is stated anyway: the reader must be
	// able to tell a frame that does not apply from one that is missing, and a
	// scan of a frameless walk is a real caveat on its reachability answer.
	_, _ = fmt.Fprintf(progressWriter(stderr, f.noProgress), "scanning walk %s rooted at %s (frame %s)\n",
		walkID, f.moduleCoord, summaries[0].BuildFrame())
	logger.Debug("vuln-scan: resolved module to walk", "module", f.moduleCoord, "walk_id", walkID, "build_frame", summaries[0].BuildFrame())
	return runVulnScan(ctx, walkID, f.force, f.fresh, f.enableReachability, f.callGraphWorkers, false, jsonOut, f.goBinary, f.operator, "", f.policyPath, application2.ServeSurfaceVulnScan, false, f.noProgress, true, stdout, stderr)
}

// vulnScanRescanFlags holds every flag the vuln-scan-rescan command registers,
// in one struct rather than a local variable each, so a flag a dispatch path
// never receives is visible per field.
type vulnScanRescanFlags struct {
	enableReachability bool
	goBinary           string
	operator           string
	snapshotSource     string
	snapshotVersion    string
	policyPath         string
	noProgress         bool
}

// newVulnScanRescanCmd returns the vuln-scan-rescan command.
func newVulnScanRescanCmd(stdout, stderr io.Writer) *cobra.Command {
	var f vulnScanRescanFlags

	cmd := &cobra.Command{
		Use: "vuln-scan-rescan <walk-id>",
		Annotations: map[string]string{
			annotationWalkIDArgs:   "0",
			annotationStoreIntent:  StoreIntentCreate,
			annotationNetworkUse:   NetworkAvoidable,
			annotationOfflineFlags: "--snapshot-source,--snapshot-version",
		},
		Aliases: []string{"vuln-scan-regate"}, // deprecated: renamed from regate
		Short:   "Re-scan an existing walk against a fresh vulnerability database snapshot",
		Long: `vuln-scan-rescan re-runs the vulnerability scanner for every module in an existing
walk against a fresh (or explicitly pinned) database snapshot. It always
bypasses the per-module cache so the new snapshot is actually consulted.
Prior scan runs are preserved unchanged; a new WalkScanRun is appended.`,
		Example: `  kanonarion vuln-scan-rescan 01KQDBVW092ER1HNXZ60X27CMD
  kanonarion vuln-scan-rescan 01KQDBVW092ER1HNXZ60X27CMD --reachability`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.CalledAs() == "vuln-scan-regate" {
				_, _ = fmt.Fprintln(stderr, "warning: 'vuln-scan-regate' is deprecated; use 'vuln-scan-rescan' instead")
			}
			return runScanRescan(cmd.Context(), args[0], f, stdout, stderr)
		},
	}

	cmd.Flags().BoolVar(&f.enableReachability, "reachability", false, "enable call-graph reachability analysis")
	cmd.Flags().StringVar(&f.goBinary, "go-binary", "", "path to 'go' binary if not in PATH")
	cmd.Flags().StringVar(&f.operator, "operator", os.Getenv("USER"), "operator identifier (defaults to $USER)")
	cmd.Flags().StringVar(&f.snapshotSource, "snapshot-source", "", "pin to a specific snapshot source (requires --snapshot-version)")
	cmd.Flags().StringVar(&f.snapshotVersion, "snapshot-version", "", "pin to a specific snapshot version (requires --snapshot-source)")
	cmd.Flags().StringVar(&f.policyPath, "policy", "", "path to depth policy YAML (default: search upward for .kanonarion/policy.yaml)")
	registerNoProgressFlag(cmd, &f.noProgress)
	registerCallgraphTimeoutFlag(cmd)

	return cmd
}

// vcsHostScopedRescan is the rescan counterpart of vcsHostScopedScan.
type vcsHostScopedRescan interface {
	WithVCSHosts(fetchdomain.VCSHostAllowlist) *application2.RescanWalkUseCase
}

// applyRescanVCSHosts binds the operator's VCS forge allowlist to a rescan's
// pre-fetch, failing when an enforcing policy cannot be applied.
func applyRescanVCSHosts(ctx context.Context, rescan RescanWalkUseCase, policyPath string, stderr io.Writer) error {
	hosts, err := resolveFetchVCSHosts(ctx, policyPath, stderr)
	if err != nil {
		return err
	}
	if !hosts.IsEnforcing() {
		return nil
	}
	vc, ok := rescan.(vcsHostScopedRescan)
	if !ok {
		return fmt.Errorf(
			"policy sets allowed_vcs_hosts but the rescan cannot apply it: %T does not implement WithVCSHosts", rescan)
	}
	vc.WithVCSHosts(hosts)
	return nil
}

// linkGoBinary links --go-binary into binDir as "go". Without the link the PATH
// lookup falls through to the next go on PATH, and the scan runs under a
// toolchain the operator did not name.
func linkGoBinary(binDir, goBinary string) error {
	if err := os.Symlink(goBinary, filepath.Join(binDir, "go")); err != nil {
		return fmt.Errorf("linking --go-binary %s into %s: %w", goBinary, binDir, err)
	}
	return nil
}

func runScanRescan(ctx context.Context, walkID string, f vulnScanRescanFlags, stdout, stderr io.Writer) error {
	logger := buildLogger(logLevel, stderr)

	if f.goBinary != "" {
		goDir := filepath.Dir(f.goBinary)
		binDir, err := os.MkdirTemp("", "kanonarion-bin-*")
		if err == nil {
			if lerr := linkGoBinary(binDir, f.goBinary); lerr != nil {
				_ = os.RemoveAll(binDir)
				return lerr
			}
			goDir = binDir
			defer func() { _ = os.RemoveAll(binDir) }()
		}

		currentPath := os.Getenv("PATH")
		newPath := goDir + string(os.PathListSeparator) + currentPath
		if err := os.Setenv("PATH", newPath); err != nil {
			return fmt.Errorf("setting PATH: %w", err)
		}
		if err := os.Unsetenv("GOROOT"); err != nil {
			return fmt.Errorf("unsetting GOROOT: %w", err)
		}
	}

	if (f.snapshotSource == "") != (f.snapshotVersion == "") {
		return fmt.Errorf("--snapshot-source and --snapshot-version must be provided together")
	}

	callgraphNarration = callgraphNarrationFor(stderr, f.noProgress, activeConfig.Preferences.Progress)
	ctr, cleanup, err := NewContainer(storeRoot, "", f.goBinary, false, activeConfig, logger)
	if err != nil {
		return fmt.Errorf("initialising store: %w", err)
	}
	defer func() {
		if cerr := cleanup(); cerr != nil {
			logger.Warn("vuln-scan-rescan: store cleanup failed", "error", cerr)
		}
	}()

	// A re-scan is what an operator reaches for when they want a DATED statement,
	// and the date is the only thing it refreshes: the build stays the one the
	// walk recorded. The pre-flight says so before the most expensive run the CLI
	// offers, on the narration channel, so the answer is not read as being about
	// the toolchain standing here now.
	pin := ""
	if f.snapshotSource != "" {
		pin = f.snapshotSource + "@" + f.snapshotVersion
	}
	if berr := writeRescanBuildPreflight(ctx, stderr, ctr.QueryWalks, walkID, pin); berr != nil {
		return berr
	}

	req := application2.RescanRequest{
		WalkID:             walkID,
		EnableReachability: f.enableReachability,
		Operator:           f.operator,
	}

	if f.snapshotSource != "" {
		snap, snapshots, found, err := resolveSnapshotIn(ctx, ctr.QueryScanRuns, f.snapshotSource, f.snapshotVersion)
		if err != nil {
			return err
		}
		if !found {
			return snapshotMiss(snapshots, f.snapshotSource, f.snapshotVersion, jsonOut, stderr)
		}
		req.Snapshot = &snap
	}

	ctr.SetAside.to(stderr)
	return withAdvisoryRemedy(ctx, rescanWith(ctx, ctr.RescanWalk, req, f.policyPath, f.noProgress, stdout, stderr),
		rescanOffline(walkID))
}

// rescanWith drives an already-resolved re-scan and owns the command's output
// contract: the narration and the per-module progress stream go to stderr, the
// result to stdout.
//
// It is split from runScanRescan so that contract can be tested without a store
// or a scanner — the store construction above is the only reason the command was
// otherwise untestable, and the routing is the part that keeps regressing.
func rescanWith(
	ctx context.Context,
	rescan RescanWalkUseCase,
	req application2.RescanRequest,
	policyPath string,
	noProgress bool,
	stdout, stderr io.Writer,
) error {
	// The narration stream. `Re-scanning walk ...` is said while the run is in
	// flight, which makes it narration and not a result: stdout is the data
	// channel, and this is the one scan command that was writing commentary onto
	// it. Run ID and Snapshot below are results and stay where they are.
	progressOut := progressWriter(stderr, noProgress)
	_, _ = fmt.Fprintf(progressOut, "Re-scanning walk %s...\n", req.WalkID)

	// A re-scan forces every module in the walk through the scanner. It is the
	// most expensive run the CLI offers and it said nothing until it finished;
	// the per-module line is the same one `vuln-scan` writes, from the same
	// writer, so the two commands read alike and one flag silences both.
	req.Progress = func(coord coordinate.ModuleCoordinate, record vuldomain.VulnerabilityRecord, current, total int) {
		writeVulnScanProgress(record, coord, current, total, progressOut)
	}

	// A rescan re-runs the same pipeline and may pre-fetch, so it is bound by
	// the same policy as a scan. Omitting it here would restore the divergence
	// one command over.
	if err := applyRescanVCSHosts(ctx, rescan, policyPath, stderr); err != nil {
		return err
	}

	// Through the driver the library's Rescan entry is, so the two cannot ask
	// the re-scan different questions.
	run, err := driver.NewRescanUseCase(rescan).Run(ctx, driver.RescanRequest{
		WalkID:       req.WalkID,
		Snapshot:     req.Snapshot,
		Reachability: req.EnableReachability,
		Operator:     req.Operator,
		Progress:     req.Progress,
	})
	if err != nil {
		// A frame the re-scan cannot reproduce is the one failure here that has a
		// route out, and the route is a different command — so it is named. The
		// remedy is built in this layer because the invocations are a CLI contract:
		// every line the tool prints is pushed through the CLI's own parser by
		// TestReachabilityRemedies_EveryLineIsAcceptedByTheParser.
		var frame *application2.FrameNotReproducibleError
		if errors.As(err, &frame) {
			// ExitConfig, not ExitFailed: nothing was scanned and nothing failed to
			// scan. The precondition for answering the question at all — a machine
			// that can reach the project's tree — was not met, which is the class
			// this code names.
			return &exitError{code: ExitConfig, msg: fmt.Sprintf(
				"vuln-scan-rescan refused: %v. %s", err, remedyRescanProject(frame.ProjectDir))}
		}
		return stepError(ctx, "vuln-scan-rescan", err)
	}

	if jsonOut {
		if err := encodeJSON(stdout, rescanDocumentOf(run)); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "Re-scan completed: %s\n", scanCompletionSummary(run))
		_, _ = fmt.Fprintf(stdout, "Run ID: %s\n", run.ID)
		_, _ = fmt.Fprintf(stdout, "Snapshot: %s\n", snapshotLabel(run.Snapshot))
	}
	// The re-scan reports the same two axes and owes the same exit code. A
	// re-derivation that could not analyse part of the build list has not
	// completed its work either, and a caller branching on the code alone must
	// not read the two runs on different terms.
	return vulnScanCoverageExit(run)
}

// vulnScanRescanDocument is `vuln-scan-rescan --json`: the three lines the text
// run prints, as fields, and the counts the run holds.
//
// This command's text output was already the shape a consumer wants — what the
// run concluded, which run it was, which advisory database it was measured
// against — so the document renders it rather than redesigning it. What it adds
// is the two axes and the counts behind the completion sentence, because a
// consumer must not have to parse "Partial coverage (3 of 12 unanalysed),
// Affected (2)" to learn any of it.
type vulnScanRescanDocument struct {
	RunID string `json:"run_id"`
	// WalkID names what was re-scanned. A re-scan re-evaluates a recorded build
	// against fresh advisories; the walk is that build, and a run id alone does
	// not say which one.
	WalkID string `json:"walk_id"`
	// Completion is the sentence the text prints after "Re-scan completed:",
	// which is both axes in one line. The fields below it are the same two facts
	// as values.
	Completion     string `json:"completion"`
	CoverageStatus string `json:"coverage_status"`
	FindingsStatus string `json:"findings_status"`
	// Unanalysed is the unscannable and failed modules together: the numerator
	// the completion sentence and the exit code are both stated in.
	Unanalysed int `json:"unanalysed"`
	// Snapshot is the advisory database this run measured against, in the two
	// parts the text line joins with an @. Same shape `vuln-scan` publishes.
	Snapshot vulnScanSnapshotJSON     `json:"snapshot"`
	Counts   vuldomain.WalkScanCounts `json:"counts"`
}

// rescanDocumentOf renders a completed re-scan.
func rescanDocumentOf(run vuldomain.WalkScanRun) vulnScanRescanDocument {
	return vulnScanRescanDocument{
		RunID:          run.ID,
		WalkID:         run.WalkID,
		Completion:     scanCompletionSummary(run),
		CoverageStatus: string(run.CoverageStatus),
		FindingsStatus: string(run.FindingsStatus),
		Unanalysed:     run.Counts.Unscannable + run.Counts.Failed,
		Snapshot:       vulnScanSnapshotOf(run.Snapshot),
		Counts:         run.Counts,
	}
}

// resolveSnapshot looks up a stored snapshot by source and version.
func resolveSnapshot(ctx context.Context, uc QueryScanRunsUseCase, source, version string) (vuldomain.DatabaseSnapshot, bool, error) {
	snap, _, found, err := resolveSnapshotIn(ctx, uc, source, version)
	return snap, found, err
}

// resolveSnapshotIn is resolveSnapshot with the corpus it searched, so a pin
// that misses can say how many snapshots it was compared against instead of
// re-reading the list to find out.
func resolveSnapshotIn(ctx context.Context, uc QueryScanRunsUseCase, source, version string,
) (vuldomain.DatabaseSnapshot, []vuldomain.DatabaseSnapshot, bool, error) {
	snapshots, err := uc.ListSnapshots(ctx)
	if err != nil {
		return vuldomain.DatabaseSnapshot{}, nil, false, fmt.Errorf("listing snapshots: %w", err)
	}
	for _, s := range snapshots {
		if s.Source() == source && s.Version() == version {
			return s, snapshots, true, nil
		}
	}
	return vuldomain.DatabaseSnapshot{}, snapshots, false, nil
}
