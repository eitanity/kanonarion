package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
	"code.eitanity.com/kanonarion/internal/versionorder"

	"code.eitanity.com/kanonarion/internal/callgraph/domain"
	"code.eitanity.com/kanonarion/internal/callgraph/ports"

	cgapp "code.eitanity.com/kanonarion/internal/callgraph/application"
)

// listScopedCoordinates lists the coordinates this binary serves, keeping only
// those whose module@version is in scope.
//
// Two filters, and both are about answering from the right records.
//
// The pipeline version is the first. A record produced by superseded extraction
// logic is not served — that is what a pipeline bump means — so a helper that
// reasoned over one would describe an answer the query itself refused to draw
// on. That is not hypothetical: read unfiltered, an empty answer would take its
// soundness axes from a generation the edge query never consulted and report a
// cause that belongs to a record nobody is being served. A coordinate with no
// record at this version is a distinct condition with its own diagnostic; see
// supersededPipelineError.
//
// The build scope is the second. Every verdict helper below reasons over the
// records owning the queried symbol, and a module the store holds at four
// versions contributes four of them. Left unscoped they would read
// completeness, Partial status and dispatch evidence out of versions the build
// does not contain — so a query restricted to one build would still be
// answered, in part, by another. Both filters belong here rather than at the
// call sites so no helper can forget either.
//
// COORDINATES, NOT SUMMARIES. Every helper below reads the module path, the
// version and the pipeline version, and nothing else: which module owns the
// symbol, and was it analysed. That is a question about the ledger's keys. A
// summary answers "what does the served generation say", which for a coordinate
// holding more than one generation means composing them — a blob decode plus a
// full reconstruction of every generation's edge set. On a ledger of tens of
// millions of edges that dominated the cost of every callers, callees and
// implementers query, several times over, before a single edge was read.
func listScopedCoordinates(ctx context.Context, uc QueryCallGraphUseCase, scope coordinate.ModuleSet) ([]ports.CallGraphCoordinate, error) {
	return listCoordinates(ctx, uc, scope, ports.CallGraphFilter{PipelineVersion: cgapp.PipelineVersion})
}

// listStoredCoordinates lists every coordinate in scope whatever pipeline
// version produced it. It answers "what does the store hold for this module",
// which is what a diagnostic needs; nothing may answer a query from what it
// returns.
func listStoredCoordinates(ctx context.Context, uc QueryCallGraphUseCase, scope coordinate.ModuleSet) ([]ports.CallGraphCoordinate, error) {
	return listCoordinates(ctx, uc, scope, ports.CallGraphFilter{})
}

func listCoordinates(ctx context.Context, uc QueryCallGraphUseCase, scope coordinate.ModuleSet, filter ports.CallGraphFilter) ([]ports.CallGraphCoordinate, error) {
	coords, err := uc.ListCallGraphCoordinates(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("listing analysed modules: %w", err)
	}
	if !scope.IsRestricted() {
		return coords, nil
	}
	out := make([]ports.CallGraphCoordinate, 0, len(coords))
	for _, c := range coords {
		if scope.ContainsPathVersion(c.ModulePath, c.ModuleVersion) {
			out = append(out, c)
		}
	}
	return out, nil
}

// coordinatePaths projects the module paths a resolution reads, in listing
// order.
func coordinatePaths(coords []ports.CallGraphCoordinate) []string {
	paths := make([]string, 0, len(coords))
	for _, c := range coords {
		paths = append(paths, c.ModulePath)
	}
	return paths
}

// supersededPipelineError is the diagnostic for a module the store has analysed
// only under superseded extraction logic. It is a false-negative case exactly
// like a module that was never analysed: the query found nothing because there
// is nothing here it is allowed to serve, and every other cause an empty answer
// could name — no callers, references unmeasured, a package that failed to
// typecheck — would send a reader after the wrong thing.
//
// It names the versions the store does hold, because "re-analyse" is only
// actionable against a coordinate, and the store's generations are the only
// place those coordinates are written down.
func supersededPipelineError(symbolID, modulePath string, stored []ports.CallGraphCoordinate) error {
	versions := make([]string, 0, len(stored))
	pipelines := make(map[string]bool)
	seen := make(map[string]bool)
	local := false
	for _, s := range stored {
		if s.ModulePath != modulePath {
			continue
		}
		pipelines[s.PipelineVersion] = true
		if s.ModuleVersion == coordinate.LocalVersion {
			local = true
		}
		if !seen[s.ModuleVersion] {
			seen[s.ModuleVersion] = true
			versions = append(versions, s.ModuleVersion)
		}
	}
	sort.Strings(versions)
	was := make([]string, 0, len(pipelines))
	for p := range pipelines {
		was = append(was, p)
	}
	sort.Strings(was)

	// The remedy is built from a coordinate, not from the path and version as
	// text: which command re-derives a graph is decided by what the coordinate
	// names, and a local one cannot be fetched.
	if len(versions) == 0 {
		// No stored version for this module path: there is no coordinate to name a
		// re-analysis of, and inventing one would print an invocation that resolves
		// to nothing.
		//
		// Still ExitNotFound, and not the invocation-error code, even though this
		// is the one superseded refusal that names no remedy: the record this
		// build serves does not exist, which is what the code reports. Being
		// unable to name what would produce it does not make the caller's
		// invocation wrong.
		return &exitError{code: ExitNotFound, msg: fmt.Sprintf(
			"symbol %q belongs to module %q, whose stored call graphs were produced by "+
				"superseded extraction logic and name no version this build can re-analyse",
			symbolID, modulePath)}
	}
	remedyCoord, cErr := coordinate.NewModuleCoordinate(modulePath, versions[0])
	if local {
		remedyCoord, cErr = coordinate.NewLocalCoordinate(modulePath)
	}
	if cErr != nil {
		return fmt.Errorf("naming the re-analysis of module %q: %w", modulePath, cErr)
	}
	remedy := "  " + frameReanalysis(remedyCoord, "")
	// ExitNotFound, the same code callgraph-show and usage already answer for
	// this condition: the request is well-formed and the named command produces
	// the record it asks for.
	return &exitError{code: ExitNotFound, msg: fmt.Sprintf(
		"symbol %q belongs to module %q, whose every stored call graph was produced by "+
			"superseded extraction logic: this build serves pipeline %s and the store holds "+
			"%s at pipeline %s. A superseded record is not served, so this answer is empty for want "+
			"of a measurement of this module, not because the code holds nothing. Re-analyse it:\n%s",
		symbolID, modulePath, cgapp.PipelineVersion,
		strings.Join(versions, ", "), strings.Join(was, ", "), remedy)}
}

// moduleServedAtThisPipeline reports whether any served record covers
// modulePath. It reads coordinates already filtered to the serving version.
func moduleServedAtThisPipeline(modulePath string, served []ports.CallGraphCoordinate) bool {
	for _, s := range served {
		if s.ModulePath == modulePath {
			return true
		}
	}
	return false
}

// checkSymbolInScope refuses a scoped query whose symbol belongs to a module the
// store has analysed but that the named build does not contain at any of the
// analysed versions.
//
// Without it that query returns an empty result and a RESOLVED-ABSENT verdict:
// the answer to "nothing calls this in your build" and the answer to "this isn't
// in your build at all" would be the same output. The second is not a
// measurement of reachability, and reporting it as one is exactly the false
// confidence the scope filter exists to remove.
func checkSymbolInScope(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, sc buildScope) error {
	if !sc.modules.IsRestricted() {
		return nil
	}
	all, err := uc.ListCallGraphCoordinates(ctx, ports.CallGraphFilter{})
	if err != nil {
		return fmt.Errorf("listing analysed modules: %w", err)
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(all))
	if !ok {
		// The module was never analysed at any version; that is a different
		// diagnostic, raised by classifyEmptyEdgeResult with its own guidance.
		return nil
	}

	analysed := make(map[string]bool)
	for _, s := range all {
		if s.ModulePath == modulePath {
			analysed[s.ModuleVersion] = true
			if sc.modules.ContainsPathVersion(s.ModulePath, s.ModuleVersion) {
				return nil
			}
		}
	}

	versions := make([]string, 0, len(analysed))
	for v := range analysed {
		versions = append(versions, v)
	}
	// Newest first, semantically: a text sort puts v1.10.0 below v1.9.0 and then
	// names it as the version to use.
	sort.Slice(versions, func(i, j int) bool {
		return versionorder.CompareModuleVersions(versions[i], versions[j]) > 0
	})

	inBuild := sc.modules.VersionsOf(modulePath)
	switch {
	case len(inBuild) == 0:
		// The refusal names `usage` because the divergence between the two
		// commands is deliberate and must not be silent. This is a symbol query
		// scoped to a walk, and a module the walk does not contain is outside
		// what it may answer over; `usage` asks what the project's own code does
		// with a module across every stored version, which is the same data and a
		// question a migration has to be able to ask about a module it has not
		// adopted yet.
		return fmt.Errorf(
			"symbol %q belongs to module %q, which %s does not contain; "+
				"analysed versions in the store are %s. Drop the scope flag to query "+
				"across every stored version, or ask what this project's own code uses "+
				"from the module, which is answered across stored versions:\n"+
				"  kanonarion usage %s@%s",
			symbolID, modulePath, sc.source, strings.Join(versions, ", "),
			modulePath, versions[0])
	default:
		// ExitNotFound: the build names a version, nothing has analysed it, and
		// the printed command produces exactly that record. Nothing about the
		// invocation is wrong.
		return &exitError{code: ExitNotFound, msg: fmt.Sprintf(
			"symbol %q belongs to module %q, which %s resolves to %s — a version that "+
				"has not been analysed; analysed versions are %s. Analyse the version "+
				"the build uses:\n  %s",
			symbolID, modulePath, sc.source, strings.Join(inBuild, ", "),
			strings.Join(versions, ", "), buildVersionRemedy(modulePath, inBuild[0]))}
	}
}

// buildVersionRemedy re-derives the call graph of the version a build resolves,
// through the shared builder. A pair the coordinate parser refuses is still
// named as given, fetch first, rather than dropped.
func buildVersionRemedy(modulePath, version string) string {
	coord, err := coordinate.NewModuleCoordinate(modulePath, version)
	if err != nil {
		at := modulePath + "@" + version
		return "kanonarion fetch " + at + " && kanonarion callgraph " + at + targetFlagHint()
	}
	return frameReanalysis(coord, "")
}

// classifyEmptyEdgeResult turns an empty callers/callees result into either
// nil (the symbol is a node in an analysed module — genuinely zero edges) or a
// directing error (so printing "[]" would be a false negative — /
// ). There are two distinct false-negative cases, both intent-aware per
// the consumer/author model in
// - the symbol's module was never analysed; or
// - the module was analysed but the symbol is not a node in its graph
// (a typo, or unexported/unreachable code).
func classifyEmptyEdgeResult(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, sc buildScope) error {
	// The module is resolved against everything the store holds, not only what
	// is served: a module analysed solely under superseded logic still owns its
	// symbol, and reporting it as never analysed would name the wrong remedy.
	stored, err := listStoredCoordinates(ctx, uc, sc.modules)
	if err != nil {
		return err
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(stored))
	if !ok {
		if miss := stdlibFrameMiss(ctx, uc, symbolID, stored); miss != nil {
			return miss
		}
		return unresolvedSymbolError(symbolID) // module never analysed
	}

	coords, err := listScopedCoordinates(ctx, uc, sc.modules)
	if err != nil {
		return err
	}
	if !moduleServedAtThisPipeline(modulePath, coords) {
		return supersededPipelineError(symbolID, modulePath, stored)
	}
	// The module was analysed. Zero edges is only a genuine answer if the
	// symbol is actually a vertex in the graph; otherwise "no callers/callees"
	// is an absence-as-answer for a symbol the store has never seen.
	known, served, err := symbolIsKnownNode(ctx, uc, symbolID, modulePath, coords, sc.toolchain)
	if err != nil {
		return err
	}
	if known {
		return nil // analysed, genuinely zero edges
	}
	versions := cgapp.AnalysedVersions(modulePath, coords)
	// A module analysed only under other frames was never searched for the
	// symbol, so the typo diagnostic below would misstate what ran.
	if !served {
		if miss := moduleFrameMiss(ctx, uc, modulePath, versions); miss != nil {
			return miss
		}
	}
	if len(versions) == 0 {
		// moduleServedAtThisPipeline reported the module served, so there is a
		// version; with none there is no coordinate to name, and the
		// never-analysed refusal is the one that stays runnable.
		return unresolvedSymbolError(symbolID)
	}
	return errors.New(unknownNodeMessage(symbolID, modulePath, versions))
}

// partialRoot is how a Partial call graph bears on a query rooted at one symbol.
//
// It is a struct rather than a tuple because the dropped-package case needs the
// coordinate as well as the package name: which command re-derives that graph is
// decided by the coordinate, and a caller handed only the package name would
// have to guess.
type partialRoot struct {
	// failedPkg is the failed-typecheck package the queried symbol itself belongs
	// to, empty when its own package typechecked. When set, every edge with an
	// end in that package was dropped, so the answer is unmeasured about the
	// symbol's own side of the graph.
	failedPkg string
	// coord is the record that dropped failedPkg — the module whose analysis
	// failed, which is not always one the reader owns.
	coord coordinate.ModuleCoordinate
	// isPartial reports whether the owning module's graph is Partial at all:
	// edges may be missing elsewhere in the module even when the symbol's own
	// package typechecked.
	isPartial bool
	// failedPkgs is the union of the owning module's failed packages, for
	// messaging.
	failedPkgs []string
	// limitDetail is the detail of a Partial record whose packages the analysing
	// binary could not read, so the notice says why they are missing.
	limitDetail string
	// cause is what the record says limited it: the module's own sources, or the
	// environment the analysis ran in. It decides which remedy is printed, and a
	// remedy chosen without it sends the reader after the wrong fault.
	cause domain.FailureCause
	// detail is the record's own account. The cause axis cannot separate a
	// package that does not compile from a checksum the tree does not carry, and
	// those two need opposite remedies.
	detail string
	// analysisRoot is the working tree the record was analysed in, empty when it
	// does not say. It is carried so the remedy names that directory rather than
	// leaving the reader an invocation they cannot run.
	analysisRoot string
	// frame is the record's build frame, so a TinyGo record's re-run keeps --tinygo.
	frame domain.BuildFrame
}

// rootPartialStatus loads the call graph record(s) owning symbolID and reports
// how a Partial graph affects a query rooted at that symbol.
//
// A module with no analysed record (symbol's module never analysed) yields the
// zero value; that case is classified separately by classifyEmptyEdgeResult.
func rootPartialStatus(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, sc buildScope) (partialRoot, error) {
	var out partialRoot
	coords, err := listScopedCoordinates(ctx, uc, sc.modules)
	if err != nil {
		return partialRoot{}, err
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(coords))
	if !ok {
		return partialRoot{}, nil
	}

	failedSet := make(map[string]bool)
	for _, s := range coords {
		if s.ModulePath != modulePath {
			continue
		}
		// The failed packages are inside the record, so a Partial coordinate has to
		// be read. A coordinate no generation of which is Partial cannot serve a
		// Partial record, whichever generation composition picks, so the record is
		// not read at all — which is the difference between a query that decodes one
		// module's graph and one that decodes nothing.
		if !s.AnyPartial {
			continue
		}
		coord, cErr := coordinate.NewModuleCoordinate(s.ModulePath, s.ModuleVersion)
		if cErr != nil {
			return partialRoot{}, fmt.Errorf("call graph record %s@%s names no module: %w", s.ModulePath, s.ModuleVersion, cErr)
		}
		rec, found, gerr := uc.GetCallGraphRecordFrom(ctx, coord, s.PipelineVersion, domain.ComposeRequest{ToolchainPreference: sc.toolchain})
		if gerr != nil {
			return partialRoot{}, fmt.Errorf("loading call graph for %s: %w", coord, gerr)
		}
		if !found || rec.OverallStatus != domain.CallGraphStatusPartial {
			continue
		}
		notePartialRecord(&out, failedSet, rec, coord, symbolID)
	}
	if len(failedSet) > 0 {
		out.failedPkgs = make([]string, 0, len(failedSet))
		for p := range failedSet {
			out.failedPkgs = append(out.failedPkgs, p)
		}
		sort.Strings(out.failedPkgs)
	}
	return out, nil
}

// notePartialRecord records what a Partial record says about the root: its
// failed packages, an analyser limit, and the package the symbol is in.
func notePartialRecord(out *partialRoot, failedSet map[string]bool, rec domain.CallGraphRecord, coord coordinate.ModuleCoordinate, symbolID string) {
	// A record Partial only for the lowering gap dropped no package; the answer
	// line states that gap instead (loweringGapsOfRead).
	if _, gap := domain.ReadTinyGoLoweringGap(rec.FailureDetail); gap && len(rec.FailedPackages) == 0 {
		return
	}
	out.isPartial = true
	for _, p := range rec.FailedPackages {
		failedSet[p] = true
	}
	if _, lim := gotoolchain.ReadAnalyserLimit(rec.FailureDetail); lim && out.limitDetail == "" {
		out.limitDetail = rec.FailureDetail
	}
	if fp, hit := domain.SymbolFailedPackage(symbolID, rec.FailedPackages); hit && out.failedPkg == "" {
		out.failedPkg = fp
		out.coord = coord
		out.cause = rec.FailureCause
		out.detail = rec.FailureDetail
		out.analysisRoot = rec.AnalysisRoot
		out.frame = rec.Frame
	}
}

// rootCompletenessCaveat returns a phase-appropriate caveat when the module
// owning symbolID was analysed below full fidelity (not BUILT_WITH_BODIES), or
// "" when it was built with bodies (or is not resolvable / not stored). It is
// the completeness sibling of rootPartialStatus: the Partial notice covers a
// package that failed to typecheck, this covers a module built type-only /
// metadata-only, where dispatch edges are simply absent. The query commands run
// in the coding phase, so a below-full module is an instruction to rebuild.
func rootCompletenessCaveat(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, phase domain.AnalysisPhase, scope coordinate.ModuleSet) (string, error) {
	coords, err := listScopedCoordinates(ctx, uc, scope)
	if err != nil {
		return "", err
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(coords))
	if !ok {
		return "", nil
	}
	for _, c := range coords {
		if c.ModulePath != modulePath {
			continue
		}
		// A coordinate every generation of which was built with bodies (or recorded
		// no level) cannot serve a below-full record, so it warrants no caveat and
		// nothing is decoded to establish that. Only when some generation IS
		// below-full does the level of the SERVED one have to be read, and that is
		// what the record is loaded for.
		if !c.AnyBelowFull {
			continue
		}
		coord, cErr := coordinate.NewModuleCoordinate(c.ModulePath, c.ModuleVersion)
		if cErr != nil {
			return "", fmt.Errorf("call graph record %s@%s names no module: %w", c.ModulePath, c.ModuleVersion, cErr)
		}
		rec, found, gErr := uc.GetCallGraphRecordFrom(ctx, coord, c.PipelineVersion, domain.ComposeRequest{})
		// A module whose generations are in conflict states no level anyone can
		// read, and it is not this notice's business to refuse the query over it:
		// the edge query itself refuses a conflicted module with
		// ErrCallGraphConflict. Silent here, loud there, exactly as before.
		if errors.Is(gErr, ports.ErrCallGraphConflict) {
			continue
		}
		if gErr != nil {
			return "", fmt.Errorf("loading call graph for %s: %w", coord, gErr)
		}
		// Only a definite below-full level warrants a caveat. Unknown (a legacy
		// record, or one from a path that recorded no level) and BuiltWithBodies
		// both stay silent — we never invent a caveat we cannot substantiate.
		if !found || rec.Completeness == domain.CompletenessUnknown || rec.Completeness.IsBuiltWithBodies() {
			continue
		}
		if caveat := domain.CompletenessCaveatFor(rec.Completeness, phase, rec.FailureDetail); caveat != "" {
			return caveat, nil
		}
	}
	return "", nil
}

// negativeCallAnswer classifies an empty callers/callees answer for symbolID
// into RESOLVED-ABSENT or UNRESOLVED, per the dispatch/edge-level soundness gate
// (see domain.ClassifyNegativeAnswer). It loads the owning module's record(s) to
// read the queried node's leaf facts, the module's completeness level, and — for
// a callers query (scanDispatch) — the module edges scanned for unresolved
// interface invoke sites that dispatch on the queried method's name.
//
// It is only meaningful once classifyEmptyEdgeResult has confirmed the symbol is
// a known node in an analysed module; a symbol whose module was never analysed is
// reported as an error there, not downgraded here. The one exception is
// droppedPkg: a symbol whose own package failed to typecheck is not a node in any
// graph, so classifyEmptyEdgeResult is deliberately skipped for it and the
// dropped package carried here is what keeps the verdict off ABSENT.
func negativeCallAnswer(ctx context.Context, symbolID string, scanDispatch bool, uc QueryCallGraphUseCase, sc buildScope, opts ports.EdgeQueryOptions, droppedPkg, droppedDetail string) (domain.Answer, error) {
	coords, err := listScopedCoordinates(ctx, uc, sc.modules)
	if err != nil {
		return domain.Answer{}, err
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(coords))
	if !ok {
		// Unreachable in practice (the caller resolves the module first); a
		// module we cannot resolve carries no dispatch signal, so it is absent.
		return domain.Answer{Outcome: domain.AnswerResolvedAbsent}, nil
	}

	owning := make([]ports.CallGraphCoordinate, 0, len(coords))
	for _, s := range coords {
		if s.ModulePath == modulePath {
			owning = append(owning, s)
		}
	}
	sort.Slice(owning, func(i, j int) bool { return owning[i].ModuleVersion < owning[j].ModuleVersion })

	in := domain.NegativeAnswerInputs{
		MethodName:             domain.SymbolMethodName(symbolID),
		NodesByID:              map[string]domain.CallNode{},
		ScanDispatch:           scanDispatch,
		DroppedEdgePackage:     droppedPkg,
		DroppedEdgeDetail:      droppedDetail,
		TestsExcludedByRequest: opts.ExcludeTests,
		// Start from Analysed and weaken on the first record that says otherwise:
		// a symbol answered from several analysed versions is only as measured as
		// the least-measured of them.
		TestScope: domain.TestScopeAnalysed,
		// Same rule for the reference axis: a graph extracted before function
		// values were recorded says nothing about registrations, and one record
		// that did not look is enough to make the answer unproven.
		ReferenceScope: domain.ReferenceScopeAnalysed,
	}
	belowFull := domain.CompletenessUnknown
	for _, s := range owning {
		coord, cErr := coordinate.NewModuleCoordinate(s.ModulePath, s.ModuleVersion)
		if cErr != nil {
			return domain.Answer{}, fmt.Errorf("call graph record %s@%s names no module: %w", s.ModulePath, s.ModuleVersion, cErr)
		}
		rec, found, gerr := uc.GetCallGraphRecordFrom(ctx, coord, s.PipelineVersion, domain.ComposeRequest{ToolchainPreference: sc.toolchain})
		if gerr != nil {
			return domain.Answer{}, fmt.Errorf("loading call graph for %s: %w", coord, gerr)
		}
		if !found {
			continue
		}
		mergeNegativeInputs(&in, &belowFull, rec, symbolID)
	}
	// When the symbol is not itself a node (e.g. its package was built type-only
	// so it produced no SSA node), fall back to the least-complete level seen so a
	// below-full module still downgrades the verdict.
	if !in.Found {
		in.ModuleLevel = belowFull
	}
	// No record was consulted at all: nothing has claimed the test axis was
	// measured, so it has not been.
	if len(owning) == 0 {
		in.TestScope = domain.TestScopeUnknown
		in.ReferenceScope = domain.ReferenceScopeUnknown
	}

	return domain.ClassifyNegativeAnswer(in), nil
}

// mergeNegativeInputs folds one record into the inputs of a negative answer:
// its edges and nodes, and the weakest completeness and scopes seen.
func mergeNegativeInputs(in *domain.NegativeAnswerInputs, belowFull *domain.CompletenessLevel, rec domain.CallGraphRecord, symbolID string) {
	in.Edges = append(in.Edges, rec.Edges...)
	for i := range rec.Nodes {
		n := rec.Nodes[i]
		in.NodesByID[n.ID] = n
		if n.ID == symbolID {
			in.QueriedNode = n
			in.Found = true
			in.ModuleLevel = rec.Completeness
		}
	}
	if *belowFull == domain.CompletenessUnknown &&
		rec.Completeness != domain.CompletenessUnknown && !rec.Completeness.IsBuiltWithBodies() {
		*belowFull = rec.Completeness
	}
	if !rec.TestScope.IsMeasured() && in.TestScope.IsMeasured() {
		in.TestScope = rec.TestScope
		in.TestScopeDetail = rec.TestScopeDetail
	}
	if !rec.ReferenceScope.IsMeasured() {
		in.ReferenceScope = rec.ReferenceScope
	}
}

// callAnswer is an edge query's three-valued answer as both surfaces state it:
// the token, and the sentence the text line carries after the dash. One value
// feeds the text line and the --transitive --json fields, so they cannot disagree.
type callAnswer struct {
	outcome domain.AnswerOutcome
	reason  string
	// shown is false for a present answer with nothing to qualify it: the text
	// path prints no line for it, and the JSON fields still state it.
	shown bool
}

// write prints the answer line, in text mode, when the answer is shown.
func (a callAnswer) write(stdout io.Writer) error {
	if !a.shown {
		return nil
	}
	if _, err := fmt.Fprintf(stdout, "answer: %s — %s\n", a.outcome, a.reason); err != nil {
		return fmt.Errorf("writing answer: %w", err)
	}
	return nil
}

// negativeAnswerLine is the three-valued verdict for an empty callers/callees
// answer: a confident RESOLVED-ABSENT, or an UNRESOLVED verdict with the
// soundness sinks named so a reviewer can act on them. kind is "callers",
// "callees", or the transitive variants.
func negativeAnswerLine(kind, symbolID string, v domain.Answer, opts ports.EdgeQueryOptions) callAnswer {
	// A scope the caller chose is stated on the verdict line, not folded into
	// the outcome: --exclude-tests narrows what "none" covers, and a reader who
	// cannot see that narrowing will read the answer as wider than it is.
	scope := ""
	if opts.ExcludeTests {
		scope = " (production only; --" + testScopeFlagName + " was given)"
	}
	if v.Outcome == domain.AnswerUnresolved {
		return callAnswer{outcome: domain.AnswerUnresolved, shown: true, reason: fmt.Sprintf(
			"%s of %s cannot be confirmed absent%s: %s", kind, symbolID, scope, v.Reason())}
	}
	return callAnswer{outcome: domain.AnswerResolvedAbsent, shown: true, reason: fmt.Sprintf(
		"no %s of %s across a fully-built path%s", kind, symbolID, scope)}
}

// writeCallAnswer prints negativeAnswerLine, in text mode.
func writeCallAnswer(stdout io.Writer, kind, symbolID string, v domain.Answer, opts ports.EdgeQueryOptions) error {
	return negativeAnswerLine(kind, symbolID, v, opts).write(stdout)
}

// droppedEdgesNotice states that the queried symbol's own package failed to
// typecheck, so every edge with an end inside it was dropped.
//
// It is a notice and not a refusal. The refusal it replaces treated the gap as a
// property of the SYMBOL and returned exit 20, which suppressed answers the store
// held: a callee's package dropping its edges says nothing about the edges INTO
// it recorded in a consumer's own, complete graph, and interface-diff --used-by
// was answering that same question off those edges while this path refused it.
// One binary cannot hold two opinions about whether a question is answerable, so
// this path now answers and states what its answer does not cover.
//
// kind is "callers", "callees", or the transitive variants.
func droppedEdgesNotice(ctx context.Context, kind, symbolID string, pr partialRoot) string {
	why := "did not typecheck when " + pr.coord.String() + " was analysed"
	if l, ok := gotoolchain.ReadAnalyserLimit(pr.detail); ok {
		why = "was not analysed: the kanonarion that analysed " + pr.coord.String() + " was built with " +
			l.Built + " and the code requires " + l.Required
	}
	if g, ok := domain.ReadCgoTranslationGap(pr.detail); ok && g.DroppedBy(pr.failedPkg) {
		why = "was not analysed: kanonarion's cgo translation does not cover what it uses"
	}
	if a, ok := domain.ReadTinyGoLibcAbsence(pr.detail); ok && a.DroppedBy(pr.failedPkg) {
		why = a.DroppedReason()
	}
	line := fmt.Sprintf(
		"notice: unmeasured on one side — package %q %s, so edges "+
			"with an end inside it were dropped; the %s of %s listed below are what the store does hold "+
			"(chiefly edges recorded in other modules' graphs), and an edge inside %s that is not listed "+
			"is unmeasured rather than known to be absent",
		pr.failedPkg, why, kind, symbolID, pr.failedPkg)
	// Which remedy, and whether it needs --force, are decided by the record's own
	// stated cause rather than here: a published dependency's build failure is not
	// the reader's to fix, and a gap this host's cold module cache opened is not a
	// compile error to go looking for. Naming a command that cannot run and naming
	// one that re-serves the record complained about are the same defect.
	return line + ".\n" + incompleteGraphRemedy(ctx, pr.coord, pr.cause, pr.detail, pr.analysisRoot, pr.frame)
}

// writeDroppedEdgesNotice prints droppedEdgesNotice, in text mode only.
func writeDroppedEdgesNotice(ctx context.Context, stdout io.Writer, kind, symbolID string, pr partialRoot) error {
	if _, err := fmt.Fprintln(stdout, droppedEdgesNotice(ctx, kind, symbolID, pr)); err != nil {
		return fmt.Errorf("writing dropped-edges notice: %w", err)
	}
	return nil
}

// writePartialNotice prints, in text mode only, a caveat that the result was
// computed over a Partial call graph so absences may be under-reported. It is
// emitted for every callers/callees/reachability answer over a Partial graph
// whose root package itself typechecked (the root-in-failed-package case is a
// hard error, not a caveat). Never emitted for an Extracted graph.
func writePartialNotice(stdout io.Writer, kind, symbolID string, pr partialRoot) error {
	pkgs := "some packages"
	if len(pr.failedPkgs) > 0 {
		pkgs = strings.Join(pr.failedPkgs, ", ")
	}
	if _, err := fmt.Fprintf(stdout,
		"notice: call graph is Partial — %s %s; %s of %s may be incomplete (edges in the failed package(s) were dropped)\n",
		pkgs, domain.DroppedPackageReason(pr.limitDetail), kind, symbolID); err != nil {
		return fmt.Errorf("writing partial notice: %w", err)
	}
	return nil
}

// writeCompletenessNotice prints, in text mode, the coding-phase caveat for a
// queried module analysed below full fidelity, or nothing when it was built with
// bodies. It rides alongside any Partial notice: the two describe different
// gaps (a failed package vs a module built type-/metadata-only).
func writeCompletenessNotice(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, stdout io.Writer, scope coordinate.ModuleSet) error {
	caveat, err := rootCompletenessCaveat(ctx, symbolID, uc, domain.PhaseCoding, scope)
	if err != nil {
		return err
	}
	if caveat == "" {
		return nil
	}
	if _, werr := fmt.Fprintf(stdout, "notice: %s\n", caveat); werr != nil {
		return fmt.Errorf("writing completeness notice: %w", werr)
	}
	return nil
}

// worktreeRouter is the optional read that says which working tree answered.
//
// It is asserted at the call site rather than added to QueryCallGraphUseCase so
// that a caller wired to a use case that cannot answer it prints no notice,
// which is the honest outcome: nothing is known about which tree served, so
// nothing is claimed.
type worktreeRouter interface {
	WorktreeRouting(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) (ports.WorktreeRouting, bool, error)
}

// writeWorktreeNotice states, in text mode, which working tree answered a query
// about a local coordinate — but only when the ledger holds more than one.
//
// The condition is the whole design. A routing decision the reader cannot see is
// the defect this exists to close, and replacing a silent wrong tree with a
// silent right one would not close it; but a reader with a single checkout has
// no decision to see, and a line on every answer would be noise on every answer.
//
// The miss is stated as loudly as the hit. A caller standing in a tree the
// ledger has no generation of gets an answer from another tree — which is what
// they got before any of this existed — and being told so is the difference
// between a stale answer and a stale answer they can act on.
func writeWorktreeNotice(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, stdout io.Writer, scope coordinate.ModuleSet) error {
	coord, ok, err := localCoordinateOwning(ctx, symbolID, uc, scope)
	if err != nil || !ok {
		return err
	}
	return writeWorktreeNoticeFor(ctx, coord, uc, stdout)
}

// writeWorktreeNoticeFor is the same disclosure for a caller that already knows
// which coordinate answered, rather than one holding a symbol to resolve it
// from. A command whose whole answer is about one project must say which
// checkout of it replied, for the reason above: the choice is invisible and it
// changes the answer.
func writeWorktreeNoticeFor(ctx context.Context, coord coordinate.ModuleCoordinate, uc QueryCallGraphUseCase, stdout io.Writer) error {
	router, ok := uc.(worktreeRouter)
	if !ok {
		return nil
	}
	r, found, err := router.WorktreeRouting(ctx, coord, cgapp.PipelineVersion)
	if err != nil {
		return fmt.Errorf("resolving which working tree answers for %s: %w", coord, err)
	}
	if !found || !r.WorthReporting() {
		return nil
	}
	if _, werr := fmt.Fprintf(stdout, "notice: %s\n", worktreeNoticeText(coord, r)); werr != nil {
		return fmt.Errorf("writing worktree notice: %w", werr)
	}
	return nil
}

// worktreeNoticeText renders the routing decision for one coordinate.
func worktreeNoticeText(coord coordinate.ModuleCoordinate, r ports.WorktreeRouting) string {
	// Three things a served generation can be, and the middle one used to be told
	// as the last one. A zip analysis states no root because it was never read off
	// a tree; a pre-location worktree generation states none because the field did
	// not exist yet. Reporting the first as the second produced a notice that
	// counted one located tree and no unlocated generations in the same breath as
	// claiming the answer came from a generation that recorded no working tree.
	served := "an earlier generation that recorded no working tree"
	switch {
	case r.ServedRoot != "":
		served = "the working tree at " + r.ServedRoot
	case r.ServedSource == domain.AnalysisSourceModuleZip:
		served = "an analysis of the published module zip, which reads no working tree"
	}
	predating := fmt.Sprintf("%d %s written before the analysed tree was recorded",
		r.UnlocatedGenerations, pluralise(r.UnlocatedGenerations, "generation", "generations"))
	var held string
	switch {
	case r.LocatedTrees == 0:
		held = fmt.Sprintf("the ledger names no working tree for %s at all — only %s", coord, predating)
	case r.UnlocatedGenerations == 0:
		held = fmt.Sprintf("the ledger holds %d working %s for %s",
			r.LocatedTrees, pluralise(r.LocatedTrees, "tree", "trees"), coord)
	default:
		held = fmt.Sprintf("the ledger holds %d working %s for %s, plus %s",
			r.LocatedTrees, pluralise(r.LocatedTrees, "tree", "trees"), coord, predating)
	}
	// The tree digest is stated only by a generation that has one. Printing
	// "(tree )" after a zip analysis names an empty value as though it were the
	// answer's identity.
	tree := ""
	if r.ServedDigest != "" {
		tree = fmt.Sprintf(" (tree %s)", r.ServedDigest)
	}
	switch {
	case r.Matched:
		return fmt.Sprintf("answered from the working tree you are in, %s%s; %s",
			r.ServedRoot, tree, held)
	case r.CallerRoot != "":
		return fmt.Sprintf("NOT answered from the working tree you are in: %s has no analysed generation, "+
			"so the answer comes from %s%s; %s. Analyse this tree to be answered from it:\n"+
			"  kanonarion local %s",
			r.CallerRoot, served, tree, held, r.CallerRoot)
	default:
		return fmt.Sprintf("answered from %s%s; %s, and you are not standing in any of them",
			served, tree, held)
	}
}

// pluralise picks the singular or plural form for n.
func pluralise(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// localCoordinateOwning resolves the symbol to the local coordinate of the
// module that declares it, when the store holds one. Everything else — a symbol
// in a published dependency, a symbol in a module never analysed locally — has
// no working tree behind it and nothing to say about one.
func localCoordinateOwning(ctx context.Context, symbolID string, uc QueryCallGraphUseCase, scope coordinate.ModuleSet) (coordinate.ModuleCoordinate, bool, error) {
	coords, err := listScopedCoordinates(ctx, uc, scope)
	if err != nil {
		return coordinate.ModuleCoordinate{}, false, err
	}
	modulePath, ok := domain.ResolveSymbolModule(symbolID, coordinatePaths(coords))
	if !ok {
		return coordinate.ModuleCoordinate{}, false, nil
	}
	for _, sum := range coords {
		if sum.ModulePath != modulePath || sum.ModuleVersion != coordinate.LocalVersion {
			continue
		}
		coord, cErr := coordinate.NewLocalCoordinate(modulePath)
		if cErr != nil {
			return coordinate.ModuleCoordinate{}, false, fmt.Errorf("constructing the local coordinate for %s: %w", modulePath, cErr)
		}
		return coord, true, nil
	}
	return coordinate.ModuleCoordinate{}, false, nil
}

// stdlibFrameMiss is moduleFrameMiss for a standard-library symbol, whose
// module path is no prefix of it. A stdlib import path's first element holds no
// dot; any other symbol is not the standard library's.
func stdlibFrameMiss(ctx context.Context, uc QueryCallGraphUseCase, symbolID string, stored []ports.CallGraphCoordinate) error {
	elem, _, sliced := strings.Cut(symbolID, "/")
	if !sliced {
		elem, _, _ = strings.Cut(symbolID, ".")
	}
	if elem == "" || strings.Contains(elem, ".") {
		return nil
	}
	return moduleFrameMiss(ctx, uc, coordinate.StdlibPath, cgapp.AnalysedVersions(coordinate.StdlibPath, stored))
}

// symbolIsKnownNode reports whether symbolID is a node in any analysed call
// graph record for modulePath (a module may have several analysed versions),
// and whether any record of the module was served under the read frame.
func symbolIsKnownNode(ctx context.Context, uc QueryCallGraphUseCase, symbolID, modulePath string, coords []ports.CallGraphCoordinate, toolchain gotoolchain.Version) (known, served bool, err error) {
	for _, s := range coords {
		if s.ModulePath != modulePath {
			continue
		}
		coord, cErr := coordinate.NewModuleCoordinate(s.ModulePath, s.ModuleVersion)
		if cErr != nil {
			return false, served, fmt.Errorf("call graph record %s@%s names no module: %w", s.ModulePath, s.ModuleVersion, cErr)
		}
		rec, found, gErr := uc.GetCallGraphRecordFrom(ctx, coord, s.PipelineVersion, domain.ComposeRequest{ToolchainPreference: toolchain})
		if gErr != nil {
			return false, served, fmt.Errorf("loading call graph for %s: %w", coord, gErr)
		}
		if !found {
			continue
		}
		served = true
		for i := range rec.Nodes {
			if rec.Nodes[i].ID == symbolID {
				return true, true, nil
			}
		}
	}
	return false, served, nil
}

// unknownNodeMessage is the diagnostic for a symbol whose module was analysed
// but which is not a node in the stored call graph: distinct from
// the module-never-analysed case so the user knows analysis ran and the symbol
// itself is the problem.
//
// versions are the analysed versions of the module, newest first. They are
// carried because callgraph-show takes a coordinate: naming the path alone
// prints a line that exits 20, and where the store holds several versions the
// reader also has to be told which ones exist to pick between them.
//
// It stays on ExitConfig, unlike the superseded refusals above. The command it
// names lists the symbols that ARE there so the reader can correct what they
// typed; it produces no missing measurement, and a diagnostic is not a remedy.
func unknownNodeMessage(symbolID, modulePath string, versions []string) string {
	held := ""
	if len(versions) > 1 {
		held = fmt.Sprintf("; analysed versions in the store are %s", strings.Join(versions, ", "))
	}
	return fmt.Sprintf(
		"symbol %q is not a node in the analysed call graph of module %q: "+
			"it may be a typo, or unexported/unreachable code%s. Verify the "+
			"symbol, or list the module's known symbols:\n"+
			"  kanonarion callgraph-show %s@%s",
		symbolID, modulePath, held, modulePath, versions[0])
}

// unresolvedSymbolError builds the intent-aware diagnostic for a symbol whose
// containing module is absent from the call-graph store. The
// local module path is read from the working tree's go.mod (best effort);
// classification is delegated to the pure unresolvedSymbolMessage.
func unresolvedSymbolError(symbolID string) error {
	localModulePath, err := readGoModulePath("go.mod")
	if err != nil {
		localModulePath = ""
	}
	return errors.New(unresolvedSymbolMessage(symbolID, localModulePath))
}

// unresolvedSymbolMessage is the pure intent classifier: if symbolID belongs
// to localModulePath it is author-mode (direct to 'local'); otherwise it is
// consumer-mode (direct to 'callgraph'). localModulePath may be "" when the
// working tree has no go.mod.
func unresolvedSymbolMessage(symbolID, localModulePath string) string {
	if localModulePath != "" {
		if _, ok := domain.ResolveSymbolModule(symbolID, []string{localModulePath}); ok {
			// The module was identified from the go.mod in the current directory, so
			// that directory IS the tree to ingest: name it rather than print a
			// placeholder the reader has to substitute.
			return fmt.Sprintf(
				"symbol %q is not in the call-graph store: it belongs to the local "+
					"module %q (author-mode code); ingest the working tree "+
					"first:\n  kanonarion local .%s",
				symbolID, localModulePath, targetFlagHint())
		}
	}
	return fmt.Sprintf(
		"symbol %q is not in the call-graph store: its module has not been "+
			"analysed (consumer-mode code). Analyse it first, e.g.:\n"+
			"  kanonarion fetch <module>@<version> && kanonarion callgraph <module>@<version>%s",
		symbolID, targetFlagHint())
}
