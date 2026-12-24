package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	cgapp "code.eitanity.com/kanonarion/internal/callgraph/application"
	"code.eitanity.com/kanonarion/internal/callgraph/domain"
	"code.eitanity.com/kanonarion/internal/callgraph/ports"
	"github.com/spf13/cobra"
)

// testScopeFlagName is the opt-in that drops the test surface from an edge
// query. Including tests is the default because the correctness risk runs one
// way: a test caller the graph hides is a false negative dressed as a
// measurement, while one the reader did not want is visible and discountable.
const testScopeFlagName = "exclude-tests"

// registerEdgeScopeFlag adds --exclude-tests to an edge query command.
func registerEdgeScopeFlag(cmd *cobra.Command, excludeTests *bool) {
	cmd.Flags().BoolVar(excludeTests, testScopeFlagName, false,
		"omit callers and callees declared in _test.go files and external test packages")
}

// edgeScopeLine states what an edge query measured when the reader narrowed it,
// reusing the clause the implementers query already prints rather than adding a
// second phrasing for the same narrowing.
//
// It is printed on a NON-EMPTY answer, which is the case that had no way to say
// it: a list of one production caller is otherwise indistinguishable from an
// unnarrowed query that found one caller. An empty answer already carries the
// narrowing on its verdict line, so this is not printed there and the statement
// is never made twice.
//
// kind is a plural noun ("callers", "callees").
func edgeScopeLine(kind string, opts ports.EdgeQueryOptions) string {
	if !opts.ExcludeTests {
		return ""
	}
	return "scope: test " + kind + " omitted (--" + testScopeFlagName + " was given)"
}

// writeEdgeScopeLine prints edgeScopeLine, in text mode only, and writes
// nothing when the query was not narrowed.
func writeEdgeScopeLine(stdout io.Writer, kind string, opts ports.EdgeQueryOptions) error {
	line := edgeScopeLine(kind, opts)
	if line == "" {
		return nil
	}
	if _, err := fmt.Fprintln(stdout, line); err != nil {
		return fmt.Errorf("writing scope: %w", err)
	}
	return nil
}

func newCallersCmd(stdout, stderr io.Writer) *cobra.Command {
	var transitive bool
	var depth int
	var excludeTests bool
	var noProgress bool
	var scopeFlags buildScopeFlags

	cmd := &cobra.Command{
		Use: "callers <symbol-id>",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentRead,
			annotationNetworkUse:  NetworkNever,
		},
		Short: "Find all callers of a symbol across the call graph store",
		Example: `  kanonarion callers 'github.com/spf13/cobra.(*Command).Execute'
  kanonarion callers 'golang.org/x/text/unicode/norm.(Form).String' --gomod ./go.mod
  kanonarion callers 'golang.org/x/text/unicode/norm.(Form).String' --walk-id abc123`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return usageErr(cmd)
			}
			if derr := checkDepthFlag(depth); derr != nil {
				return derr
			}
			if berr := scopeFlags.bindCallGraphRead(cmd); berr != nil {
				return berr
			}
			logger := buildLogger(logLevel, stderr)
			ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
			if err != nil {
				return fmt.Errorf("initialising store: %w", err)
			}
			defer releaseStore(cleanup)
			if aerr := adoptNamedWalkFrame(cmd.Context(), ctr.QueryWalks, scopeFlags.walkID); aerr != nil {
				return aerr
			}
			sc, err := scopeFlags.resolve(cmd.Context(), ctr.QueryWalks)
			if err != nil {
				return err
			}
			opts := ports.EdgeQueryOptions{ExcludeTests: excludeTests, Toolchain: sc.toolchain}
			if transitive {
				progress := newTraversalProgressReporter(stderr, noProgress, activeConfig, "callers")
				return runCallersTransitive(cmd.Context(), args[0], depth, jsonOut, ctr.QueryCallGraph, stdout, sc, opts, progress)
			}
			return runCallers(cmd.Context(), args[0], jsonOut, ctr.QueryCallGraph, stdout, sc, opts)
		},
	}

	cmd.Flags().BoolVar(&transitive, "transitive", false, "traverse the call graph transitively, following all reachable edges")
	cmd.Flags().IntVar(&depth, "depth", 0, "maximum traversal depth for --transitive (0 = unlimited)")
	registerEdgeScopeFlag(cmd, &excludeTests)
	// --transitive narrates on stderr now, so the flag that silences narration
	// has to be accepted here: registerNoProgressFlag's rule runs both ways, and
	// a command that emits progress without offering the suppression is the same
	// mismatch as one that offers it without emitting any.
	registerNoProgressFlag(cmd, &noProgress)
	registerBuildScopeFlags(cmd, &scopeFlags)

	return cmd
}

func runCallers(ctx context.Context, symbolID string, jsonOut bool, uc QueryCallGraphUseCase, stdout io.Writer, sc buildScope, opts ports.EdgeQueryOptions) error {
	if err := checkSymbolInScope(ctx, symbolID, uc, sc); err != nil {
		return err
	}
	pr, err := rootPartialStatus(ctx, symbolID, uc, sc)
	if err != nil {
		return err
	}

	refs, err := uc.FindCallers(ctx, symbolID, cgapp.PipelineVersion, sc.modules, opts)
	if err != nil {
		return fmt.Errorf("finding callers: %w", err)
	}
	// A dropped package produces no SSA and therefore no node, so the "not a node
	// in the graph" classification would blame the symbol for its module's build
	// failure; the dropped-edges notice is the accurate reason. A lowering gap is
	// the same: the node may exist only as the end of an edge the record lacks.
	gaps, err := classifyEmptyEdges(ctx, symbolID, uc, sc, pr, len(refs))
	if err != nil {
		return err
	}

	if err := writeEdgeQueryNotices(ctx, stdout, "callers", symbolID, uc, sc, pr, jsonOut, edgeGaps(uc, symbolID, true, opts)); err != nil {
		return err
	}

	if err := printEdgeRefs("callers", symbolID, refs, jsonOut, stdout); err != nil {
		return err
	}
	dispatch, derr := callersDispatch(ctx, uc, symbolID, sc, len(refs) > 0, jsonOut)
	if derr != nil {
		return derr
	}
	if jsonOut {
		reportLoweringNotice("callers", symbolID, gaps)
	}
	if len(refs) > 0 && !jsonOut {
		return writePresentCallers(ctx, uc, stdout, symbolID, sc, opts, refs, dispatchClause(dispatch)+loweringClause(gaps))
	}
	if len(refs) == 0 && !jsonOut {
		return writeEmptyEdgeAnswer(ctx, stdout, "callers", symbolID, true, uc, sc, opts, pr, gaps)
	}
	return nil
}

// writeEdgeQueryNotices writes, on the text path, the notices that qualify an
// edge query's answer: the build scope, a dropped or partial graph, the
// graph's completeness and the worktree it was read from. On both paths it
// collects the graphs the answer could not read, from gaps and the scope.
func writeEdgeQueryNotices(ctx context.Context, stdout io.Writer, label, symbolID string, uc QueryCallGraphUseCase, sc buildScope, pr partialRoot, jsonOut bool, gaps edgeGapsFunc) error {
	touching, err := gaps(ctx, sc)
	if err != nil {
		return err
	}
	if err := reportNotSearched(ctx, uc, sc, touching); err != nil {
		return err
	}
	if !jsonOut {
		if err := writeScopeNotice(stdout, sc); err != nil {
			return err
		}
	}
	// The dropped-edges notice supersedes the generic Partial caveat when the
	// queried symbol's OWN package is the one that failed: it says the same thing
	// with the part that bears on this answer, and printing both would state the
	// gap twice in two strengths.
	if !jsonOut {
		switch {
		case pr.failedPkg != "":
			if err := writeDroppedEdgesNotice(ctx, stdout, label, symbolID, pr); err != nil {
				return err
			}
		case pr.isPartial:
			if err := writePartialNotice(stdout, label, symbolID, pr); err != nil {
				return err
			}
		}
	}
	if !jsonOut {
		if err := writeCompletenessNotice(ctx, symbolID, uc, stdout, sc.modules); err != nil {
			return err
		}
		if err := writeWorktreeNotice(ctx, symbolID, uc, stdout, sc.modules); err != nil {
			return err
		}
	}
	return nil
}

func newCalleesCmd(stdout, stderr io.Writer) *cobra.Command {
	var transitive bool
	var depth int
	var excludeTests bool
	var noProgress bool
	var scopeFlags buildScopeFlags

	cmd := &cobra.Command{
		Use: "callees <symbol-id>",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentRead,
			annotationNetworkUse:  NetworkNever,
		},
		Short: "Find all callees of a symbol across the call graph store",
		Example: `  kanonarion callees 'github.com/spf13/cobra.(*Command).Execute'
  kanonarion callees 'github.com/spf13/cobra.(*Command).Execute' --gomod ./go.mod`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return usageErr(cmd)
			}
			if derr := checkDepthFlag(depth); derr != nil {
				return derr
			}
			if berr := scopeFlags.bindCallGraphRead(cmd); berr != nil {
				return berr
			}
			logger := buildLogger(logLevel, stderr)
			ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
			if err != nil {
				return fmt.Errorf("initialising store: %w", err)
			}
			defer releaseStore(cleanup)
			if aerr := adoptNamedWalkFrame(cmd.Context(), ctr.QueryWalks, scopeFlags.walkID); aerr != nil {
				return aerr
			}
			sc, err := scopeFlags.resolve(cmd.Context(), ctr.QueryWalks)
			if err != nil {
				return err
			}
			opts := ports.EdgeQueryOptions{ExcludeTests: excludeTests, Toolchain: sc.toolchain}
			if transitive {
				progress := newTraversalProgressReporter(stderr, noProgress, activeConfig, "callees")
				return runCalleesTransitive(cmd.Context(), args[0], depth, jsonOut, ctr.QueryCallGraph, stdout, sc, opts, progress)
			}
			return runCallees(cmd.Context(), args[0], jsonOut, ctr.QueryCallGraph, stdout, sc, opts)
		},
	}

	cmd.Flags().BoolVar(&transitive, "transitive", false, "traverse the call graph transitively, following all reachable edges")
	cmd.Flags().IntVar(&depth, "depth", 0, "maximum traversal depth for --transitive (0 = unlimited)")
	registerEdgeScopeFlag(cmd, &excludeTests)
	// Registered for the same reason it is on callers: --transitive narrates.
	registerNoProgressFlag(cmd, &noProgress)
	registerBuildScopeFlags(cmd, &scopeFlags)

	return cmd
}

func runCallees(ctx context.Context, symbolID string, jsonOut bool, uc QueryCallGraphUseCase, stdout io.Writer, sc buildScope, opts ports.EdgeQueryOptions) error {
	if err := checkSymbolInScope(ctx, symbolID, uc, sc); err != nil {
		return err
	}
	pr, err := rootPartialStatus(ctx, symbolID, uc, sc)
	if err != nil {
		return err
	}

	refs, err := uc.FindCallees(ctx, symbolID, cgapp.PipelineVersion, sc.modules, opts)
	if err != nil {
		return fmt.Errorf("finding callees: %w", err)
	}
	// A dropped package produces no SSA and therefore no node, so the "not a node
	// in the graph" classification would blame the symbol for its module's build
	// failure; the dropped-edges notice is the accurate reason. A lowering gap is
	// the same: the node may exist only as the end of an edge the record lacks.
	gaps, err := classifyEmptyEdges(ctx, symbolID, uc, sc, pr, len(refs))
	if err != nil {
		return err
	}

	if err := writeEdgeQueryNotices(ctx, stdout, "callees", symbolID, uc, sc, pr, jsonOut, edgeGaps(uc, symbolID, false, opts)); err != nil {
		return err
	}

	if err := printEdgeRefs("callees", symbolID, refs, jsonOut, stdout); err != nil {
		return err
	}
	if jsonOut {
		reportLoweringNotice("callees", symbolID, gaps)
	}
	if len(refs) > 0 && !jsonOut {
		if err := writeEdgeScopeLine(stdout, "callees", opts); err != nil {
			return err
		}
		return writeForeignEdgeAnswer(ctx, newForeignModuleIndex(uc, sc), stdout, "callees", symbolID, refs, false, loweringClause(gaps))
	}
	if len(refs) == 0 && !jsonOut {
		return writeEmptyEdgeAnswer(ctx, stdout, "callees", symbolID, false, uc, sc, opts, pr, gaps)
	}
	return nil
}

// callEdgeRefJSON is the curated snake_case shape of a stored call edge,
// returned by callers/callees.
type callEdgeRefJSON struct {
	ModulePath      string `json:"module_path"`
	ModuleVersion   string `json:"module_version"`
	PipelineVersion string `json:"pipeline_version"`
	FromID          string `json:"from_id"`
	ToID            string `json:"to_id"`
	Confidence      string `json:"confidence"`
	IsTest          bool   `json:"is_test"`
	// Kind is "call" or "reference". A reference names the site where the
	// symbol's value was TAKEN — a route registration, a callback handed to a
	// framework — which is not a claim that it was invoked there. Always
	// populated, so a consumer never has to read an absent field as "call".
	Kind string `json:"kind"`
}

// toEdgeRefsJSON maps to the curated shape. The result is always non-nil so
// JSON output is "[]" (not "null") on no matches.
func toEdgeRefsJSON(refs []ports.CallEdgeRef) []callEdgeRefJSON {
	out := make([]callEdgeRefJSON, 0, len(refs))
	for _, r := range refs {
		out = append(out, callEdgeRefJSON{
			ModulePath:      r.ModulePath,
			ModuleVersion:   r.ModuleVersion,
			PipelineVersion: r.PipelineVersion,
			FromID:          r.FromID,
			ToID:            r.ToID,
			Confidence:      string(r.Confidence),
			IsTest:          r.IsTest,
			Kind:            edgeKindLabel(r.Kind),
		})
	}
	return out
}

func printEdgeRefs(kind, symbolID string, refs []ports.CallEdgeRef, jsonOut bool, stdout io.Writer) error {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(toEdgeRefsJSON(refs)); err != nil {
			return fmt.Errorf("encoding JSON: %w", err)
		}
		return nil
	}

	if len(refs) == 0 {
		if _, err := fmt.Fprintf(stdout, "No %s found for %s\n", kind, symbolID); err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
		return nil
	}

	if _, err := fmt.Fprintf(stdout, "%s of %s:\n", countOf(len(refs), kind), symbolID); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}
	for _, ref := range refs {
		other := ref.ToID
		if kind == "callers" {
			other = ref.FromID
		}
		testTag := ""
		if ref.IsTest {
			testTag = "  [test]"
		}
		kindTag := edgeKindTag(ref.Kind)
		if _, err := fmt.Fprintf(stdout, "  %s  [%s]%s%s  (%s@%s)\n",
			other, string(ref.Confidence), kindTag, testTag,
			ref.ModulePath, ref.ModuleVersion,
		); err != nil {
			return fmt.Errorf("writing ref: %w", err)
		}
	}
	return nil
}

// countOf renders a count with the right number: "1 caller", not "1 callers".
// kind is a plural noun ("callers", "callees"), singularised by dropping the
// trailing "s" — which is correct for every kind this renders.
func countOf(n int, kind string) string {
	if n == 1 {
		return "1 " + strings.TrimSuffix(kind, "s")
	}
	return fmt.Sprintf("%d %s", n, kind)
}

// transitiveResult is the JSON shape for --transitive output.
type transitiveResult struct {
	Root      string `json:"root"`
	Direction string `json:"direction"`
	// Answer and AnswerReason are the text path's answer line: the
	// three-valued token and the sentence after the dash. Always present,
	// including on a non-empty answer whose text prints no line.
	Answer       string `json:"answer"`
	AnswerReason string `json:"answer_reason"`
	// MaxDepth is the depth limit the traversal ran under, and 0 is the answer
	// "unlimited" rather than the absence of one — the caller always set it, by
	// flag or by default, so there is no unmeasured state to encode.
	MaxDepth int `json:"max_depth"`
	// Truncated says the walk stopped at MaxDepth still holding symbols it had
	// found and not expanded, so these are not all of them.
	//
	// It is emitted whether or not the bound bit, for the reason
	// listTruncationJSON gives: a consumer cannot read a field that is not
	// there, so an absent marker cannot be told from a build that does not say.
	// It is false on a --depth that happened to reach the closure — a marker
	// that fired on every bound would be as wrong as one that never fired.
	Truncated bool `json:"truncated"`
	// Remedy is the invocation that returns the whole closure. Stated always,
	// for the same reason Truncated is.
	Remedy    string            `json:"remedy"`
	NodeCount int               `json:"node_count"`
	EdgeCount int               `json:"edge_count"`
	Nodes     []string          `json:"nodes"`
	Edges     []callEdgeRefJSON `json:"edges"`
	// Scope names the narrowing the reader asked for, empty when they asked for
	// none. Always present, so a consumer never has to read an absent field as
	// "nothing was excluded" — the rows carry is_test, which describes the rows
	// PRESENT and says nothing about the rows removed.
	Scope string `json:"scope"`
	// SetAside names the stored call graph generations the reads behind this
	// document left out because this build cannot reproduce them.
	SetAside []setAsideJSON `json:"set_aside,omitempty"`
	// NotSearched names the coordinates the walk could not read: graphs only
	// at a superseded pipeline, or, under a build scope, none at all.
	NotSearched []notSearchedJSON `json:"not_searched,omitempty"`
	// DependencyDispatch names the symbols in a callers closure a dependency can
	// call through an interface, whose callers there the closure cannot hold.
	// Always present, empty on a callees walk.
	DependencyDispatch []dispatchJSON `json:"dependency_dispatch"`
	// TinyGoLowering names the records the walk read that hold none of the calls
	// TinyGo's compiler inserts, so the closure may be short. Absent when none.
	TinyGoLowering []dispatchJSON `json:"tinygo_lowering_unrecorded,omitempty"`
}

// callersDispatch reads the queried method's dependency dispatch for the
// surfaces that read the row copy, and holds it for stderr under --json. An
// empty text answer reads it off the decoded record instead, as its verdict does.
func callersDispatch(ctx context.Context, uc QueryCallGraphUseCase, symbolID string, sc buildScope, present, jsonOut bool) ([]domain.SoundnessSink, error) {
	if !jsonOut && !present {
		return nil, nil
	}
	dispatch, err := dependencyDispatchSinks(ctx, uc, []string{symbolID}, sc)
	if err != nil {
		return nil, err
	}
	if jsonOut {
		storeDispatchNotice.report("callers", symbolID, dispatch)
	}
	return dispatch, nil
}

// writePresentCallers writes the lines under a non-empty callers list: the
// narrowing, then the answer line when it qualifies the list.
func writePresentCallers(ctx context.Context, uc QueryCallGraphUseCase, stdout io.Writer, symbolID string, sc buildScope,
	opts ports.EdgeQueryOptions, refs []ports.CallEdgeRef, extra string) error {
	if err := writeEdgeScopeLine(stdout, "callers", opts); err != nil {
		return err
	}
	return writeForeignEdgeAnswer(ctx, newForeignModuleIndex(uc, sc), stdout, "callers", symbolID, refs, true, extra)
}

func runCallersTransitive(ctx context.Context, symbolID string, maxDepth int, jsonOut bool, uc QueryCallGraphUseCase, stdout io.Writer, sc buildScope, opts ports.EdgeQueryOptions, progress ports.TraversalProgressReporter) error {
	if err := checkSymbolInScope(ctx, symbolID, uc, sc); err != nil {
		return err
	}
	pr, err := rootPartialStatus(ctx, symbolID, uc, sc)
	if err != nil {
		return err
	}
	res, err := uc.TraverseCallers(ctx, cgapp.TraversalRequest{
		SymbolID:         symbolID,
		PipelineVersion:  cgapp.PipelineVersion,
		MaxDepth:         maxDepth,
		Scope:            sc.modules,
		Opts:             opts,
		Progress:         progress,
		ProgressInterval: traversalProgressInterval,
	})
	if err != nil {
		return fmt.Errorf("traversing callers: %w", err)
	}
	edges, nodes := res.Edges, res.Nodes
	// A transitive walk is emptied by the same conditions a single hop is —
	// a module never analysed, a symbol that is not a node, a module served by
	// nothing at this pipeline version — and an empty walk that names none of
	// them reads as a measured absence.
	gaps, err := classifyEmptyEdges(ctx, symbolID, uc, sc, pr, len(edges))
	if err != nil {
		return err
	}
	if err := writeEdgeQueryNotices(ctx, stdout, "transitive callers", symbolID, uc, sc, pr, jsonOut, knownGaps(res.NotSearched)); err != nil {
		return err
	}
	// Every symbol in the closure, the root among them, is one whose callers the
	// closure claims to hold.
	dispatch, derr := dependencyDispatchSinks(ctx, uc, append([]string{symbolID}, nodes...), sc)
	if derr != nil {
		return derr
	}
	ans, aerr := transitiveAnswer(ctx, uc, sc, opts, pr, gaps, symbolID, res, true, dispatchClause(dispatch)+loweringClause(gaps))
	if aerr != nil {
		return aerr
	}
	if err := printTransitiveResult("callers", symbolID, maxDepth, res, jsonOut, stdout, opts, transitiveFacts{answer: ans, dispatch: dispatch, lowering: loweringSinks(gaps)}); err != nil {
		return err
	}
	return writeTransitiveAnswer(ctx, stdout, "callers", opts, nodes, ans, gaps, jsonOut)
}

func runCalleesTransitive(ctx context.Context, symbolID string, maxDepth int, jsonOut bool, uc QueryCallGraphUseCase, stdout io.Writer, sc buildScope, opts ports.EdgeQueryOptions, progress ports.TraversalProgressReporter) error {
	if err := checkSymbolInScope(ctx, symbolID, uc, sc); err != nil {
		return err
	}
	pr, err := rootPartialStatus(ctx, symbolID, uc, sc)
	if err != nil {
		return err
	}
	res, err := uc.TraverseCallees(ctx, cgapp.TraversalRequest{
		SymbolID:         symbolID,
		PipelineVersion:  cgapp.PipelineVersion,
		MaxDepth:         maxDepth,
		Scope:            sc.modules,
		Opts:             opts,
		Progress:         progress,
		ProgressInterval: traversalProgressInterval,
	})
	if err != nil {
		return fmt.Errorf("traversing callees: %w", err)
	}
	edges, nodes := res.Edges, res.Nodes
	// A transitive walk is emptied by the same conditions a single hop is —
	// a module never analysed, a symbol that is not a node, a module served by
	// nothing at this pipeline version — and an empty walk that names none of
	// them reads as a measured absence.
	gaps, err := classifyEmptyEdges(ctx, symbolID, uc, sc, pr, len(edges))
	if err != nil {
		return err
	}
	if err := writeEdgeQueryNotices(ctx, stdout, "transitive callees", symbolID, uc, sc, pr, jsonOut, knownGaps(res.NotSearched)); err != nil {
		return err
	}
	ans, aerr := transitiveAnswer(ctx, uc, sc, opts, pr, gaps, symbolID, res, false, loweringClause(gaps))
	if aerr != nil {
		return aerr
	}
	if err := printTransitiveResult("callees", symbolID, maxDepth, res, jsonOut, stdout, opts, transitiveFacts{answer: ans, lowering: loweringSinks(gaps)}); err != nil {
		return err
	}
	return writeTransitiveAnswer(ctx, stdout, "callees", opts, nodes, ans, gaps, jsonOut)
}

// transitiveAnswer derives a transitive walk's answer before either surface
// renders it, so the JSON document and the text line state one value. A
// callers walk (callerSide) also scans for dispatch on an empty answer.
func transitiveAnswer(ctx context.Context, uc QueryCallGraphUseCase, sc buildScope, opts ports.EdgeQueryOptions, pr partialRoot,
	gaps []loweringGap, symbolID string, res cgapp.TraversalResult, callerSide bool, extra string) (callAnswer, error) {
	kind := "transitive callees"
	if callerSide {
		kind = "transitive callers"
	}
	if len(res.Nodes) > 0 {
		return foreignTransitiveAnswer(ctx, newForeignModuleIndex(uc, sc), kind, symbolID, res.Edges, res.Nodes, callerSide, extra)
	}
	return emptyEdgeAnswer(ctx, kind, symbolID, callerSide, uc, sc, opts, pr, gaps)
}

// writeTransitiveAnswer writes, in text mode, the lines under a transitive
// list: on a non-empty one the narrowing then the answer, on an empty one the
// verdict then each lowering gap's remedy.
func writeTransitiveAnswer(ctx context.Context, stdout io.Writer, direction string, opts ports.EdgeQueryOptions,
	nodes []string, ans callAnswer, gaps []loweringGap, jsonOut bool) error {
	if jsonOut {
		return nil
	}
	if len(nodes) > 0 {
		if err := writeEdgeScopeLine(stdout, direction, opts); err != nil {
			return err
		}
		return ans.write(stdout)
	}
	if err := ans.write(stdout); err != nil {
		return err
	}
	return writeLoweringRemedies(ctx, stdout, gaps)
}

// checkDepthFlag refuses a negative --depth.
//
// --depth counts the levels a traversal may follow, so a negative value names no
// traversal at all: the walk stops before its first level, expands nothing, and
// comes back with no nodes and an unexpanded frontier holding the root. That
// renders as "No transitive callers found" — a measured absence — for a symbol
// with thousands of callers, and no caveat printed under that headline makes it
// true.
//
// It is refused where the value enters rather than special-cased in the
// renderer, because the contradiction cannot arise any other way. A bound of 0
// is never truncated; under a bound of 1 or more, a walk that exits truncated
// queued at least one symbol, and a symbol is queued only after it joins the
// visited set — so its node list is non-empty by construction.
// Truncated-with-no-nodes is reachable through a negative bound and nothing
// else, and closing that leaves the renderer no case to handle.
//
// ExitConfig, not ExitPartial: nothing was measured and no answer was produced,
// which is exactly what 20 says. It is checked before the store is opened, for
// the same reason.
func checkDepthFlag(depth int) error {
	if depth >= 0 {
		return nil
	}
	return &exitError{code: ExitConfig, msg: fmt.Sprintf(
		"--depth %d is not a bound: --depth counts the levels to follow, so it cannot be negative (%s for the whole closure, --depth 1 for one hop)",
		depth, traversalDepthRemedy)}
}

// traversalDepthRemedy is the invocation that lifts a depth bound. It is one
// constant because the JSON field and the text notice must name the same
// remedy, and two copies is how they come to disagree.
const traversalDepthRemedy = "--depth 0"

// transitiveFacts are what a transitive answer states beyond its rows: its
// three-valued answer, and the edges it could not hold — the dependency
// dispatch of its symbols, and a record's lowering gap.
type transitiveFacts struct {
	answer             callAnswer
	dispatch, lowering []domain.SoundnessSink
}

// printTransitiveResult renders one traversal answer on the surface the reader
// asked for. It takes the whole TraversalResult rather than its parts because
// the completeness marker is not separable from the nodes it qualifies — and
// because "truncated" and "jsonOut" as adjacent bool parameters is a call site
// that compiles when it is transposed.
func printTransitiveResult(direction, root string, maxDepth int, res cgapp.TraversalResult, jsonOut bool, stdout io.Writer, opts ports.EdgeQueryOptions, facts transitiveFacts) error {
	nodes, edges, truncated := res.Nodes, res.Edges, res.Truncated
	if jsonOut {
		if nodes == nil {
			nodes = []string{}
		}
		result := transitiveResult{
			Root:               root,
			Direction:          direction,
			Answer:             string(facts.answer.outcome),
			AnswerReason:       facts.answer.reason,
			MaxDepth:           maxDepth,
			Truncated:          truncated,
			Remedy:             traversalDepthRemedy,
			NodeCount:          len(nodes),
			EdgeCount:          len(edges),
			Nodes:              nodes,
			Edges:              toEdgeRefsJSON(edges),
			Scope:              edgeScopeLine(direction, opts),
			SetAside:           storeSetAside.take().json(),
			NotSearched:        storeNotSearched.take().json(),
			DependencyDispatch: toDispatchJSON(facts.dispatch),
			TinyGoLowering:     toDispatchJSON(facts.lowering),
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return fmt.Errorf("encoding JSON: %w", err)
		}
		return nil
	}

	// An empty answer is never truncated, so there is no notice to print here:
	// a walk that exits holding a frontier queued at least one symbol, and a
	// symbol is queued only after it joins the visited set. The bound that could
	// have broken that — a negative --depth, which stops the walk before its
	// first level — is refused at the flag.
	if len(nodes) == 0 {
		if _, err := fmt.Fprintf(stdout, "No transitive %s found for %s\n", direction, root); err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
		return nil
	}

	depthNote := ""
	if maxDepth > 0 {
		depthNote = fmt.Sprintf(" (depth limit: %d)", maxDepth)
	}
	if _, err := fmt.Fprintf(stdout, "Transitive %s of %s%s (%d nodes):\n", direction, root, depthNote, len(nodes)); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}
	for _, n := range nodes {
		if _, err := fmt.Fprintf(stdout, "  %s\n", n); err != nil {
			return fmt.Errorf("writing node: %w", err)
		}
	}
	return writeTraversalTruncationNotice(stdout, direction, maxDepth, truncated)
}

// writeTraversalTruncationNotice states on the text path that a traversal
// stopped at the bound the reader gave it, in the register
// writeListTruncationNotice uses: what was shown, that more exists, and the
// invocation that lifts the bound.
//
// Nothing is written when the walk completed. Silence there already means
// "these are all of them" to every reader — the defect was that it meant that
// even when it was false — so a complete answer needs no new line, and now the
// reading is true.
//
// It is deliberately NOT writePartialNotice or writeDroppedEdgesNotice. Those
// name packages the ANALYSIS could not build: a hole in the evidence. This is a
// bound the READER asked for, over evidence that is whole. One notice for both
// would tell an operator the measurement has a gap when it has none, and this
// tool gives evidence, so a manufactured gap is a wrong answer of its own.
//
// For the same reason the command still exits 0. ExitPartial means the artefact
// is known-incomplete — a failed extraction stage, an unanalysed module, a
// component with no licence identity — and an answer bounded at --depth 3 has no
// hole in it: a narrower question was asked and answered completely. The exit
// code is the most machine-readable thing this tool says about whether its
// evidence is whole, and a governance step reading 1 as "evidence incomplete"
// would flag an intact evidence base because somebody chose a depth. This is
// the listing convention exactly: callgraph-list --limit 5 prints its notice and
// answers 0.
func writeTraversalTruncationNotice(stdout io.Writer, direction string, maxDepth int, truncated bool) error {
	if !truncated {
		return nil
	}
	if _, err := fmt.Fprintf(stdout,
		"showing transitive %s to depth %d — more exist beyond it (%s for the whole closure)\n",
		direction, maxDepth, traversalDepthRemedy); err != nil {
		return fmt.Errorf("writing traversal truncation notice: %w", err)
	}
	return nil
}

// edgeKindLabel renders an edge kind for JSON consumers, naming the zero value
// rather than emitting an empty string a reader would have to know to interpret.
// The two TinyGo kinds keep their own names: each is a call, made by code the
// source does not spell.
func edgeKindLabel(k domain.EdgeKind) string {
	switch {
	case k.IsReference():
		return "reference"
	case k == domain.EdgeKindCompilerInserted, k == domain.EdgeKindLinkname:
		return string(k)
	}
	return "call"
}

// edgeKindTag is what a caller or callee line says beside a non-call edge.
func edgeKindTag(k domain.EdgeKind) string {
	switch k {
	case domain.EdgeKindReference:
		// Said on the line rather than in a footnote: a reader scanning a
		// caller list must not take a registration for an invocation.
		return "  [reference — the symbol's value is taken here, not called]"
	case domain.EdgeKindCompilerInserted:
		return "  [compiler-inserted — TinyGo's compiler emits this call]"
	case domain.EdgeKindLinkname:
		return "  [linkname — //go:linkname supplies this body]"
	}
	return ""
}
