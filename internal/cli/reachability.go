package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/coordinate"

	"github.com/spf13/cobra"

	"code.eitanity.com/kanonarion/internal/adapters/clock"
	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	localimporter "code.eitanity.com/kanonarion/internal/local/adapters/importer/golist"
	localprober "code.eitanity.com/kanonarion/internal/local/adapters/probe/builder"
	localsnapshot "code.eitanity.com/kanonarion/internal/local/adapters/snapshot/walkdir"
	localvulnstore "code.eitanity.com/kanonarion/internal/local/adapters/vulnfindings/store"
	localapp "code.eitanity.com/kanonarion/internal/local/application"
	localdomain "code.eitanity.com/kanonarion/internal/local/domain"
	vuldomain "code.eitanity.com/kanonarion/internal/vuln/domain"
	vulnports "code.eitanity.com/kanonarion/internal/vuln/ports"
	walkdomain "code.eitanity.com/kanonarion/internal/walk/domain"
	walkports "code.eitanity.com/kanonarion/internal/walk/ports"
)

const localVulnPipelineVersion = vulnPipelineVersion

// reachabilityMethodNone is the method of a reply that consulted no
// reachability analysis — "not affected" and "withdrawn" are read off the
// advisory set. An empty string would render as a missing value; this says the
// question was not asked.
const reachabilityMethodNone = "none"

// reachability verdicts for the stored-module query mode.
//
// Each is the wire word of the shared vuldomain.ReachabilityState of the same
// name, not a second spelling of it. This command was the only reader deriving
// the full set while the record-shaped surfaces served the stored boolean, so
// the vocabulary is pinned to the domain type rather than restated here: a word
// that drifts is a word two surfaces disagree on, and that disagreement is what
// let a package-level-only finding be published as reachable.
const (
	verdictReachable    = string(vuldomain.StateReachable)
	verdictNotReachable = string(vuldomain.StateNotReachable)
	verdictNotAffected  = string(vuldomain.StateNotAffected)
	// verdictWithdrawn is its own verdict, not a flavour of not_affected and
	// certainly not a reachability answer. A retracted advisory is excluded on the
	// strength of its retraction, and answering "not reachable" for one would offer
	// reachability as the mitigation — inviting the reader to conclude the module
	// would be at risk if only something called it, when there is nothing to be at
	// risk from.
	verdictWithdrawn = string(vuldomain.StateWithdrawn)
	// verdictPackageLevelOnly is the answer for a coordinate the advisory matches
	// but names no symbol in: the module is affected, and symbol-level
	// reachability was never determinable because there is no symbol to reach.
	// It is neither "reachable" — nothing showed the vulnerable code running —
	// nor "not reachable", which would offer a search that was never possible as
	// the reason.
	verdictPackageLevelOnly = string(vuldomain.StatePackageLevelOnly)
	// verdictNotDetermined is answered only for a module-level TinyGo scan; any
	// other undetermined finding is refused with the remedy that can settle it.
	verdictNotDetermined = string(vuldomain.StateNotDetermined)
)

// tinyGoGraphRemedy is the one true remedy for a module-level answer: no
// command here can produce the call graph that would settle it.
const tinyGoGraphRemedy = "none this build can run: a call graph under a TinyGo frame is not something kanonarion can extract yet, so no search can settle this finding"

// -- output types --

type reachabilityFinding struct {
	CVEID             string   `json:"cve_id"`
	Aliases           []string `json:"aliases,omitempty"`
	Summary           string   `json:"summary"`
	ReachabilityState string   `json:"reachability_state"`
	StateSource       string   `json:"state_source,omitempty"`
	Reason            string   `json:"reason,omitempty"`
	MatchedSymbols    []string `json:"matched_symbols,omitempty"`
	// MatchedBinaries names the main packages whose symbol table carried the
	// matched symbols — which of a multi-binary build's artefacts ships the
	// vulnerable code.
	MatchedBinaries []string `json:"matched_binaries,omitempty"`
	// Soundness states how thorough the search behind a NEGATIVE verdict was, and
	// SoundnessReason names its basis. They are emitted on every finding: on a
	// verdict with no negative to qualify Soundness reads "not stated", which is a
	// statement, and is not the same as the key being absent.
	//
	// The probe publishes two kinds of negative and they do not earn the same
	// rung. One it measured — the symbol is not in the table of the binary this
	// build links — and one it carried from a stored scan, which earns whatever
	// that scan's own analyser and fidelity earn. Each states its own.
	Soundness       string `json:"soundness"`
	SoundnessReason string `json:"soundness_reason,omitempty"`
}

type reachabilityModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	// Replaces names the module@version this coordinate replaces in the build.
	Replaces string                `json:"replaces,omitempty"`
	Findings []reachabilityFinding `json:"findings"`
}

// reachabilityUncovered is one module in the local build the probe holds no
// answer about.
type reachabilityUncovered struct {
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason"`
}

// reachabilityReplaced is one replace in the local build: the
// coordinate the probe read, and the module@version it replaces.
type reachabilityReplaced struct {
	Path     string `json:"path"`
	Version  string `json:"version"`
	Replaces string `json:"replaces"`
}

// replacesNote renders what a coordinate replaces in the build, or "".
func replacesNote(replaces string) string {
	if replaces == "" {
		return ""
	}
	return " (replaces " + replaces + ")"
}

// reachabilityProbedBinary is one main package of the local build and whether
// the probe read its symbol table.
type reachabilityProbedBinary struct {
	ImportPath string `json:"import_path"`
	// Builder is the command that built this binary: go build or tinygo build.
	Builder string `json:"builder,omitempty"`
	// BuildError is the failure that stopped this binary being probed, absent
	// when it was probed. Its presence marks a binary this answer cannot speak
	// about; the probe still answers from the ones that built.
	BuildError string `json:"build_error,omitempty"`
}

// reachabilityHarnessOmission is one exported declaration of a library
// workspace the probe harness does not reference, and why.
type reachabilityHarnessOmission struct {
	Symbol string `json:"symbol"`
	Reason string `json:"reason"`
}

// reachabilityCoverage states what the local probe's answer was drawn from and
// what it left out.
//
// It is emitted on every local probe, not only the incomplete ones. A reader
// cannot tell a complete answer from a short one without it, and the field that
// says so has to be present when the answer is complete or its absence becomes
// the signal instead.
type reachabilityCoverage struct {
	// SnapshotTakenAt is when the workspace snapshot behind version_id was
	// built. The snapshot is recomputed from the working tree on every run, so
	// this is the age of the answer.
	SnapshotTakenAt string `json:"snapshot_taken_at"`
	// BuildModules is how many non-main modules the local build resolves.
	BuildModules int `json:"build_modules"`
	// QueriedModules is how many of them named a coordinate the store was asked
	// about.
	QueriedModules int `json:"queried_modules"`
	// CoveredModules is how many the store held a vulnerability record for —
	// the modules this answer speaks about.
	CoveredModules int `json:"covered_modules"`
	// ModulesWithFindings is how many carried at least one stored finding.
	ModulesWithFindings int `json:"modules_with_findings"`
	// UncoveredModules names every module in the build this answer does not
	// speak about. Never capped.
	UncoveredModules []reachabilityUncovered `json:"uncovered_modules,omitempty"`
	// UncoveredRemedy is the invocation that brings the uncovered modules into
	// a later answer. Present exactly when something is uncovered: a remedy for
	// nothing would read as an outstanding action.
	UncoveredRemedy string `json:"uncovered_remedy,omitempty"`
	// ProbedBinaries names every main package of the build, probed or not, so
	// a multi-binary project's answer states its basis. Absent for a library
	// workspace and for a probe that was skipped, neither of which built a
	// main package.
	ProbedBinaries []reachabilityProbedBinary `json:"probed_binaries,omitempty"`
	// HarnessOmitted names every exported declaration of a library workspace
	// the harness left out. An absence says nothing about a route only through
	// one of them. Absent when nothing was left out.
	HarnessOmitted []reachabilityHarnessOmission `json:"harness_omitted,omitempty"`
	// Replaced names every replace in the build. Absent when none.
	Replaced []reachabilityReplaced `json:"replaced_modules,omitempty"`
}

type reachabilityOutput struct {
	Root       string `json:"root"`
	ModulePath string `json:"module_path"`
	VersionID  string `json:"version_id"`
	ProbeKind  string `json:"probe_kind"`
	// ProbeBuilder is the command that built the probe artefacts, absent when
	// the probe was skipped.
	ProbeBuilder string `json:"probe_builder,omitempty"`
	// Frame is the build frame the probe listed and built in, in the shape
	// callgraph-show --json prints it.
	Frame *frameJSON `json:"frame,omitempty"`
	// SeedRestriction names the records the stored-findings seed was drawn from.
	// It is on the JSON surface as well as the text one because the probe's
	// consumers are scripts as often as people, and the restriction is part of
	// what the answer means.
	SeedRestriction string `json:"seed_restriction,omitempty"`
	// SeedSetAside names the stored generations the seed was drawn without,
	// because this build cannot reproduce them. Absent when none.
	SeedSetAside []string             `json:"seed_set_aside,omitempty"`
	Notice       string               `json:"notice,omitempty"`
	Coverage     reachabilityCoverage `json:"coverage"`
	Modules      []reachabilityModule `json:"modules"`
}

// reachabilityFlags holds every flag the reachability command registers. They
// live in one struct, rather than in a local variable each, so that a flag one
// of the command's two dispatch paths never receives is visible per field
// rather than only as a missing argument.
type reachabilityFlags struct {
	localPath string
	vulnID    string
	walkID    string
	gomod     string
	// target is the frame --gomod selects its walk for and --local lists, seeds
	// and builds in. --walk-id names a walk that recorded its own platform, so
	// a declaration beside it is refused.
	target buildTargetFlags
}

func newReachabilityCmd(stdout, stderr io.Writer) *cobra.Command {
	var f reachabilityFlags

	cmd := &cobra.Command{
		Use: "reachability (<module>@<version> --vuln <id> | --local <dir>)",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentRead,
			annotationNetworkUse:  NetworkNever,
		},
		Short: "Report whether a CVE is reachable in a module (stored query) or the local working tree",
		Long: `reachability has two modes.

Stored-module query (read-only): 'reachability <module>@<version> --vuln <id>'
reads the reachability state that 'vuln-scan --reachability' previously
computed and persisted for a module, for a single CVE. It never scans or
recomputes; when the data is absent it tells you which command to run.

A stored reachability state was measured against one build, so the query names
one: --walk-id answers in that walk's frame, --gomod in the frame of the newest
project walk for that go.mod (defaults to ./go.mod). A notice states which
build the answer was restricted to, and the answer names its rooting either
way.

With neither flag, and more than one project's scans of the module in the
store, the query REFUSES and names the frames it found rather than answering
from whichever was scanned last. One project's scans in the store answer as
before.

Local probe: 'reachability --local <dir>' analyses the working tree directly
(a different, live analysis — not a query of stored facts). It seeds itself
only from stored records measured in this tree's own frame or in the isolated
frame — never another project's — and states that restriction in its output.
It builds in the frame --target or --tinygo declares (this host's by default)
and names it; a wasm frame is refused, since its artefact has no symbol table
this build can read.`,
		Example: `  kanonarion reachability golang.org/x/text@v0.3.7 --vuln GO-2021-0113
  kanonarion reachability golang.org/x/text@v0.3.7 --vuln GO-2021-0113 --json
  kanonarion reachability golang.org/x/text@v0.3.7 --vuln GO-2021-0113 --gomod ./go.mod
  kanonarion reachability golang.org/x/text@v0.3.7 --vuln GO-2021-0113 --walk-id 01KQDBVW092ER1HNXZ60X27CMD
  kanonarion reachability --local .
  kanonarion reachability --local . --tinygo pico`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			coordArg := ""
			if len(args) == 1 {
				coordArg = args[0]
			}

			switch {
			case f.vulnID != "":
				return runReachabilityStoredQuery(cmd.Context(), coordArg, f, cmd.Flags().Changed("gomod"), stdout, stderr)
			case f.localPath != "":
				return runReachabilityLocalProbe(cmd.Context(), coordArg, f, cmd.Flags().Changed("gomod"), stdout, stderr)
			default:
				return fmt.Errorf("specify a target: '<module>@<version> --vuln <id>' to query a scanned module, or '--local <dir>' for the working tree")
			}
		},
	}

	cmd.Flags().StringVar(&f.localPath, "local", "", "path to the local Go workspace to probe")
	cmd.Flags().StringVar(&f.vulnID, "vuln", "", "vulnerability ID (e.g. GO-2024-1234, CVE-..., GHSA-...) to query; requires a <module>@<version> argument")
	cmd.Flags().StringVar(&f.walkID, "walk-id", "", "answer the stored query in the frame of this walk's scans")
	cmd.Flags().StringVar(&f.gomod, "gomod", "",
		"answer the stored query in the frame of the latest project walk for this go.mod; takes a path, e.g. --gomod "+defaultGoModPath)
	registerBuildTargetFlags(cmd, &f.target)

	return cmd
}

// refuseBothReachabilityTargets refuses a run that names both targets. It is
// asked by both dispatch paths, so which flag cobra saw first cannot decide
// whether the conflict is reported.
func refuseBothReachabilityTargets(f reachabilityFlags) error {
	if f.vulnID != "" && f.localPath != "" {
		return fmt.Errorf("--vuln and --local are mutually exclusive: --vuln queries a stored module, --local analyses the working tree")
	}
	return nil
}

// runReachabilityStoredQuery is the command's stored-query dispatch path: it
// reads a persisted verdict and never measures anything. The store is opened
// after the refusals below, so an invocation this path cannot answer costs no
// store access.
func runReachabilityStoredQuery(ctx context.Context, coordArg string, f reachabilityFlags, gomodSet bool, stdout, stderr io.Writer) error {
	// Mutual exclusion is checked FIRST. The default branch of the dispatch
	// offers --local as a peer target, so '--local . --vuln <id>' is exactly
	// what an operator who read that message types next; checking the missing
	// coordinate first answered them with "requires a <module>@<version>
	// argument" — a complaint about the wrong thing, and one that made the
	// conflict message unreachable precisely when it was the accurate one.
	if err := refuseBothReachabilityTargets(f); err != nil {
		return err
	}
	if coordArg == "" {
		return fmt.Errorf("reachability --vuln requires a <module>@<version> argument")
	}
	// The frame this query answers in is selected by platform when --gomod names
	// it. A walk id names one walk, whose record already says which platform it
	// resolved under, so the declaration is refused there rather than ignored.
	if terr := resolveReadTarget(ctx, f.target, "reachability --vuln", f.walkID == "" && gomodSet, f.gomod); terr != nil {
		return terr
	}
	logger := buildLogger(logLevel, stderr)
	ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
	if err != nil {
		return fmt.Errorf("initialising store: %w", err)
	}
	defer releaseStore(cleanup)
	// A named walk supplies the call-graph frame, so the negative search, the
	// root classifier and the call-site reader read that build's graphs.
	if aerr := adoptNamedWalkFrame(ctx, ctr.QueryWalks, f.walkID); aerr != nil {
		return aerr
	}
	return runVulnReachability(ctx, coordArg, f.vulnID, f.walkID, f.gomod, gomodSet,
		jsonOut, ctr.QueryVuln, ctr.QueryWalks, ctr.QueryCallGraph, stdout, stderr)
}

// runReachabilityLocalProbe is the command's local dispatch path: a live
// analysis of the working tree it is given, not a query of stored facts.
func runReachabilityLocalProbe(ctx context.Context, coordArg string, f reachabilityFlags, gomodSet bool, stdout, stderr io.Writer) error {
	if err := refuseBothReachabilityTargets(f); err != nil {
		return err
	}
	if coordArg != "" {
		return fmt.Errorf("reachability --local does not take a module argument; use '<module>@<version> --vuln <id>' to query a stored module")
	}
	// The local probe measures the working tree it was pointed at, so it
	// already has a build: accepting a second name for one would invite the
	// reader to think the probe was filtered by it. Both the value and cobra's
	// record of the spelling are consulted, so the refusal fires on the flag the
	// caller typed and not only on the path it carried.
	if f.walkID != "" || f.gomod != "" || gomodSet {
		return fmt.Errorf("--walk-id and --gomod name a stored build and do not apply to --local, which measures the working tree it is given")
	}
	// The probe lists, seeds and builds in the declared frame, validated against
	// the toolchain in the tree's own directory.
	if terr := resolveBuildTarget(ctx, f.target, "", f.localPath); terr != nil {
		return terr
	}
	if werr := refuseWasmProbe(); werr != nil {
		return werr
	}
	return runLocalReachability(ctx, f.localPath, stdout, stderr)
}

// refuseWasmProbe refuses a frame whose artefact is a wasm module before any
// child runs: the probe reads a symbol table, and building the host binary in
// its place would answer about a build nobody declared.
func refuseWasmProbe() error {
	wasm := declaredTarget.OrHost().GOARCH() == "wasm"
	if declaredTinyGo.Declared() {
		wasm = declaredTinyGo.BuildsWasm()
	}
	if !wasm {
		return nil
	}
	return refuseInapplicableFlags("reachability --local", []inapplicableFlag{{
		flag: strings.TrimSpace(targetFlagHint()),
		where: "a frame whose build output carries a symbol table this build can read (ELF, PE or Mach-O); " +
			"the probe reads a symbol table, and this build has no reader for a wasm module",
	}})
}

// runVulnReachability answers "is <vulnID> reachable in <arg>?" by reading the
// reachability verdict persisted by a prior 'vuln-scan --reachability'. It is a
// read-only query: it never scans or recomputes. Absent or undetermined data is
// surfaced as a non-zero, actionable diagnostic (never a false "not reachable"),
// distinguishing "not analysed" from "analysed, genuinely not affected/reachable".
func runVulnReachability(
	ctx context.Context,
	arg, vulnID, walkID, gomod string,
	gomodSet, jsonOut bool,
	uc QueryVulnUseCase,
	walks QueryWalksUseCase,
	graphs QueryCallGraphUseCase,
	stdout, stderr io.Writer,
) error {
	err := runVulnReachabilityQuery(ctx, arg, vulnID, walkID, gomod, gomodSet, jsonOut, uc, walks, graphs, stdout, stderr)
	if err == nil || !jsonOut {
		return err
	}
	// A --json run that refuses still has something to say, and it was saying it
	// on stderr alone: stdout was EMPTY for every coordinate the store holds no
	// verdict for. A consumer reading stdout could not tell that from a crash, so
	// the refusal is published in the shape the surface's other answers take,
	// with the same exit code as before. The message is the one the text surface
	// prints, so the two cannot drift.
	if encErr := writeReachabilityRefusalJSON(stdout, arg, vulnID, err); encErr != nil {
		return encErr
	}
	return err
}

// reachabilityRefusalJSON is a refusal published as data.
//
// It carries no reachability_state. There is no verdict to render, and putting a
// word in that field is precisely the false stand-down every refusal on this
// surface exists to prevent — an absent answer is not "not affected".
type reachabilityRefusalJSON struct {
	Module  string `json:"module"`
	Version string `json:"version,omitempty"`
	VulnID  string `json:"vuln_id"`
	// Answered is always false. It is emitted rather than implied by the absent
	// verdict so a consumer can branch on one key instead of on which keys are
	// missing.
	Answered bool `json:"answered"`
	// Refusal is the operator-facing sentence, verbatim, including the remedy it
	// names. A machine reader gets the same words as a human one.
	Refusal string `json:"refusal"`
}

// writeReachabilityRefusalJSON publishes a refusal on stdout.
func writeReachabilityRefusalJSON(stdout io.Writer, arg, vulnID string, refusal error) error {
	out := reachabilityRefusalJSON{Module: arg, VulnID: vulnID, Refusal: refusal.Error()}
	if coord, perr := parseCoordinate(arg); perr == nil {
		out.Module, out.Version = coord.Path(), coord.Version()
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encoding reachability refusal: %w", err)
	}
	return nil
}

// runVulnReachabilityQuery is the query itself. It is separate from the function
// above only so that every one of its refusals reaches the --json publisher,
// rather than each return site having to remember.
func runVulnReachabilityQuery(
	ctx context.Context,
	arg, vulnID, walkID, gomod string,
	gomodSet, jsonOut bool,
	uc QueryVulnUseCase,
	walks QueryWalksUseCase,
	graphs QueryCallGraphUseCase,
	stdout, stderr io.Writer,
) (retErr error) {
	coord, err := parseCoordinate(arg)
	if err != nil {
		return fmt.Errorf("invalid coordinate %q: %w", arg, err)
	}

	anchor, anchored, err := resolveVulnFrameAnchor(ctx, walks, walkID, gomod, gomodSet)
	if err != nil {
		return err
	}

	// Every generation is read, not one frame-blind composition, because which
	// record answers this question is a question about analysis frames and such a
	// composition has none: it ranks an isolated scan against a consumer-rooted one on
	// call-graph completeness, a rung the isolated scan always wins. See
	// vuldomain.ComposeForConsumer.
	var (
		rec      vuldomain.VulnerabilityRecord
		aside    vuldomain.VulnerabilityRecord
		hasAside bool
		found    bool
		// Generations this build cannot reproduce: left out of the selection and
		// stated beside the answer, or inside any refusal. An altered row still
		// refuses.
		setAside setAsideRows
	)
	defer func() { retErr = setAside.annotate(retErr) }()
	if anchored {
		// Anchored: the walk's candidates, ranked within the walk's own frame.
		// The candidate set spans every frame of that generation, so ranking it
		// blind is what answered a corteza question from a langchaingo scan.
		candidates, cerr := uc.ListRecordsForModuleInWalk(ctx, coord, localVulnPipelineVersion, anchor.walkID)
		if cerr = setAside.take(cerr); cerr != nil {
			return fmt.Errorf("getting vulnerability record: %w", cerr)
		}
		var serr error
		rec, aside, hasAside, found, serr = selectAnchoredRecord(candidates, coord, anchor,
			fmt.Sprintf("kanonarion reachability %s --vuln %s", coord, vulnID))
		if serr != nil {
			return serr
		}
		if !found && len(setAside) > 0 {
			return setAside.noServable(coord, "re-scan with this build to write one it can: kanonarion vuln-scan "+anchor.walkID)
		}
		if !found {
			// Refused rather than answered from a neighbouring frame, and refused
			// here rather than falling through to "the module has not been
			// vuln-scanned" — which would be false about a walk whose candidates
			// exist and simply answer someone else's question.
			return frameRecordAbsence(coord, anchor, candidates)
		}
	} else {
		var uerr error
		rec, aside, hasAside, found, uerr = selectUnanchoredRecord(ctx, uc, walks, coord, vulnID, &setAside)
		if uerr != nil {
			return uerr
		}
	}

	res, verr := vulnReachabilityVerdict(coord, rec, found, vulnID, newRouteRootFunc(ctx, graphs, rec), isolatedAsideFor(aside, hasAside, vulnID))
	if verr != nil {
		return verr
	}
	res.SetAside = setAside.json()

	if jsonOut {
		res.CallGraphSetAside = storeSetAside.take().json()
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return fmt.Errorf("encoding reachability result: %w", err)
		}
		return nil
	}

	setAside.write(stderr)
	writeFrameAnchorNotice(stdout, anchor, anchored)
	printVulnReachability(stdout, res)
	return nil
}

// selectUnanchoredRecord picks the record answering a question no walk
// anchors: refused when two consumers' frames both hold one.
func selectUnanchoredRecord(ctx context.Context, uc QueryVulnUseCase, walks QueryWalksUseCase, coord coordinate.ModuleCoordinate, vulnID string, setAside *setAsideRows) (rec, aside vuldomain.VulnerabilityRecord, hasAside, found bool, _ error) {
	recs, lerr := uc.ListRecordsForModule(ctx, coord, localVulnPipelineVersion)
	if lerr = setAside.take(lerr); lerr != nil {
		return rec, aside, hasAside, found, fmt.Errorf("getting vulnerability record: %w", lerr)
	}
	// Two consumers' builds, one coordinate, no flag naming which: the store
	// holds two true answers and this question distinguishes neither.
	if frames := consumerFrames(recs, coord); len(frames) > 1 {
		return rec, aside, hasAside, found, ambiguousFrameRefusal(
			fmt.Sprintf("kanonarion reachability %s --vuln %s", coord, vulnID), coord, frames)
	}
	var cerr error
	rec, aside, hasAside, found, cerr = selectConsumerRecord(recs, coord)
	if cerr != nil {
		return rec, aside, hasAside, found, fmt.Errorf("getting vulnerability record: %w", cerr)
	}
	if !found && len(*setAside) > 0 {
		return rec, aside, hasAside, found, setAside.noServable(coord, remedyScanModule(coord).String())
	}
	if !found {
		// "The module has not been vuln-scanned" is the strongest of this
		// command's absences, and the read above cannot see past its own
		// pipeline version — so it said that about coordinates the store had
		// scanned sixteen times. Asked here rather than in the classifier,
		// which is pure and holds no store.
		if serr := supersededVulnRefusal(ctx, uc, walks, coord); serr != nil {
			return rec, aside, hasAside, found, serr
		}
	}
	return rec, aside, hasAside, found, nil
}

// selectConsumerRecord picks the record that answers a consumer's reachability
// question about coord, and the isolated-frame record it declined to answer
// from. found is false when the ledger holds nothing for the coordinate at all.
//
// The empty group is answered here rather than propagated as the domain's
// "nothing to compose" error: an unscanned module is an absence the caller
// already reports (with the command that fixes it), not a fault. Any other
// composition error, such as two toolchains disagreeing, is returned: read as
// found, it served an empty record as the verdict.
func selectConsumerRecord(recs []vuldomain.VulnerabilityRecord, coord coordinate.ModuleCoordinate) (vuldomain.VulnerabilityRecord, vuldomain.VulnerabilityRecord, bool, bool, error) {
	if len(recs) == 0 {
		return vuldomain.VulnerabilityRecord{}, vuldomain.VulnerabilityRecord{}, false, false, nil
	}
	rec, aside, hasAside, err := vuldomain.ComposeForConsumer(recs, coord)
	if err != nil {
		return vuldomain.VulnerabilityRecord{}, vuldomain.VulnerabilityRecord{}, false, false, fmt.Errorf("composing vulnerability record for %s: %w", coord, err)
	}
	return rec, aside, hasAside, true, nil
}

// isolatedAside is what an isolated-frame record says about the queried
// advisory, carried beside an answer drawn from a consumer-rooted record.
//
// It is reported, and it is never the answer. An isolated scan builds the module
// as its own main module and asks whether that build reaches the vulnerable
// symbol; a consumer's question is whether their build does. Serving the first
// as the second is the false stand-down this type exists to stop, so the verdict
// travels with the frame that produced it, labelled, in its own field.
type isolatedAside struct {
	ReachabilityState string `json:"reachability_state"`
	Confidence        string `json:"confidence,omitempty"`
	Method            string `json:"method,omitempty"`
	Fidelity          string `json:"fidelity,omitempty"`
	// Soundness and SoundnessReason qualify the aside's own negative. It is a
	// verdict like any other and it is published like any other, so it owes the
	// same statement of what was searched to reach it — the more so here, where a
	// reader is being shown two answers and asked to weigh them.
	Soundness       vuldomain.ReachabilitySoundness `json:"soundness"`
	SoundnessReason string                          `json:"soundness_reason,omitempty"`
	ScannedAt       string                          `json:"scanned_at,omitempty"`
}

// isolatedAsideFor renders what the isolated-frame record says about vulnID, or
// nil when there is no isolated record, it never saw the advisory, or it
// recorded no reachability answer — an aside with nothing to say is noise beside
// the answer, and an absent verdict is not one.
func isolatedAsideFor(rec vuldomain.VulnerabilityRecord, has bool, vulnID string) *isolatedAside {
	if !has {
		return nil
	}
	f, ok := findFindingByID(rec.Findings, vulnID)
	if !ok || f.Reachable == nil {
		return nil
	}
	soundness, soundnessReason := vuldomain.NegativeSoundness(f)
	return &isolatedAside{
		// The same derivation the answer beside it uses. Reading the stored bit
		// here would have published the isolated frame's package-level-only finding
		// as "reachable" in the one place a reader is being shown two answers and
		// asked to weigh them.
		ReachabilityState: vuldomain.FindingReachabilityState(f).String(),
		Confidence:        string(f.Reachable.Confidence),
		Method:            f.Reachable.DerivedBy.Analyser.String(),
		Fidelity:          f.Reachable.DerivedBy.Fidelity,
		Soundness:         soundness,
		SoundnessReason:   soundnessReason,
		ScannedAt:         ledgerStamp(rec.ScannedAt),
	}
}

// vulnReachabilityQuery is the curated, snake_case result of a stored-module
// reachability query for a single CVE. Method records which analysis produced
// the verdict so a future probe-based method is reported, not silently mixed in.
type vulnReachabilityQuery struct {
	Module            string   `json:"module"`
	Version           string   `json:"version"`
	VulnID            string   `json:"vuln_id"`
	Aliases           []string `json:"aliases,omitempty"`
	Summary           string   `json:"summary,omitempty"`
	ReachabilityState string   `json:"reachability_state"`
	Confidence        string   `json:"confidence,omitempty"`
	// Method is the analyser that produced the stored answer, read off the
	// answer itself. It used to be the constant "call-graph" on every reply,
	// which mislabelled every govulncheck-derived answer in the store — most of
	// them — as one this tool had computed.
	Method string `json:"method"`
	// Fidelity and Rooting complete the derivation: how well the analyser could
	// see, and what the analysis was rooted at. Without the root a route reads
	// as a property of the module, and it is a property of one build.
	Fidelity string `json:"fidelity,omitempty"`
	Rooting  string `json:"rooting,omitempty"`
	// RootSelection names the rule that chose the traversal's entry points, and
	// is present only where that rule was a fallback: the call graph did not say
	// whether the module builds a command, so the narrow consumer surface was
	// rooted by default. Absent otherwise.
	RootSelection string `json:"root_selection,omitempty"`
	// GraphPipeline is the call-graph pipeline of the graph a call-graph search
	// ran over. Absent on an answer from any other analyser.
	GraphPipeline string `json:"graph_pipeline,omitempty"`
	// CoverageStatus and UnscannableReason are present only when the record's
	// source was not analysed: the answer then comes from the call graph alone,
	// and the gap is stated beside it. Absent on an analysed record.
	CoverageStatus    string `json:"coverage_status,omitempty"`
	UnscannableReason string `json:"unscannable_reason,omitempty"`
	// Soundness states how thorough the search behind a NEGATIVE was, and
	// SoundnessReason names the basis for that rung in the producing analyser's
	// own terms. Both are absent on a reachable verdict: a route is its own
	// evidence, and only an absence needs qualifying.
	//
	// They are derived from the stored answer rather than read off a field a scan
	// wrote, so every record already in a store carries them — see
	// vuldomain.NegativeSoundness.
	//
	// Soundness is never omitted. Its zero value is the empty string, so omitting
	// it made a positive verdict — which HAS no rung, and says so — look identical
	// on the wire to a reply that never derived one. Now that every surface
	// publishing a verdict derives the rung, that is the distinction a consumer
	// comparing two surfaces needs, and it only exists if the key is always there.
	Soundness       vuldomain.ReachabilitySoundness `json:"soundness"`
	SoundnessReason string                          `json:"soundness_reason,omitempty"`
	// Routes are the paths that reach the vulnerable symbol, entry point first,
	// each hop naming its module and version where the analyser knew them.
	Routes []reachabilityRouteOutput `json:"routes,omitempty"`
	// RouteRoot is the classification of the FIRST route's root, repeated here
	// from routes[0].root so a consumer asking "is this a test-only reach" does
	// not have to index into the route list to find out. It is absent when no
	// route was recorded, because a classification of nothing is not a fact.
	//
	// It qualifies the verdict; it never replaces it. A reachable finding whose
	// root is exported-api is still reachable, and naming the root kind is not a
	// statement that anything is exploitable.
	RouteRoot *routeRootOutput `json:"route_root,omitempty"`
	// NegativeSearch is what kanonarion's own read-time call-graph search says
	// about this negative, and it is on the same payload as the verdict because a
	// soundness rung is meaningless without the root set it was made against. It
	// is absent where no search ran — no graph is held for the coordinate, or the
	// graph names none of the advisory's symbols — which is never "searched and
	// found nothing".
	NegativeSearch *negativeSearchOutput `json:"negative_search,omitempty"`
	// IsolatedAside is what an isolated-frame scan of this module says about the
	// same advisory, when the answer above came from a consumer-rooted record and
	// the two frames both hold a verdict. Absent otherwise: an aside beside an
	// answer drawn from the isolated frame itself would be the same record twice.
	IsolatedAside *isolatedAside `json:"isolated_aside,omitempty"`
	// SetAside names the stored generations of this coordinate the read left out
	// because this build cannot reproduce them. Absent when nothing was set aside.
	SetAside []setAsideJSON `json:"set_aside,omitempty"`
	// CallGraphSetAside names the stored call graph generations the graph reads
	// behind this answer left out because this build cannot reproduce them.
	CallGraphSetAside []setAsideJSON `json:"call_graph_set_aside,omitempty"`
	// WithdrawnAt is set only on the withdrawn verdict, and carries the retraction
	// timestamp so the answer states its reason rather than asserting a bare
	// negative the reader has to take on trust.
	WithdrawnAt string `json:"withdrawn_at,omitempty"`
	// Remedy is set only on a not_determined answer from a module-level scan,
	// where it says that no command can settle it yet.
	Remedy    string `json:"remedy,omitempty"`
	ScannedAt string `json:"scanned_at,omitempty"`
}

// negativeSearchOutput is the read-time search's own claims, in the curated
// JSON shape.
//
// It exists so a consumer can see WHICH ROOTING produced the rung beside it.
// ArtifactKind decides how the graph is rooted and was on no read surface at
// all, so a reader could not tell an answer rooted at a library's public API
// from one rooted at every function an application ships — which is exactly the
// difference between a negative that can be confirmed and one that cannot.
//
// EntryPointRoots is emitted even when zero, because zero is the answer "this
// graph named no entry point" and is the reason a clean search did not confirm.
// The two path fields are two claims and are never collapsed: the entry-point
// one decides the rung, the whole-graph one is what the shipped code does.
type negativeSearchOutput struct {
	// NotSearched is why no search stands behind the rung, and is absent where
	// one does. Its presence means every field below it is a zero value because
	// nothing was measured, not because the measurement came back empty — the two
	// were indistinguishable while a skipped search published no object at all.
	NotSearched string `json:"not_searched,omitempty"`
	// TinyGoLowering names the graphs searched that hold none of the calls
	// TinyGo's compiler inserts; absent when none.
	TinyGoLowering      string `json:"tinygo_lowering_unrecorded,omitempty"`
	ArtifactKind        string `json:"artifact_kind"`
	Fidelity            string `json:"fidelity,omitempty"`
	EntryPointRoots     int    `json:"entry_point_roots"`
	EntryPointPathFound bool   `json:"entry_point_path_found"`
	WholeGraphPathFound bool   `json:"whole_graph_path_found"`
	// InRecordedFrame says whether the graph searched is a graph of the build the
	// record was measured in. It decides what a found path may mean and is
	// emitted always, never inferred from the fields above.
	InRecordedFrame bool `json:"in_recorded_frame"`
	// GraphsSearched names the stored call graphs the traversal ran over, so the
	// rung beside it can be checked against the records that produced it. A
	// standard-library answer names two: the consuming build's graph and the
	// standard library's own, joined at the first's external leaves.
	GraphsSearched []string `json:"graphs_searched,omitempty"`
	// NotJoined says why the join could not settle the negative: the build has
	// no graph (naming the command that analyses it), or its entry points reach
	// calls into modules the join does not hold (naming the calls).
	NotJoined string                    `json:"not_joined,omitempty"`
	Routes    []reachabilityRouteOutput `json:"routes,omitempty"`
	// ReflectiveDispatch is the lookup sites the search bound. Where a search ran,
	// its zero counts are evidence — the graph was looked at and holds no such
	// site — which an absent key cannot say, so it is emitted rather than omitted.
	//
	// It is emitted under NotSearched too, on the same terms as every field above
	// it: present, zero, and meaning nothing was measured. NotSearched is the one
	// key that says which of the two a zero here is, and it says it once for the
	// whole object rather than each field carrying its own absence.
	ReflectiveDispatch reflectiveDispatchOutput `json:"reflective_dispatch"`
}

// reflectiveDispatchOutput is the reflective dispatch sites in the graph the
// search ran over, in the curated JSON shape.
//
// The two counts are both here and neither is the other's summary. SiteCount is
// how many lookup sites the graph holds; ReachableSiteCount is how many of those
// sit in code anything the analysis can name as an entry point reaches. Only a
// reachable site adds edges to the search.
//
// A "reflective dispatch site" is a reflective method lookup, or a call to a
// standard-library function that makes one. It is NOT a call into package
// reflect: almost all of those name one callee and bound perfectly.
type reflectiveDispatchOutput struct {
	SiteCount          int `json:"site_count"`
	ReachableSiteCount int `json:"reachable_site_count"`
	// Sites names each one so a reader can go and look. Absent when there are
	// none, which the counts above have already stated.
	Sites []reflectiveDispatchSiteOutput `json:"sites,omitempty"`
}

// reflectiveDispatchSiteOutput is one such call site.
type reflectiveDispatchSiteOutput struct {
	Caller   string `json:"caller"`
	Callee   string `json:"callee"`
	CallSite string `json:"call_site,omitempty"`
	// ReachableFromEntryPoint is emitted on every site, false included: it is the
	// field that says whether the site qualifies anything, and it was derived for
	// every site listed.
	ReachableFromEntryPoint bool `json:"reachable_from_entry_point"`
	// Bound says the site's name set is known, LookupName is that set, and
	// MethodsBound how many methods the search bound the site to.
	Bound        bool   `json:"bound"`
	LookupName   string `json:"lookup_name,omitempty"`
	MethodsBound int    `json:"methods_bound"`
	// NoMethod says why the site bound nothing whatever its names: the frame's
	// TinyGo reflect returns no method. Empty under Go's rule.
	NoMethod string `json:"no_method,omitempty"`
	// binding is the domain's rendering of the above, for the text surface.
	binding string
}

// negativeSearchToOutput renders the search, or nil when none ran.
func negativeSearchToOutput(s *vuldomain.NegativeSearch, classify routeRootFunc) *negativeSearchOutput {
	if s == nil {
		return nil
	}
	out := &negativeSearchOutput{
		NotSearched:         s.NotSearched,
		TinyGoLowering:      s.LoweringGap,
		ArtifactKind:        s.ArtifactKind,
		Fidelity:            s.Fidelity,
		EntryPointRoots:     s.EntryPointRoots,
		EntryPointPathFound: s.PathFound,
		WholeGraphPathFound: s.ShippedCodePathFound,
		InRecordedFrame:     s.InRecordedFrame,
		GraphsSearched:      s.GraphsSearched,
		NotJoined:           s.NotJoined,
		ReflectiveDispatch:  reflectiveDispatchToOutput(s),
	}
	// Every route the search found, from either rooting. A route this tool
	// computed and did not publish is the one outcome a reachability surface must
	// not produce.
	var routes []vuldomain.ReachabilityRoute
	if s.PathFound {
		routes = append(routes, s.Route)
	}
	if s.ShippedCodePathFound {
		routes = append(routes, s.ShippedCodeRoute)
	}
	if s.DispatchPathFound {
		routes = append(routes, s.DispatchRoute)
	}
	out.Routes = routesToOutput(routes, classify)
	return out
}

// reflectiveDispatchToOutput renders the search's reflective dispatch sites.
//
// The reachable count is asked of the domain rather than counted again here, so
// the number beside the list can never disagree with the list.
func reflectiveDispatchToOutput(s *vuldomain.NegativeSearch) reflectiveDispatchOutput {
	out := reflectiveDispatchOutput{
		SiteCount:          len(s.ReflectiveDispatch),
		ReachableSiteCount: s.ReachableReflectiveDispatch(),
	}
	for _, site := range s.ReflectiveDispatch {
		out.Sites = append(out.Sites, reflectiveDispatchSiteOutput{
			Caller:                  site.Caller,
			Callee:                  site.Callee,
			CallSite:                site.CallSite,
			ReachableFromEntryPoint: site.ReachableFromEntryPoint,
			Bound:                   site.Bound,
			LookupName:              site.LookupName,
			MethodsBound:            site.MethodsBound,
			NoMethod:                noMethod(site),
			binding:                 site.Binding(),
		})
	}
	return out
}

// noMethod is a reached TinyGo site's binding, and "" for every other site.
func noMethod(site vuldomain.ReflectiveDispatchSite) string {
	if !site.ReachableFromEntryPoint || !site.ReturnsNoMethod {
		return ""
	}
	return site.Binding()
}

// reachabilityRouteOutput is one route in the curated JSON shape. Versioned
// says whether every hop named its module version: a route from the call-graph
// search never does, and a reader must not take an unversioned route for one
// they can check against their own build.
type reachabilityRouteOutput struct {
	Versioned bool                      `json:"versioned"`
	Frames    []reachabilityFrameOutput `json:"frames"`
	// Root is what sits at this route's entry point, classified against the call
	// graph the answer was computed over. Absent when nothing classified it.
	Root *routeRootOutput `json:"root,omitempty"`
}

// routeRootOutput is one route's root classification in the curated JSON shape.
//
// Reason is emitted beside every kind, not only the unrooted one. The kinds are
// coarse — "ingress" covers a request handler and a package initialiser alike —
// and a consumer that routes on the kind without the reason is drawing a
// distinction the field does not carry.
type routeRootOutput struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
	// ClosureRooted says the route does not begin in the module the analysis was
	// rooted at: the application's own entry points were never analysed, so the
	// hop above this root is missing rather than absent. Emitted on every
	// classification, false included — this object exists only when a root WAS
	// classified, so the flag was always derived and false is its answer.
	ClosureRooted bool `json:"closure_rooted"`
	// NodeID is the call-graph node the classification was read off, so a reader
	// can re-run the measurement.
	NodeID string `json:"node_id,omitempty"`
	// Remedy is the command that would answer what this classification could not.
	Remedy string `json:"remedy,omitempty"`
	// Ancestry is how far this root sits below the nearest entry point. It is
	// absent when nothing was computed, which a consumer must read as "not
	// measured" and never as "no entry point above it".
	Ancestry *rootAncestryOutput `json:"entry_point_ancestry,omitempty"`
}

// rootAncestryOutput is the entry-point distance in the curated JSON shape.
//
// found is always emitted, even when false, because a computed search that
// reached no entry point is a MEASUREMENT — nothing in the analysed graph enters
// this code — and omitting it would make that answer indistinguishable from the
// search never having run. The parent object's absence carries the latter.
type rootAncestryOutput struct {
	Found bool `json:"found"`
	// Hops is the distance from the nearest entry-point ancestor. Zero with
	// found means the root is itself an entry point.
	Hops             int    `json:"hops"`
	EntryPointID     string `json:"entry_point_id,omitempty"`
	EntryPointReason string `json:"entry_point_reason,omitempty"`
	// Weakest is the weakest edge confidence on that path — the caveat the
	// distance carries. A distance read without it is a claim.
	Weakest string `json:"weakest_confidence,omitempty"`
	// ViaReference says at least one hop is a registration rather than a call.
	// It is emitted on every ancestry, false included: this object is built only
	// when the search ran, so false is the measurement "every hop on the path is
	// a call" — the caveat's absence, not the caveat's non-derivation. It is the
	// strongest qualifier a "reachable" verdict carries, and a consumer that
	// cannot see it stated cannot tell a clean chain from an unexamined one.
	ViaReference bool `json:"via_reference"`
	// SearchBound is the hop limit the search used; 0 means unbounded, so
	// found:false is "nothing enters this code" rather than "not within N hops".
	SearchBound int `json:"search_bound"`
}

// rootToOutput renders a classification, or nil when none was computed.
func rootToOutput(root vuldomain.RouteRoot) *routeRootOutput {
	if !root.IsRecorded() {
		return nil
	}
	out := &routeRootOutput{
		Kind:          root.Kind.String(),
		Reason:        root.Reason,
		ClosureRooted: root.ClosureRooted,
		NodeID:        root.NodeID,
		Remedy:        root.Remedy,
	}
	if a := root.Ancestry; a.IsRecorded() {
		out.Ancestry = &rootAncestryOutput{
			Found:            a.Found,
			Hops:             a.Hops,
			EntryPointID:     a.EntryPointID,
			EntryPointReason: a.EntryPointReason,
			Weakest:          a.Weakest,
			ViaReference:     a.ViaReference,
			SearchBound:      a.SearchBound,
		}
	}
	return out
}

// reachabilityFrameOutput is one hop.
//
// Dispatch is how control reached it, as the scan sealed it into the record. It
// is emitted on every hop that states one and omitted on every hop that does
// not, and the omission is the answer "this route does not say" — never "a
// direct call". A machine cannot read the prose the text surface prints beside a
// route, so a hop annotated there and bare here would be a route whose meaning
// depends on which surface you read it from.
type reachabilityFrameOutput struct {
	Module   string                `json:"module,omitempty"`
	Version  string                `json:"version,omitempty"`
	Package  string                `json:"package,omitempty"`
	Receiver string                `json:"receiver,omitempty"`
	Symbol   string                `json:"symbol,omitempty"`
	Dispatch vuldomain.HopDispatch `json:"dispatch,omitzero"`
}

// routesToOutput renders stored routes for the curated JSON shape, classifying
// each route's root as it goes.
//
// Every route is classified, not only the one the text presenter prints. Two
// routes to one symbol can start in entirely different places — a handler and a
// test — and a consumer reading the list must not have to assume they share the
// first one's root.
func routesToOutput(routes []vuldomain.ReachabilityRoute, classify routeRootFunc) []reachabilityRouteOutput {
	if len(routes) == 0 {
		return nil
	}
	out := make([]reachabilityRouteOutput, 0, len(routes))
	for _, r := range routes {
		frames := make([]reachabilityFrameOutput, 0, len(r))
		for _, f := range r {
			frames = append(frames, reachabilityFrameOutput{
				Module: f.ModulePath, Version: f.ModuleVersion,
				Package: f.Package, Receiver: f.Receiver, Symbol: f.Symbol,
				Dispatch: f.Dispatch,
			})
		}
		out = append(out, reachabilityRouteOutput{
			Versioned: r.IsVersioned(),
			Frames:    frames,
			Root:      rootToOutput(classify(r)),
		})
	}
	return out
}

// firstRouteRoot lifts the first route's classification to the reply level.
func firstRouteRoot(routes []reachabilityRouteOutput) *routeRootOutput {
	if len(routes) == 0 {
		return nil
	}
	return routes[0].Root
}

// vulnReachabilityVerdict is the pure classifier (no I/O) so the intent-aware
// distinctions are unit-testable from constructed records. It returns either a
// confident result (reachable / not_reachable / not_affected) for exit 0, or a
// directing error for the cases where the answer is genuinely unknown.
//
// aside is what the isolated frame says about the same advisory, when the record
// being classified came from a consumer-rooted one. It rides along on every
// answer this returns; it is never consulted to reach one.
func vulnReachabilityVerdict(coord coordinate.ModuleCoordinate, rec vuldomain.VulnerabilityRecord, found bool, vulnID string, classify routeRootFunc, aside *isolatedAside) (vulnReachabilityQuery, error) {
	res, err := vulnReachabilityAnswer(coord, rec, found, vulnID, classify, aside)
	if err != nil {
		return vulnReachabilityQuery{}, err
	}
	res.IsolatedAside = aside
	return res, nil
}

// vulnReachabilityAnswer is the classification itself. It is split from the
// function above only so the aside is attached in one place instead of on each
// of the replies below.
func vulnReachabilityAnswer(coord coordinate.ModuleCoordinate, rec vuldomain.VulnerabilityRecord, found bool, vulnID string, classify routeRootFunc, aside *isolatedAside) (vulnReachabilityQuery, error) {
	if classify == nil {
		classify = unclassifiedRoutes
	}
	if !found {
		return vulnReachabilityQuery{}, &exitError{code: ExitNotFound, msg: fmt.Sprintf(
			"no vulnerability record for %s: the module has not been vuln-scanned. %s",
			coord, remedyScanModule(coord))}
	}

	// Whether reachability could have been computed is a coverage question, so it
	// is asked of the coverage axis rather than the collapsed word. A metadata-only
	// record that matched an advisory summarises as Affected, so this switch missed
	// it and the answer fell through to the finding lookup below, which reported
	// "the module was scanned without --reachability" — naming a flag the operator
	// did pass, for a module whose source could never be analysed at all.
	coverage, _ := vuldomain.RecordAxes(rec)
	switch coverage {
	case vuldomain.CoverageFailedScan:
		detail := ""
		if rec.ErrorDetail != "" {
			detail = ": " + rec.ErrorDetail
		}
		return vulnReachabilityQuery{}, fmt.Errorf(
			"%s could not be scanned (ScanFailed)%s; reachability is unknown. %s",
			coord, detail, remedyRescanModule(coord, rec.WalkID))
	case vuldomain.CoverageUnscannable:
		// A call-graph search can answer for a module govulncheck could not
		// analyse; that answer, or the recorded failure of the attempt, is served
		// with the coverage gap beside it. Anything else has no answer to give.
		if f, ok := findFindingByID(rec.Findings, vulnID); !ok || (f.Reachable == nil && !f.ReachabilityAttemptFailed()) {
			detail := ""
			if rec.UnscannableReason != "" {
				detail = ": " + rec.UnscannableReason
			}
			return vulnReachabilityQuery{}, fmt.Errorf(
				"%s is unscannable%s; reachability cannot be determined. %s",
				coord, detail, remedyShowRecord(coord))
		}
	case vuldomain.CoverageAnalysed:
		// Analysed: the findings below are an answer about a module that was read.
	}

	res, err := findingReachabilityAnswer(coord, rec, vulnID, classify, aside)
	if err == nil && coverage == vuldomain.CoverageUnscannable {
		res.CoverageStatus = string(coverage)
		res.UnscannableReason = rec.UnscannableReason
	}
	return res, err
}

// findingReachabilityAnswer answers from the record's findings, once the
// coverage axis has said they can be read.
func findingReachabilityAnswer(coord coordinate.ModuleCoordinate, rec vuldomain.VulnerabilityRecord, vulnID string, classify routeRootFunc, aside *isolatedAside) (vulnReachabilityQuery, error) {
	f, ok := findFindingByID(rec.Findings, vulnID)
	if !ok {
		// Genuine zero: the scan ran and this CVE is not among its findings.
		return vulnReachabilityQuery{
			Module:            coord.Path(),
			Version:           coord.Version(),
			VulnID:            vulnID,
			ReachabilityState: verdictNotAffected,
			// No Method: this reply is a statement about the advisory set, not the
			// output of a reachability analyser. Naming one would attribute an
			// answer to an instrument that was never consulted.
			Method:    reachabilityMethodNone,
			ScannedAt: ledgerStamp(rec.ScannedAt),
		}, nil
	}

	// One reading, shared with every other surface that publishes this finding's
	// reachability answer. The order of its tests is the order this function
	// applied inline before it was extracted, and the branches below follow it.
	state := vuldomain.FindingReachabilityState(f)

	// The retraction is answered before reachability is consulted, because it makes
	// the reachability question moot: whether anything calls the symbol does not
	// matter for an advisory that no longer stands, and the two directing errors
	// below would otherwise send the operator to compute a call graph for it.
	if state == vuldomain.StateWithdrawn {
		return vulnReachabilityQuery{
			Module:            coord.Path(),
			Version:           coord.Version(),
			VulnID:            f.ID,
			Aliases:           f.Aliases,
			Summary:           f.Summary,
			ReachabilityState: verdictWithdrawn,
			// No Method, for the reason given on the not-affected reply above: a
			// retraction is read off the advisory, not computed.
			Method:      reachabilityMethodNone,
			WithdrawnAt: f.WithdrawnAt.UTC().Format(time.RFC3339),
			ScannedAt:   ledgerStamp(rec.ScannedAt),
		}, nil
	}

	// A nil Reachable is asked WHY before it is explained. It has more than one
	// cause, and the record is the only thing that can say which: attributing it to
	// a missing flag when the flag was passed and the analysis failed sends the
	// operator to re-run a command that already ran, and buries the failure the
	// message exists to surface.
	if state == vuldomain.StateNotComputed {
		return vulnReachabilityQuery{}, fmt.Errorf(
			"reachability was requested for %s in %s and could not be computed: %s\nThe scan recorded the attempt. Re-run the same scan once that cause is resolved — a per-module re-run would root the analysis at %s rather than at the project, and would not reproduce the route this scan was asked for",
			f.ID, coord, f.ReachabilityNote, coord.Path())
	}

	if state == vuldomain.StateNotAnalysed {
		return vulnReachabilityQuery{}, nilReachabilityRefusal(coord, rec, f, aside)
	}

	// The undetermined-confidence diagnostic sends the operator to compute a call
	// graph, so the state ordering answers package_level_only ahead of it: no
	// graph resolves a symbol the advisory never named, and the scan that produced
	// this record did run.
	moduleLevel := f.Reachable != nil && f.Reachable.DerivedBy.Fidelity == string(vuldomain.ScanModeModule)
	if state == vuldomain.StateNotDetermined && !moduleLevel {
		return vulnReachabilityQuery{}, fmt.Errorf(
			"reachability for %s in %s is undetermined: the call graph was unavailable during the scan. %s",
			f.ID, coord, remedyRebuildGraphThenRescan(coord, rec.WalkID))
	}

	// reachable, not_reachable and package_level_only take one reply. They differ
	// in the word and in nothing else — the route, the rung, the instrument and
	// the frame are reported the same way for all three — and while
	// package_level_only was built in its own branch the two constructions were
	// free to drift.
	routes := routesToOutput(f.Reachable.Routes, classify)
	// Empty on the positive: NegativeSoundness states a rung only where there is
	// an absence to qualify, and a route answers its own soundness question.
	soundness, soundnessReason := vuldomain.NegativeSoundness(f)
	// A TinyGo frame's artefact is not linked by go build, so the probe's
	// confirmed absence is not on offer there.
	if !declaredTinyGo.Declared() && vuldomain.LocalProbeSettles(f) {
		soundnessReason += vuldomain.LocalProbeClause
	}
	remedy, search := "", negativeSearchToOutput(f.NegativeSearch, classify)
	if moduleLevel {
		// A read-time search over the host's graphs names remedies that search
		// another frame, so none is published beside a module-level answer.
		remedy, search = tinyGoGraphRemedy, nil
	}
	return vulnReachabilityQuery{
		Remedy:            remedy,
		Module:            coord.Path(),
		Version:           coord.Version(),
		VulnID:            f.ID,
		Aliases:           f.Aliases,
		Summary:           f.Summary,
		ReachabilityState: state.String(),
		Confidence:        string(f.Reachable.Confidence),
		Method:            f.Reachable.DerivedBy.Analyser.String(),
		Fidelity:          f.Reachable.DerivedBy.Fidelity,
		Rooting:           f.Reachable.DerivedBy.Rooting.String(),
		RootSelection:     f.Reachable.DerivedBy.RootSelection,
		GraphPipeline:     f.Reachable.DerivedBy.GraphPipeline,
		Soundness:         soundness,
		SoundnessReason:   soundnessReason,
		Routes:            routes,
		RouteRoot:         firstRouteRoot(routes),
		NegativeSearch:    search,
		ScannedAt:         ledgerStamp(rec.ScannedAt),
	}, nil
}

// nilReachabilityRefusal names the cause of a finding that carries no
// reachability answer, reading it off the record rather than assuming one.
//
// There is more than one cause and they take opposite remedies, so a message
// that assumes is worse than no message at all. This one asserted the module had
// been "scanned without --reachability" for every nil answer. For a module whose
// newest scan was rooted at ITSELF that claim is contradicted by the record it
// was printed from: the scan did run with --reachability, and the finding has no
// route because a module rooted at itself is the analysis's own main module —
// version-range advisory matching never fires on a main module, so the finding
// is attributed by coordinate, and there is no consumer above it for a route to
// start from. Re-running the named remedy produced the identical refusal, whose
// stated cause was by then demonstrably false.
//
// The absence itself is correct in that case: declining to name a route is the
// tool refusing to fabricate one. Only the explanation was wrong.
func nilReachabilityRefusal(coord coordinate.ModuleCoordinate, rec vuldomain.VulnerabilityRecord, f vuldomain.VulnerabilityFinding, aside *isolatedAside) error {
	// Answered first, because it is the one cause no rooting and no re-run can
	// change. The reachability leg skips a finding that carries no symbols to
	// search for, leaving the same nil answer and the same empty note as an
	// unrequested one — so this record too was being reported as a missing flag,
	// for a question that had no target whichever flags were passed.
	if f.AdvisoryNamesNoSymbols {
		return fmt.Errorf(
			"no symbol-level reachability for %s in %s: the advisory names no symbols for this module path, so there was never a symbol to search for — the module is affected at package level and no flag or re-scan changes that. %s",
			f.ID, coord, remedyShowRecord(coord))
	}
	if rec.Rooting.IsRootedAt(coord) {
		return fmt.Errorf(
			"no reachability route for %s in %s: the scan WAS run with reachability, but it was rooted at %s — the module is its own root, so no consumer entry point exists for a route to start from and none is fabricated. %s",
			f.ID, coord, rec.Rooting.RootTarget(), remedyProjectRooted())
	}
	// The isolated frame HAS a verdict and it is deliberately not being served.
	// Saying so is the whole point of the refusal: without it the operator reads
	// "reachability was not computed" for a module the tool holds a confident
	// not-reachable on, goes looking for it, finds it, and concludes the refusal
	// was a bug. The verdict is named and its frame is named with it, so what is
	// being declined is the transfer across the frame boundary, not the evidence.
	if aside != nil {
		return fmt.Errorf(
			"no reachability answer for %s in %s in the frame that was asked about: the best-founded analysis in a consumer frame (%s) recorded no route, and the answer is not taken from the isolated-frame scan of %s (%s at confidence %s, by %s), which asks whether the module reaches its own vulnerable code when built alone — a different question, and not evidence about the build that consumes it. %s",
			f.ID, coord, rec.Rooting.String(), coord.Path(), aside.ReachabilityState, aside.Confidence, aside.Method, remedyProjectRooted())
	}
	return fmt.Errorf(
		"reachability was not computed for %s in %s (the module was scanned without --reachability). %s",
		f.ID, coord, remedyRebuildGraphThenRescan(coord, rec.WalkID))
}

// findFindingByID matches a vulnerability ID against each finding's primary ID
// and its aliases, case-insensitively (GO-, CVE-, GHSA- IDs are referenced
// interchangeably).
func findFindingByID(findings []vuldomain.VulnerabilityFinding, vulnID string) (vuldomain.VulnerabilityFinding, bool) {
	for _, f := range findings {
		if strings.EqualFold(f.ID, vulnID) {
			return f, true
		}
		for _, a := range f.Aliases {
			if strings.EqualFold(a, vulnID) {
				return f, true
			}
		}
	}
	return vuldomain.VulnerabilityFinding{}, false
}

// derivationLine renders the instrument, how well it could see and what it was
// rooted at, for the one-line summary.
func derivationLine(res vulnReachabilityQuery) string {
	var parts []string
	// Soundness leads, because on a negative it is the field that decides whether
	// the answer may be acted on at all. Confidence says how sure the verdict is;
	// soundness says what was searched, and an operator who is about to NOT
	// upgrade is asking the second question.
	if res.Soundness != vuldomain.SoundnessNotStated {
		parts = append(parts, "soundness: "+res.Soundness.String())
	}
	parts = append(parts, "by: "+res.Method)
	if res.Fidelity != "" {
		parts = append(parts, "fidelity: "+res.Fidelity)
	}
	if res.GraphPipeline != "" {
		parts = append(parts, "call-graph pipeline: "+res.GraphPipeline)
	}
	if res.Rooting != "" {
		parts = append(parts, "rooted at: "+res.Rooting)
	}
	// Last, and in full. It is labelled because the line already says "rooted at",
	// which is the analysis FRAME; this is which functions the traversal started
	// from, and the two must not read as one clause.
	if res.RootSelection != "" {
		parts = append(parts, "root selection: "+res.RootSelection)
	}
	return strings.Join(parts, ", ")
}

// printRoute prints the first stored route, hop by hop, and says plainly when
// the hops carry no versions — an unversioned route cannot be checked against
// another build, and a reader who assumes it can will draw the wrong conclusion
// about their own.
func printRoute(stdout io.Writer, res vulnReachabilityQuery) {
	if len(res.Routes) == 0 {
		return
	}
	r := res.Routes[0]
	label := "  route (entry point first):"
	if !r.Versioned {
		label = "  route (entry point first; hops carry no module version, so it cannot be checked against another build):"
	}
	_, _ = fmt.Fprintln(stdout, label)
	annotated := routeStatesDispatch(r.Frames)
	if !annotated {
		_, _ = fmt.Fprintln(stdout, "    (no hop on this route says how control reached it: the route was stored before the "+
			"dispatch annotation was recorded, so no hop here is a direct call unless a re-scan says so)")
	}
	for _, f := range r.Frames {
		_, _ = fmt.Fprintf(stdout, "    %s\n", frameLine(f))
		if annotated {
			_, _ = fmt.Fprintf(stdout, "      reached by: %s\n", hopDispatchLine(f.Dispatch))
		}
	}
	printRouteRoot(stdout, r.Root)
	if len(res.Routes) > 1 {
		_, _ = fmt.Fprintf(stdout, "    (%d further route(s) recorded)\n", len(res.Routes)-1)
	}
}

// printRouteRoot prints the evidence behind the root tag on the verdict line.
//
// The kind is on the verdict line so it cannot be missed; the reason is here,
// under the route it describes, because that is where a reader checks it. Both
// are needed: the kind alone is a label, and a label is what turns a measurement
// into a verdict.
func printRouteRoot(stdout io.Writer, root *routeRootOutput) {
	if root == nil {
		return
	}
	_, _ = fmt.Fprintf(stdout, "  root: %s — %s\n", root.Kind, root.Reason)
	if root.NodeID != "" {
		_, _ = fmt.Fprintf(stdout, "    node: %s\n", root.NodeID)
	}
	if a := root.Ancestry; a != nil {
		_, _ = fmt.Fprintf(stdout, "    entry-point distance: %s\n", ancestryLine(a))
	}
	if root.ClosureRooted {
		_, _ = fmt.Fprintln(stdout, "    closure-rooted: the route does not begin in the module the analysis was rooted at, so the application's own entry points were not analysed")
	}
	if root.Remedy != "" {
		_, _ = fmt.Fprintf(stdout, "    to go further: %s\n", root.Remedy)
	}
}

// printSoundness prints the basis behind the rung on the verdict line.
//
// The rung is on the verdict line so it cannot be missed; the reason is here,
// because a rung alone is a label and a label is what turns a measurement into a
// verdict. Nothing is printed for a positive: NegativeSoundness states no rung
// there, and an operator reading a route does not need to be told the route was
// found by finding it.
func printSoundness(stdout io.Writer, res vulnReachabilityQuery) {
	if res.Soundness == vuldomain.SoundnessNotStated || res.SoundnessReason == "" {
		return
	}
	_, _ = fmt.Fprintf(stdout, "  soundness: %s — %s\n", res.Soundness, res.SoundnessReason)
}

// printReflectiveDispatch prints the lookup sites the read-time search bound.
//
// It prints under a negative because that is the verdict it qualifies — or, far
// more often, declines to qualify. A reflective dispatch site is a reflective
// method lookup, or a call to a standard-library function that makes one. The
// search went past each reachable one whose name set is known, and an unknown
// one holds the rung at unconfirmed.
//
// Three things are said, in this order, because each is useless without the one
// before it. How many sites there are. How many of those anything the analysis
// can name as an entry point actually reaches — a site nothing reaches cannot be
// on a route INTO this module, and saying only the first number would make a
// negative look weaker for no reason. Then the sites themselves, so a reader can
// go and look rather than take the count on trust.
//
// A search that never ran prints nothing at all. There is a difference between
// "the graph holds none" and "no graph was searched", and the second is already
// stated on the rung above.
func printReflectiveDispatch(stdout io.Writer, search *negativeSearchOutput) {
	if search == nil || search.NotSearched != "" {
		return
	}
	d := search.ReflectiveDispatch
	if d.SiteCount == 0 {
		_, _ = fmt.Fprintln(stdout,
			"  reflective dispatch: none — the graph searched holds no reflective method lookup and no call to a standard-library function that makes one")
		return
	}
	_, _ = fmt.Fprintf(stdout, "  reflective dispatch: %d %s a method up by reflection, %s\n",
		d.SiteCount, pluralise(d.SiteCount, "call site that looks", "call sites that look"), reachableSitesPhrase(d.ReachableSiteCount))
	for _, site := range d.Sites {
		where := ""
		if site.CallSite != "" {
			where = " at " + site.CallSite
		}
		_, _ = fmt.Fprintf(stdout, "    %s -> %s%s — %s\n",
			site.Caller, site.Callee, where, reachableSiteNote(site))
	}
}

// reachableSitesPhrase states how many of the sites are reachable, and what that
// means for the negative printed above it.
func reachableSitesPhrase(reachable int) string {
	if reachable == 0 {
		return "none of them reachable from an entry point the analysis can name — none can be on a route into this module, so the search added nothing for them"
	}
	return strconv.Itoa(reachable) + " of them " + pluralise(reachable, "is", "are") +
		" reachable from an entry point the analysis can name"
}

// reachableSiteNote says which of the two a single site is, and what a
// reachable one was bound to.
func reachableSiteNote(site reflectiveDispatchSiteOutput) string {
	if !site.ReachableFromEntryPoint {
		return "not reachable from any entry point the analysis can name"
	}
	return "reachable from an entry point, " + site.binding
}

// frameLine renders one hop, omitting the parts the analyser could not supply.
func frameLine(f reachabilityFrameOutput) string {
	var b strings.Builder
	if f.Module != "" {
		b.WriteString(f.Module)
		if f.Version != "" {
			b.WriteString("@")
			b.WriteString(f.Version)
		}
		b.WriteString(" ")
	}
	if f.Package != "" && f.Package != f.Module {
		b.WriteString(f.Package)
		b.WriteString(".")
	}
	if f.Receiver != "" {
		b.WriteString("(")
		b.WriteString(f.Receiver)
		b.WriteString(").")
	}
	b.WriteString(f.Symbol)
	return strings.TrimSpace(b.String())
}

// printIsolatedAside prints what the isolated frame said, under the answer and
// visibly subordinate to it.
//
// It is printed rather than dropped because the two frames disagreeing is itself
// information — on the store this was measured against, the isolated scan said
// NOT reachable while the consumer's build carried a route to the symbol — and a
// reader who has seen the isolated verdict elsewhere is owed the reason it is not
// the headline.
func printIsolatedAside(stdout io.Writer, aside *isolatedAside) {
	if aside == nil {
		return
	}
	_, _ = fmt.Fprintf(stdout,
		"  isolated frame (a different question — the module built alone, not the build that consumes it): %s [confidence: %s, soundness: %s, by: %s]\n",
		aside.ReachabilityState, aside.Confidence, aside.Soundness, aside.Method)
}

func printVulnReachability(stdout io.Writer, res vulnReachabilityQuery) {
	coord := res.Module + "@" + res.Version
	switch res.ReachabilityState {
	case verdictReachable:
		// The root tag rides on the verdict line rather than under the route,
		// because one of its five values is a warning: a test-scope root read as a
		// production reach is the misreading this classification exists to prevent,
		// and a line further down is a line that gets skipped.
		_, _ = fmt.Fprintf(stdout, "%s is REACHABLE in %s [confidence: %s, %s]%s\n",
			res.VulnID, coord, res.Confidence, derivationLine(res), rootTagFromOutput(res.RouteRoot))
		printRoute(stdout, res)
	case verdictNotReachable:
		// The derivation is printed on the negative too. "Not reachable" from a
		// metadata-only graph and from a built one are different claims, and the
		// negative is the one an operator acts on by NOT upgrading.
		_, _ = fmt.Fprintf(stdout, "%s affects %s but is NOT reachable [confidence: %s, %s]\n", res.VulnID, coord, res.Confidence, derivationLine(res))
		printSoundness(stdout, res)
		printReflectiveDispatch(stdout, res.NegativeSearch)
	case verdictPackageLevelOnly:
		// Says plainly that the module IS affected, then that the question of
		// whether the vulnerable code runs has no answer here and why. The route is
		// printed if one somehow exists, so the reply never hides evidence it holds.
		_, _ = fmt.Fprintf(stdout, "%s affects %s at PACKAGE level; symbol-level reachability is not determined — the advisory names no symbols for this module path [confidence: %s, %s]%s\n",
			res.VulnID, coord, res.Confidence, derivationLine(res), rootTagFromOutput(res.RouteRoot))
		printSoundness(stdout, res)
		printRoute(stdout, res)
	case verdictNotDetermined:
		_, _ = fmt.Fprintf(stdout, "%s affects %s; reachability is NOT DETERMINED [confidence: %s, %s]\n", res.VulnID, coord, res.Confidence, derivationLine(res))
		printSoundness(stdout, res)
		_, _ = fmt.Fprintf(stdout, "  remedy: %s\n", res.Remedy)
	case verdictNotAffected:
		_, _ = fmt.Fprintf(stdout, "%s is not affected by %s (scanned %s)\n", coord, res.VulnID, res.ScannedAt)
	case verdictWithdrawn:
		_, _ = fmt.Fprintf(stdout, "%s was WITHDRAWN upstream %s — %s is not affected by it (scanned %s)\n",
			res.VulnID, res.WithdrawnAt, coord, res.ScannedAt)
	}
	printIsolatedAside(stdout, res.IsolatedAside)
	if res.CoverageStatus != "" {
		_, _ = fmt.Fprintf(stdout, "  coverage: %s — govulncheck did not analyse this module's source (%s); the answer above is from kanonarion's call graph alone\n",
			res.CoverageStatus, res.UnscannableReason)
	}
}

func runLocalReachability(ctx context.Context, dir string, stdout, stderr io.Writer) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolving path %q: %w", dir, err)
	}
	out, err := runLocalReachabilityInner(ctx, abs, stderr)
	if err != nil {
		return err
	}
	if err := renderLocalReachability(stdout, out, jsonOut); err != nil {
		return err
	}
	if coversNoModule(out.Coverage) {
		// Exit 0 would read as a clear build. Nothing was analysed, which is the
		// store lacking the records, so the answer is printed and the exit says so.
		msg := noModuleCoveredLine
		if out.Coverage.UncoveredRemedy != "" {
			msg += ". " + out.Coverage.UncoveredRemedy
		}
		return &exitError{code: ExitNotFound, msg: msg}
	}
	return nil
}

// noModuleCoveredLine closes a probe that covered none of the build's modules.
const noModuleCoveredLine = "no module of this build is covered, so this answer speaks about none of them"

// coversNoModule reports a probe of a build with modules that covered none.
func coversNoModule(c reachabilityCoverage) bool {
	return c.BuildModules > 0 && c.CoveredModules == 0
}

// renderLocalReachability writes the local probe in the format the caller asked
// for: text unless --json, like every sibling invocation of this command.
//
// It used to write JSON either way, so an operator following the documented
// 'kanonarion reachability --local .' example got a document where the
// stored-query mode prints prose — and the rung behind each verdict, which the
// prose states in full, had nowhere to be read.
func renderLocalReachability(stdout io.Writer, out reachabilityOutput, asJSON bool) error {
	if !asJSON {
		return printLocalReachability(stdout, out)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding reachability result: %w", err)
	}
	if _, err := fmt.Fprintf(stdout, "%s\n", raw); err != nil {
		return fmt.Errorf("writing reachability result: %w", err)
	}
	return nil
}

// localVerdictLabel renders a local probe verdict with the rung behind it.
//
// The rung is on the verdict itself rather than a line below, because the
// verdict is what a reader acts on and a negative without it reads as an
// all-clear. Nothing is appended where no rung is stated: a present symbol is
// its own evidence and an undetermined verdict has no absence to qualify.
func localVerdictLabel(f reachabilityFinding) string {
	if f.Soundness == "" || f.Soundness == vuldomain.SoundnessNotStated.String() {
		return f.ReachabilityState
	}
	return f.ReachabilityState + " — " + f.Soundness
}

// printLocalReachability renders the local probe as prose.
//
// It leads with what the answer was drawn from, because the probe's coverage is
// the part a reader cannot reconstruct from the findings: a module absent from
// the list below was either cleared or never looked at, and only the coverage
// block tells the two apart.
func printLocalReachability(stdout io.Writer, r reachabilityOutput) error {
	w := &errWriter{w: stdout}
	printLocalHeader(w, r)
	printLocalCoverage(w, r.Coverage)
	if len(r.Modules) == 0 {
		closing := "no affected modules in the analysed build"
		if coversNoModule(r.Coverage) {
			closing = noModuleCoveredLine
		}
		w.printf("\n%s\n", closing)
		return w.err
	}
	w.printf("\nfindings:\n")
	for _, m := range r.Modules {
		w.printf("  %s@%s%s\n", m.Path, m.Version, replacesNote(m.Replaces))
		for _, f := range m.Findings {
			printLocalFinding(w, f)
		}
	}
	return w.err
}

// printLocalHeader states what the answer was drawn from: the tree, its frame,
// the snapshot, the probe and its builder, and the seed.
func printLocalHeader(w *errWriter, r reachabilityOutput) {
	w.printf("local reachability probe of %s\n", r.Root)
	w.printf("  module:    %s\n", r.ModulePath)
	if r.Frame != nil {
		w.printf("  frame:     %s\n", r.Frame.Text)
	}
	w.printf("  snapshot:  %s taken %s\n", r.VersionID, r.Coverage.SnapshotTakenAt)
	switch {
	case r.ProbeKind != "" && r.ProbeBuilder != "":
		w.printf("  probe:     %s, built by %s\n", r.ProbeKind, r.ProbeBuilder)
	case r.ProbeKind != "":
		w.printf("  probe:     %s\n", r.ProbeKind)
	}
	if r.SeedRestriction != "" {
		w.printf("  seed:      %s\n", r.SeedRestriction)
	}
	for _, a := range r.SeedSetAside {
		w.printf("  set aside: %s\n", a)
	}
	if r.Notice != "" {
		w.printf("  notice:    %s\n", r.Notice)
	}
}

// printLocalFinding prints one finding with the rung, reason and evidence
// behind it.
func printLocalFinding(w *errWriter, f reachabilityFinding) {
	aliases := ""
	if len(f.Aliases) > 0 {
		aliases = " (" + strings.Join(f.Aliases, ", ") + ")"
	}
	w.printf("    %s%s [%s, by: %s]: %s\n",
		f.CVEID, aliases, localVerdictLabel(f), verdictSourceLabel(f.StateSource), f.Summary)
	// The reason under the rung, for the reason printSoundness gives on the
	// stored-query surface: a rung alone is a label, and a label is what
	// turns a measurement into a verdict.
	if f.SoundnessReason != "" {
		w.printf("      soundness: %s — %s\n", f.Soundness, f.SoundnessReason)
	}
	if f.Reason != "" {
		w.printf("      basis:     %s\n", f.Reason)
	}
	if len(f.MatchedSymbols) > 0 {
		w.printf("      symbols:   %s\n", strings.Join(f.MatchedSymbols, ", "))
	}
	if len(f.MatchedBinaries) > 0 {
		w.printf("      binaries:  %s\n", strings.Join(f.MatchedBinaries, ", "))
	}
}

// printLocalCoverage states what the probe covered: the build's modules, the
// binaries probed, the modules the answer does not speak about, and the exported
// declarations a library harness left out.
func printLocalCoverage(w *errWriter, c reachabilityCoverage) {
	w.printf("\ncoverage: %d build module(s), %d queried, %d covered, %d with findings\n",
		c.BuildModules, c.QueriedModules, c.CoveredModules, c.ModulesWithFindings)
	for _, b := range c.ProbedBinaries {
		if b.BuildError != "" {
			w.printf("  binary not probed: %s — %s\n", b.ImportPath, b.BuildError)
			continue
		}
		w.printf("  binary probed:     %s\n", b.ImportPath)
	}
	for _, r := range c.Replaced {
		w.printf("  replacement:       %s@%s replaces %s\n", r.Path, r.Version, r.Replaces)
	}
	if len(c.UncoveredModules) > 0 {
		w.printf("  uncovered (%d) — this answer does not speak about them:\n", len(c.UncoveredModules))
		for _, u := range c.UncoveredModules {
			w.printf("    %s@%s — %s\n", u.Path, u.Version, u.Reason)
		}
	}
	if c.UncoveredRemedy != "" {
		w.printf("  to widen the answer: %s\n", c.UncoveredRemedy)
	}
	if len(c.HarnessOmitted) > 0 {
		w.printf("  harness omitted (%d) — exported declarations not in the library harness:\n", len(c.HarnessOmitted))
		for _, o := range c.HarnessOmitted {
			w.printf("    %s — %s\n", o.Symbol, o.Reason)
		}
	}
}

// verdictSourceLabel names the instrument behind a local verdict, and says so
// when there was none. An empty source is what an undetermined verdict carries,
// and printing it blank would read as an instrument whose name was lost.
func verdictSourceLabel(src string) string {
	if src == "" {
		return "no signal available"
	}
	return src
}

// runLocalReachabilityInner opens the store and runs the reachability use case,
// returning the serialisable output. Used by both the standalone reachability
// command and the --reachability flag on context.
func runLocalReachabilityInner(ctx context.Context, abs string, stderr io.Writer) (reachabilityOutput, error) {
	if err := requireExistingStore(storeRoot); err != nil {
		return reachabilityOutput{}, err
	}

	logger := buildLogger(logLevel, stderr)
	ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
	if err != nil {
		return reachabilityOutput{}, fmt.Errorf("initialising store: %w", err)
	}
	defer releaseStore(cleanup)

	vulnLoader := localvulnstore.New(ctr.VulnStore, localVulnPipelineVersion).
		WithNegativeSearcher(ctr.NegativeSearch)
	anchor, anchored, err := localSeedAnchor(ctx, ctr.QueryWalks, ctr.QueryScanRuns, abs)
	if err != nil {
		return reachabilityOutput{}, err
	}
	if anchored {
		vulnLoader = vulnLoader.WithWalkAnchor(anchor)
	}
	// The lister and the prober resolve in the invocation's frame, as the seed
	// anchor above selected the walk of that frame.
	uc := localapp.NewLocalReachabilityUseCase(
		localsnapshot.Builder{},
		localimporter.New(runCaches.env, "").WithTarget(declaredTarget).WithTinyGo(declaredTinyGo),
		vulnLoader,
		localprober.New(runCaches.env, "").WithTarget(declaredTarget).WithTinyGo(declaredTinyGo),
		clock.System{},
	).WithFrame(invocationFrame())

	result, err := uc.Execute(ctx, abs)
	if err != nil {
		return reachabilityOutput{}, localAnalysisErr("local reachability analysis", err)
	}

	return reachabilityResultToOutput(result), nil
}

// localSeedAnchor resolves the walk the local probe is seeded from: the newest
// project walk for the tree's go.mod whose vuln-scan completed. The newest walk
// is chosen by the rule vuln-show --gomod uses; when its scan stopped short, the
// seed moves to the newest walk whose scan completed and the line says so. A
// tree with no go.mod of its own, or no project walk, keeps the frame-wide seed.
func localSeedAnchor(ctx context.Context, walks QueryWalksUseCase, scans QueryScanRunsUseCase, abs string) (localvulnstore.WalkAnchor, bool, error) {
	gomod := filepath.Join(abs, "go.mod")
	if _, err := os.Stat(gomod); err != nil {
		return localvulnstore.WalkAnchor{}, false, nil //nolint:nilerr // no go.mod at the root: the probe resolves its own module
	}
	choice, err := latestWalkForGoMod(ctx, walks, gomod, scopeCode)
	var none noProjectWalkError
	if errors.As(err, &none) {
		return localvulnstore.WalkAnchor{}, false, nil
	}
	if err != nil {
		return localvulnstore.WalkAnchor{}, false, fmt.Errorf("selecting the walk to seed from: %w", err)
	}
	seed, completed, err := newestCompletedScanWalk(ctx, walks, scans, choice.summary)
	if err != nil {
		return localvulnstore.WalkAnchor{}, false, fmt.Errorf("selecting the walk to seed from: %w", err)
	}
	anchor, ok, err := resolveVulnFrameAnchor(ctx, walks, seed.ID, "", false)
	if err != nil {
		return localvulnstore.WalkAnchor{}, false, fmt.Errorf("selecting the walk to seed from: %w", err)
	}
	out := localvulnstore.WalkAnchor{
		WalkID:         anchor.walkID,
		Rooting:        anchor.rooting,
		Source:         anchor.source,
		ScanIncomplete: !completed,
	}
	if completed && seed.ID != choice.summary.ID {
		out.PassedOver = fmt.Sprintf("walk %q's vuln-scan did not complete; %s completes it, run from the project's own directory",
			choice.summary.ID, remedyCompleteScan().lines[0])
	}
	return out, ok, nil
}

// newestCompletedScanWalk returns newest when its vuln-scan completed, and
// otherwise the newest walk of the same target, scope and platform whose scan
// did, under any toolchain. completed is false when no such walk exists; newest
// is then returned. A completed scan is one that recorded a scan run: the run
// is written last, so an aborted or interrupted scan leaves records and no run,
// and a walk-anchored read reaches a walk's records only through its runs.
func newestCompletedScanWalk(
	ctx context.Context, walks QueryWalksUseCase, scans QueryScanRunsUseCase, newest walkports.WalkSummary,
) (seed walkports.WalkSummary, completed bool, _ error) {
	done, err := walkScanCompleted(ctx, scans, newest.ID)
	if err != nil || done {
		return newest, done, err
	}
	succeeded := walkdomain.WalkSucceeded
	filter := walkports.WalkFilter{Target: &newest.Target, Scope: &newest.Scope, OverallStatus: &succeeded}
	if newest.GOOS != "" {
		filter.BuildEnv = &walkports.BuildEnvFilter{GOOS: newest.GOOS, GOARCH: newest.GOARCH, TinyGoTarget: newest.TinyGoTarget}
	}
	summaries, err := walks.ListWalks(ctx, filter)
	if err != nil {
		return newest, false, fmt.Errorf("listing the walks of %s: %w", newest.Target, err)
	}
	for _, s := range summaries {
		if s.ID == newest.ID {
			continue
		}
		done, err := walkScanCompleted(ctx, scans, s.ID)
		if err != nil {
			return newest, false, err
		}
		if done {
			return s, true, nil
		}
	}
	return newest, false, nil
}

// walkScanCompleted reports whether the store records a vuln-scan run for the
// walk. A run this build sets aside, or cannot verify, is still a recorded run:
// what its records can serve is decided per coordinate, as for any other walk.
func walkScanCompleted(ctx context.Context, scans QueryScanRunsUseCase, walkID string) (bool, error) {
	runs, err := scans.ListRunsForWalk(ctx, walkID)
	if len(runs) > 0 {
		return true, nil
	}
	var (
		aside      *recordseal.SetAside
		unreadable *vulnports.UnreadableRows
	)
	if errors.As(err, &aside) || errors.As(err, &unreadable) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading the scan runs of walk %s: %w", walkID, err)
	}
	return false, nil
}

func reachabilityResultToOutput(r localdomain.LocalReachabilityResult) reachabilityOutput {
	mods := make([]reachabilityModule, 0, len(r.Modules))
	for _, m := range r.Modules {
		findings := make([]reachabilityFinding, 0, len(m.Findings))
		for _, f := range m.Findings {
			findings = append(findings, reachabilityFinding{
				CVEID:             f.CVEID,
				Aliases:           f.Aliases,
				Summary:           f.Summary,
				ReachabilityState: string(f.Verdict),
				StateSource:       string(f.VerdictSource),
				Reason:            f.Reason,
				MatchedSymbols:    f.MatchedSymbols,
				MatchedBinaries:   f.MatchedBinaries,
				Soundness:         vuldomain.ReachabilitySoundness(f.Soundness).String(),
				SoundnessReason:   f.SoundnessReason,
			})
		}
		mods = append(mods, reachabilityModule{
			Path:     m.Path,
			Version:  m.Version,
			Replaces: m.Replaces,
			Findings: findings,
		})
	}
	return reachabilityOutput{
		Root:            r.Root,
		ModulePath:      r.ModulePath,
		VersionID:       r.VersionID,
		ProbeKind:       r.ProbeKind,
		ProbeBuilder:    r.ProbeBuilder,
		Frame:           toFrameJSON(r.Frame),
		SeedRestriction: r.SeedRestriction,
		SeedSetAside:    r.SeedSetAside,
		Notice:          r.Notice,
		Coverage:        coverageToOutput(r.Coverage),
		Modules:         mods,
	}
}

// coverageToOutput renders the probe's coverage, attaching the remedy that
// brings uncovered modules into a later answer.
//
// The remedy is built here rather than in the use case for the reason every
// remedy in this file is: the invocations are contract-tested against the CLI's
// own parser, and a command line assembled below the CLI is one nothing checks.
func coverageToOutput(c localdomain.ProbeCoverage) reachabilityCoverage {
	out := reachabilityCoverage{
		SnapshotTakenAt:     c.TakenAt.UTC().Format(time.RFC3339),
		BuildModules:        c.BuildModules,
		QueriedModules:      c.Queried,
		CoveredModules:      c.Covered,
		ModulesWithFindings: c.WithFindings,
	}
	for _, u := range c.Uncovered {
		out.UncoveredModules = append(out.UncoveredModules, reachabilityUncovered{
			Path: u.Path, Version: u.Version, Reason: u.Reason,
		})
	}
	if len(out.UncoveredModules) > 0 {
		out.UncoveredRemedy = remedyScanUncovered(c.Uncovered).String()
	}
	for _, b := range c.Binaries {
		out.ProbedBinaries = append(out.ProbedBinaries, reachabilityProbedBinary{
			ImportPath: b.ImportPath, Builder: b.Builder, BuildError: b.BuildError,
		})
	}
	for _, o := range c.HarnessOmitted {
		out.HarnessOmitted = append(out.HarnessOmitted, reachabilityHarnessOmission{Symbol: o.Symbol, Reason: o.Reason})
	}
	for _, r := range c.Replaced {
		out.Replaced = append(out.Replaced, reachabilityReplaced{Path: r.Path, Version: r.Version, Replaces: r.Replaces})
	}
	return out
}

// ancestryLine renders the entry-point distance for the text presenter. It never
// says "ingress": the distance is a fact about graph shape and the kind above it
// is what the node itself witnesses, and collapsing the two is the misreading
// this measurement exists to prevent.
func ancestryLine(a *rootAncestryOutput) string {
	if !a.Found {
		if a.SearchBound > 0 {
			return fmt.Sprintf("no entry-point ancestor within %d hops", a.SearchBound)
		}
		return "no entry-point ancestor anywhere in the analysed graph"
	}
	if a.Hops == 0 {
		return "this root IS the entry point — " + a.EntryPointReason
	}
	line := fmt.Sprintf("%d hops below %s (%s), weakest edge on that path %s",
		a.Hops, a.EntryPointID, a.EntryPointReason, a.Weakest)
	if a.ViaReference {
		line += "; at least one hop is a reference, so the value was registered rather than invoked"
	}
	return line
}

// routeStatesDispatch reports whether any hop of a rendered route says how
// control reached it.
//
// It decides between two renderings rather than two labels. A route where every
// hop is silent was stored before the annotation existed, and saying that once
// under the route is worth more than repeating "not recorded" on every hop; a
// route where some hops speak needs the per-hop lines, because there the silence
// of one hop is a measurement about that hop.
func routeStatesDispatch(frames []reachabilityFrameOutput) bool {
	for _, f := range frames {
		if f.Dispatch.IsRecorded() {
			return true
		}
	}
	return false
}

// hopDispatchLine renders one hop's dispatch annotation for a person.
//
// Every branch says something. Nothing here may render as a direct call on the
// strength of an absence — the route's first hop says it is the first hop, a hop
// the call graph could not corroborate says so and why, and a hop carrying
// nothing at all says that too.
func hopDispatchLine(d vuldomain.HopDispatch) string {
	switch {
	case !d.IsRecorded():
		return "not recorded — this hop was stored before the dispatch annotation existed; it is not a direct call"
	case d.Kind == vuldomain.DispatchRouteEntry:
		return "the route's entry point — there is no hop above it, so there is no call site to read"
	default:
		return d.String()
	}
}
