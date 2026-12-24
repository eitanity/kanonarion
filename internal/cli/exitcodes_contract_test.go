package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/childproc"
	cgapp "code.eitanity.com/kanonarion/internal/callgraph/application"
	cgdomain "code.eitanity.com/kanonarion/internal/callgraph/domain"
	cgports "code.eitanity.com/kanonarion/internal/callgraph/ports"
	"code.eitanity.com/kanonarion/internal/cli/testfakes"
	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
	extractdomain "code.eitanity.com/kanonarion/internal/extract/domain"
	sbomdomain "code.eitanity.com/kanonarion/internal/sbom/domain"
	vuldomain "code.eitanity.com/kanonarion/internal/vuln/domain"
	vulnports "code.eitanity.com/kanonarion/internal/vuln/ports"
	walkports "code.eitanity.com/kanonarion/internal/walk/ports"
)

// The exit-code taxonomy is a compatibility surface: an automation caller
// branches on the number, not on the prose, so a code that drifts breaks a
// script silently. These tests pin one code per failure class per command.
//
// They are deliberately organised by CLASS rather than by command. The defect
// this guards against is not "command X returned the wrong code" but "two
// commands answered the same question with two different codes" — which is
// exactly how the not-found class came to be split between 4 and 20, with one
// site's comment explaining why the distinction mattered while its neighbour
// ignored it.

// exitCase is one command's response to one failure class.
type exitCase struct {
	name string
	want int
	run  func(t *testing.T) error
}

func runExitCases(t *testing.T, cases []exitCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(t)
			if err == nil {
				t.Fatalf("want a failure carrying exit %d, got nil", tc.want)
			}
			var ee *exitError
			if !errors.As(err, &ee) {
				t.Fatalf("want *exitError carrying %d, got a plain error that falls through to ExitConfig(%d): %v",
					tc.want, ExitConfig, err)
			}
			if ee.code != tc.want {
				t.Errorf("want exit %d, got %d (%q)", tc.want, ee.code, ee.msg)
			}
			// The carrier must survive ExitCodeForError, which is what main
			// actually calls — a correct code on the chain is worthless if the
			// mapping drops it.
			if got := ExitCodeForError(err); got != tc.want {
				t.Errorf("ExitCodeForError: want %d, got %d", tc.want, got)
			}
		})
	}
}

// ---- class: the record you named does not exist -> ExitNotFound(4) ---------

func TestExitCodeContract_MissingRecordIsNotFound(t *testing.T) {
	const missingWalk = "01JWALKMISSING0000000001"
	coord := coordinatetest.MustNew("example.com/m", "v1.0.0")

	// A walk store that knows no walks: GetWalk returns ErrWalkNotFound and
	// ListWalks returns nothing, which is the shape every one of these
	// commands meets when the operator names an ID that was never written.
	emptyWalks := testfakes.NewFakeQueryWalks

	runExitCases(t, []exitCase{
		{"walk-show", ExitNotFound, func(t *testing.T) error {
			return runWalkShow(context.Background(), missingWalk, emptyWalks(), &bytes.Buffer{}, io.Discard)
		}},
		{"walk-diff", ExitNotFound, func(t *testing.T) error {
			return runWalkDiff(context.Background(), missingWalk, missingWalk,
				&testfakes.FakeDiffWalks{Err: walkports.ErrWalkNotFound}, emptyWalks(), &bytes.Buffer{}, io.Discard)
		}},
		{"walk-list --walk-id", ExitNotFound, func(t *testing.T) error {
			return runWalkList(context.Background(), "", "", "", "", buildTargetFlags{}, missingWalk, 0, 0, false, false,
				emptyWalks(), &bytes.Buffer{}, &bytes.Buffer{})
		}},
		// --latest-success names one record too — the most recent succeeded
		// walk — and answered its absence with a bare error that landed on the
		// invocation-error catch-all. Nothing was malformed about the request:
		// the record it selects is not there, which is the same class as every
		// other selector above.
		{"walk-list --latest-success", ExitNotFound, func(t *testing.T) error {
			return runWalkList(context.Background(), "", "", "succeeded", "", buildTargetFlags{}, "", 1, 0, false, true,
				emptyWalks(), &bytes.Buffer{}, &bytes.Buffer{})
		}},
		{"directives show", ExitNotFound, func(t *testing.T) error {
			return directivesShowWith(context.Background(),
				&Container{QueryDirectives: &testfakes.FakeQueryDirectives{}}, "missing-scan",
				&bytes.Buffer{}, &bytes.Buffer{})
		}},
		{"vuln-snapshot-show", ExitNotFound, func(t *testing.T) error {
			return runSnapshotShow(context.Background(), "govulndb", "v9999-01-01T00-00-00", false,
				testfakes.NewFakeQueryScanRuns(), &bytes.Buffer{}, &bytes.Buffer{})
		}},
		{"vuln-show --walk-id (walk never scanned)", ExitNotFound, func(t *testing.T) error {
			return runVulnShow(context.Background(), coord.String(), missingWalk, "", buildTargetFlags{}, false, false, false,
				testfakes.NewFakeQueryVuln(), testfakes.NewFakeQueryScanRuns(), emptyWalks(), nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"vuln-show (no record at all)", ExitNotFound, func(t *testing.T) error {
			return runVulnShow(context.Background(), coord.String(), "", "", buildTargetFlags{}, false, false, false,
				testfakes.NewFakeQueryVuln(), testfakes.NewFakeQueryScanRuns(), emptyWalks(), nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"vuln-show --history", ExitNotFound, func(t *testing.T) error {
			return runVulnShow(context.Background(), coord.String(), "", "", buildTargetFlags{}, false, false, true,
				testfakes.NewFakeQueryVuln(), testfakes.NewFakeQueryScanRuns(), emptyWalks(), nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"scan-show", ExitNotFound, func(t *testing.T) error {
			return runScanShow(context.Background(), "vscan-missing", false,
				testfakes.NewFakeQueryScanRuns(), testfakes.NewFakeQueryVuln(), nil, nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"scan-show (a run this build cannot serve in full)", ExitNotFound, func(t *testing.T) error {
			// The run itself is found; what is not served is part of its body. A
			// header asserting a verdict over modules this build cannot read is not
			// a success, and the code has to say so on the same terms as a record
			// that is missing outright.
			run, _ := fixtureRunAndRec(t)
			run.PipelineVersion = "v1"
			runs := testfakes.NewFakeQueryScanRuns()
			runs.AddRun(run)
			vuln := testfakes.NewFakeQueryVuln()
			vuln.SetRecordGenerations(mustVulnCoord(t, "example.com/app", "v1.0.0"),
				[]vulnports.VulnerabilityRecordGeneration{{PipelineVersion: "v1", Records: 1, Findings: 0}})
			return runScanShow(context.Background(), fixtureScanID, false, runs, vuln, nil, nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"license-compat (no walk record)", ExitNotFound, func(t *testing.T) error {
			return licenseCompatWith(context.Background(),
				&Container{QueryWalks: emptyWalks()}, coord, "Apache-2.0", "", &bytes.Buffer{}, io.Discard)
		}},
	})
}

// Every command that reads a walk by ID must answer a missing one identically.
// This is the specific drift: verification-coverage carried a
// comment explaining why the not-found code exists, and its neighbour dependents
// returned ExitConfig for the same condition three files away.
func TestExitCodeContract_WalkByIDAgreesAcrossCommands(t *testing.T) {
	const missingWalk = "01JWALKMISSING0000000001"

	for name, err := range map[string]error{
		"walk-show": runWalkShow(context.Background(), missingWalk, testfakes.NewFakeQueryWalks(), &bytes.Buffer{}, io.Discard),
		"walk-diff": runWalkDiff(context.Background(), missingWalk, missingWalk,
			&testfakes.FakeDiffWalks{Err: walkports.ErrWalkNotFound}, testfakes.NewFakeQueryWalks(), &bytes.Buffer{}, io.Discard),
		"walk-list --walk-id": runWalkList(context.Background(), "", "", "", "", buildTargetFlags{}, missingWalk, 0, 0, false, false,
			testfakes.NewFakeQueryWalks(), &bytes.Buffer{}, &bytes.Buffer{}),
		"verification-coverage": runVerificationCoverage(context.Background(), missingWalk,
			testfakes.NewFakeQueryWalks(), fakeFetchRecords{}, false, &bytes.Buffer{}, io.Discard),
	} {
		if code := ExitCodeForError(err); code != ExitNotFound {
			t.Errorf("%s answers a missing walk with exit %d; every walk-by-ID read must answer %d",
				name, code, ExitNotFound)
		}
	}
}

// The document commands answer a walk the store does not hold as every other
// command does, including when the miss surfaces inside the use case rather than
// at the up-front lookup: the sentinel maps to 4, not to the catch-all.
func TestExitCodeContract_DocumentCommandsAbsentWalkIsNotFound(t *testing.T) {
	const missingWalk = "01JWALKMISSING0000000001"

	for name, err := range map[string]error{
		"sbom": func() error {
			ctr := &Container{GenerateSBOM: &testfakes.FakeGenerateSBOM{Err: walkports.ErrWalkNotFound}}
			return sbomGenerateWith(context.Background(), ctr, missingWalk, sbomFlags{},
				time.Time{}, io.Discard, io.Discard)
		}(),
		"notice": noticeWith(context.Background(),
			&Container{QueryWalks: testfakes.NewFakeQueryWalks()},
			missingWalk, "", "", "", "", io.Discard, io.Discard),
	} {
		if err == nil {
			t.Errorf("%s answered a missing walk with no error at all", name)
			continue
		}
		if code := ExitCodeForError(err); code != ExitNotFound {
			t.Errorf("%s answers a missing walk with exit %d, want %d", name, code, ExitNotFound)
		}
	}
}

// ---- class: a policy gate fired on real findings -> ExitPolicy(5) ----------

// Every governance gate reports the same class, so a CI step can branch once on
// 5 rather than knowing which of the five commands it happened to run. These
// exercise the pure blocking-error functions: the gate decision is what carries
// the code, and it is testable without a store.
func TestExitCodeContract_FiredGateIsPolicy(t *testing.T) {
	runExitCases(t, []exitCase{
		{"directives", ExitPolicy, func(t *testing.T) error {
			return directivesBlockingErr(directivesSection{
				Directives: []directiveResult{{Kind: "replace", OldPath: "example.com/m", Classification: "local-path", PolicyBlocking: true}},
			})
		}},
		{"godebug", ExitPolicy, func(t *testing.T) error {
			return godebugBlockingErr(godebugSection{
				Settings: []godebugResult{{Setting: "x509negativeserial", Value: "1", Classification: "red", PolicyBlocking: true}},
			})
		}},
		{"vendor", ExitPolicy, func(t *testing.T) error {
			return vendorBlockingErr(vendorSection{
				Findings: []vendorFinding{{Kind: "drift", Module: "example.com/m", PolicyBlocking: true}},
			})
		}},
		{"fips", ExitPolicy, func(t *testing.T) error {
			return fipsBlockingErr(fipsSection{
				Findings: []fipsFindingResult{{Kind: "algorithm", Package: "crypto/md5", Module: "example.com/m", PolicyBlocking: true}},
			})
		}},
		{"audit", ExitPolicy, func(t *testing.T) error {
			return auditBlockingErr([]auditModuleResult{{Coordinate: "example.com/m@v1.0.0", PolicyBlocking: true}})
		}},
	})
}

// A gate that did NOT fire returns nil, not a zero-valued exitError: the
// difference between "no findings" and "exit 0 carrier" is what keeps a clean
// run from being reported as a graded one.
func TestExitCodeContract_UnfiredGateIsNil(t *testing.T) {
	for name, err := range map[string]error{
		"directives": directivesBlockingErr(directivesSection{}),
		"godebug":    godebugBlockingErr(godebugSection{}),
		"vendor":     vendorBlockingErr(vendorSection{}),
		"fips":       fipsBlockingErr(fipsSection{}),
		"audit":      auditBlockingErr(nil),
	} {
		if err != nil {
			t.Errorf("%s: an unfired gate must return nil, got %v", name, err)
		}
	}
}

// ---- class: the artefact was produced but is known-incomplete -> ExitPartial(1)

// An SBOM whose components do not all carry a licence identity is written and
// then fails. The document exists — a consumer can read what is missing — and the
// exit code is what a release step branches on, so this code is the whole reason
// a licence-less artefact cannot be published by a pipeline that checks it.
func TestExitCodeContract_IncompleteArtefactIsPartial(t *testing.T) {
	runExitCases(t, []exitCase{
		{"sbom with a component carrying no licence identity", ExitPartial, func(t *testing.T) error {
			ctr := &Container{GenerateSBOM: &testfakes.FakeGenerateSBOM{
				Result: sbomdomain.SBOMRecord{
					ID:                 "S1",
					Content:            []byte(`{"components":[{"name":"example.com/mod","version":"v1.0.0"}]}`),
					LicensesIncomplete: true,
				},
			}}
			var stdout bytes.Buffer
			return sbomGenerateWith(context.Background(), ctr, "W1",
				sbomFlags{format: "cyclonedx-1.6", operator: "tester"}, time.Time{}, &stdout, io.Discard)
		}},
		// An extraction run recorded partial has left named modules' public API
		// permanently unmeasured, and the stages that did run are stored. Same
		// class as the SBOM above, and it answered 0 — so a CI step running the
		// documented pipeline step passed green over it.
		{"extract with a failed stage", ExitPartial, func(_ *testing.T) error {
			return extractionExit(extractdomain.ExtractionRun{
				ID:            "01EXTRACTRUN00000000000001",
				OverallStatus: extractdomain.ExtractionRunPartial,
				PerModuleResults: map[coordinate.ModuleCoordinate]extractdomain.ModuleExtractionResult{
					coordinatetest.MustNew("example.com/mod", "v1.0.0"): {
						Stages: map[string]extractdomain.StageResult{
							"interface": {Status: extractdomain.StageFailed, Error: "conflicting interface records"},
						},
					},
				},
			})
		}},
		// inspect over a dependency set some of which went unanalysed. The summary
		// IS still printed and names the gap; the table has always listed inspect
		// here, and the --gomod form answered 0.
		{"inspect --gomod over a partial closure", ExitPartial, func(_ *testing.T) error {
			return inspectExit(inspectSummaryStatus(0, 2, 0, vuldomain.WalkStatusAllClean))
		}},
		// A Partial call graph is the same artefact-with-a-hole: a graph exists,
		// and the failed packages line scopes what it does not cover.
		{"callgraph returning a Partial graph", ExitPartial, func(t *testing.T) error {
			rec := makeCGRecord(t)
			rec.OverallStatus = cgdomain.CallGraphStatusPartial
			rec.FailureDetail = "could not import example.com/plot"
			return callGraphExtractionExit(rec)
		}},
	})
}

// ---- class: the invocation was wrong -> ExitConfig(20) --------------------

// A usage error keeps ExitConfig. It shares the code with a store-schema
// refusal and a missing policy FILE, and that is the point: all three say the
// command never reached an answer. What must NOT share it is a fired gate or a
// missing record.
func TestExitCodeContract_UsageAndPreconditionsStayConfig(t *testing.T) {
	runExitCases(t, []exitCase{
		{"store schema newer than binary", ExitConfig, func(t *testing.T) error {
			return newerStoreError("/tmp/mirror.db", storeSchemaState{unknown: []string{"999_future"}})
		}},
		// A negative --depth names no traversal: the walk stops before its
		// first level and measures nothing. It belongs here and NOT with the
		// known-incomplete answers above, because there is no answer — it used
		// to render "No transitive callers found" for a symbol with thousands
		// of callers, at exit 0.
		{"callers --transitive --depth -1", ExitConfig, func(_ *testing.T) error {
			return checkDepthFlag(-1)
		}},
	})
}

// A question that names no build, on a store holding the coordinate in more
// than one consumer's build, is a missing selector rather than a missing record:
// every record it could serve exists, and the invocation does not say which one
// was meant. It shares ExitConfig with the other "never got as far as an answer"
// cases, and it must never share exit 0 with an answer about another project.
func TestExitCodeContract_AmbiguousFrameIsConfig(t *testing.T) {
	coord := twoProjectCoord(t)

	runExitCases(t, []exitCase{
		{"vuln-show, two consumer frames, no anchor", ExitConfig, func(t *testing.T) error {
			uc, walks := twoProjectFakes(t)
			return runVulnShow(context.Background(), coord.String(), "", "", buildTargetFlags{}, false, false, false,
				uc, testfakes.NewFakeQueryScanRuns(), walks, nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"reachability, two consumer frames, no anchor", ExitConfig, func(t *testing.T) error {
			uc, walks := twoProjectFakes(t)
			return runVulnReachability(context.Background(), coord.String(), twoProjectVulnID, "", "", false, false,
				uc, walks, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"vuln-show, --walk-id and --gomod together", ExitConfig, func(t *testing.T) error {
			uc, walks := twoProjectFakes(t)
			return runVulnShow(context.Background(), coord.String(), walkA, "./go.mod", buildTargetFlags{}, true, false, false,
				uc, testfakes.NewFakeQueryScanRuns(), walks, nil, nil, &bytes.Buffer{}, io.Discard)
		}},
	})
}

// A pin the store cannot answer in the pinned build's own frame is the
// not-found class: the walk exists, the module was covered, and the record the
// question asks for is not there. Serving a neighbouring frame instead would be
// exit 0 with another build's verdict — which is the defect, not the code.
func TestExitCodeContract_PinnedFrameWithNoRecordIsNotFound(t *testing.T) {
	coord := twoProjectCoord(t)

	runExitCases(t, []exitCase{
		{"vuln-show --walk-id (walk holds no record in its own frame)", ExitNotFound, func(t *testing.T) error {
			uc, walks := twoProjectFakes(t)
			return runVulnShow(context.Background(), coord.String(), walkC, "", buildTargetFlags{}, false, false, false,
				uc, testfakes.NewFakeQueryScanRuns(), walks, nil, nil, &bytes.Buffer{}, io.Discard)
		}},
		{"reachability --walk-id (walk holds no record in its own frame)", ExitNotFound, func(t *testing.T) error {
			uc, walks := twoProjectFakes(t)
			return runVulnReachability(context.Background(), coord.String(), twoProjectVulnID, walkC, "", false, false,
				uc, walks, nil, &bytes.Buffer{}, io.Discard)
		}},
	})
}

// The taxonomy crosses a process boundary: `extract` spawns `kanonarion
// callgraph` per module and classifies what comes back. If the child's Partial
// code and the parent's idea of it ever drift, every incompletely-analysable
// module is recorded as a failed stage while its graph sits in the store.
func TestExitCodeContract_PartialSurvivesTheProcessBoundary(t *testing.T) {
	if childproc.PartialExitCode != ExitPartial {
		t.Errorf("childproc.PartialExitCode = %d, ExitPartial = %d; the parent reads the child's exit code and the two must be one number",
			childproc.PartialExitCode, ExitPartial)
	}
	if childproc.ConfigExitCode != ExitConfig {
		t.Errorf("childproc.ConfigExitCode = %d, ExitConfig = %d; the parent reads the child's exit code and the two must be one number",
			childproc.ConfigExitCode, ExitConfig)
	}
}

// The three classes must not collide. This is the whole contract in one
// assertion: a script that branches on these numbers can distinguish them.
func TestExitCodeContract_ClassesAreDistinct(t *testing.T) {
	seen := map[int]string{}
	for name, code := range map[string]int{
		"ok": ExitOK, "partial": ExitPartial, "failed": ExitFailed,
		"cancelled": ExitCancelled, "notfound": ExitNotFound, "policy": ExitPolicy,
		"integrity": ExitIntegrity, "config": ExitConfig,
	} {
		if other, dup := seen[code]; dup {
			t.Errorf("exit code %d is shared by %q and %q; the taxonomy only works if each class has its own number",
				code, other, name)
		}
		seen[code] = name
	}
}

// ---- class: a record this build declines to serve -> ExitNotFound(4) ------

// supersededUsageFixture is the usage command's half of the superseded
// condition: the store holds the project's own call graph and holds it only
// under superseded extraction logic, so the join has nothing to read.
func supersededUsageFixture(t *testing.T) usageFixture {
	t.Helper()
	fx := newUsageFixture(t, usageFixtureOpts{projectMissing: true, moduleNodes: usageModuleNodes()})
	fx.cg.AddRecord(usageProjectCoord(t), "0.4.1", builtRecord(usageNodes(), usageDefaultEdges()))
	return fx
}

// A pipeline bump makes every record written before it unservable until it is
// re-derived. That is one condition, and the five commands that serve a
// call-graph record answered it with two codes: callgraph-show and usage with 4,
// callers, callees and implementers with 20, because their refusals were built
// as plain errors and fell through to the catch-all.
//
// The rule that decides it is conventions.md: a 4 means the request was
// well-formed and the named remedy command fixes it, and these refusals name
// `kanonarion callgraph <coord>` or `kanonarion local`, which produce the
// missing record. They are asserted together, in one case, so the five cannot
// drift apart again.
func TestExitCodeContract_SupersededRecordIsNotFoundEverywhere(t *testing.T) {
	runExitCases(t, []exitCase{
		{"callgraph-show", ExitNotFound, func(t *testing.T) error {
			return runCallGraphShow(context.Background(), "example.com/app@v1.0.0",
				callGraphShowFlags{}, false, supersededStore(t), &bytes.Buffer{})
		}},
		{"usage", ExitNotFound, func(t *testing.T) error {
			fx := supersededUsageFixture(t)
			return usageWith(context.Background(), fx.ctr, usageModCoord(),
				buildScopeFlags{gomod: fx.gomod, gomodSet: true}, &bytes.Buffer{}, &bytes.Buffer{})
		}},
		{"callers", ExitNotFound, func(t *testing.T) error {
			return runCallers(context.Background(), "example.com/app.Root", false,
				supersededStore(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{})
		}},
		{"callees", ExitNotFound, func(t *testing.T) error {
			return runCallees(context.Background(), "example.com/app.Root", false,
				supersededStore(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{})
		}},
		{"implementers", ExitNotFound, func(t *testing.T) error {
			return runImplementers(context.Background(), "example.com/app.Store", false,
				supersededStore(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{})
		}},
		// The same condition reached through a build scope: the scope resolves the
		// module to a version nothing has analysed, and the printed command
		// analyses that version.
		{"callers --gomod, in-build version never analysed", ExitNotFound, func(t *testing.T) error {
			uc := fakeWithRecord("example.com/dep", "v1.0.0", cgapp.PipelineVersion,
				builtRecord([]cgdomain.CallNode{{ID: "example.com/dep.Foo", Symbol: "Foo"}}, nil))
			sc := buildScope{
				modules: coordinate.NewModuleSet([]coordinate.ModuleCoordinate{
					coordinatetest.MustNew("example.com/dep", "v2.0.0"),
				}),
				source: `walk "w1"`,
			}
			return checkSymbolInScope(context.Background(), "example.com/dep.Foo", uc, sc)
		}},
		// The one superseded refusal that can name no remedy, because the store
		// holds no version of the module to re-analyse. Still 4: the record does
		// not exist, and being unable to name what produces it does not make the
		// caller's invocation wrong.
		{"callers, superseded with no nameable version", ExitNotFound, func(t *testing.T) error {
			return supersededPipelineError("example.com/app.Root", "example.com/app", nil)
		}},
	})
}

// Only the code moved. The message an operator reads is the one measured,
// byte for byte — it names both pipeline versions, states that the
// empty answer is for want of a measurement rather than a claim about the code,
// and picks the remedy from the coordinate.
func TestExitCodeContract_SupersededMessageIsUnchanged(t *testing.T) {
	const want = `symbol "example.com/app.Root" belongs to module "example.com/app", ` +
		`whose every stored call graph was produced by superseded extraction logic: ` +
		`this build serves pipeline ` + cgapp.PipelineVersion + ` and the store holds v1.0.0 at pipeline 0.4.1. ` +
		`A superseded record is not served, so this answer is empty for want of a measurement ` +
		`of this module, not because the code holds nothing. Re-analyse it:` + "\n" +
		`  kanonarion fetch example.com/app@v1.0.0 && kanonarion callgraph example.com/app@v1.0.0`

	err := runCallers(context.Background(), "example.com/app.Root", false,
		supersededStore(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{})
	if err == nil {
		t.Fatal("want the superseded refusal, got nil")
	}
	if got := err.Error(); got != want {
		t.Errorf("the refusal's wording changed; only the exit code was meant to move\n got: %q\nwant: %q", got, want)
	}
}

// Control, asserted apart from the malformed-invocation one below: a symbol
// nothing has ever analysed, and a symbol in a served module that is not a node
// in its graph, both keep ExitConfig. Their messages name a command that lists
// what IS there so the reader can correct what they typed — a diagnostic, not a
// remedy that produces the missing measurement. Collapsing these into 4 is the
// opposite defect.
func TestExitCodeContract_UnknownSymbolStaysConfig(t *testing.T) {
	served := func(t *testing.T) *testfakes.FakeQueryCallGraph {
		t.Helper()
		rec := builtRecord([]cgdomain.CallNode{{ID: "example.com/dep.Foo", Symbol: "Foo"}}, nil)
		rec.Interfaces = []cgdomain.InterfaceType{
			{ID: "example.com/dep.Store", Package: "example.com/dep", Name: "Store", Methods: []string{"Put"}},
		}
		return fakeWithRecord("example.com/dep", "v1.0.0", cgapp.PipelineVersion, rec)
	}

	for name, err := range map[string]error{
		"callers, module never analysed": runCallers(context.Background(), "example.com/never/analysed.Foo", false,
			served(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{}),
		"callers, symbol is not a node in a served graph": runCallers(context.Background(), "example.com/dep.Typo", false,
			served(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{}),
		"callees, symbol is not a node in a served graph": runCallees(context.Background(), "example.com/dep.Typo", false,
			served(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{}),
		"implementers, interface not declared by a served module": runImplementers(context.Background(), "example.com/dep.NoSuch", false,
			served(t), &bytes.Buffer{}, buildScope{}, cgports.EdgeQueryOptions{}),
	} {
		if err == nil {
			t.Errorf("%s: want a refusal, got nil", name)
			continue
		}
		if code := ExitCodeForError(err); code != ExitConfig {
			t.Errorf("%s answers exit %d; a symbol that is genuinely not in a served graph is %d, not the not-found class",
				name, code, ExitConfig)
		}
	}
}

// Control, asserted apart from the unknown-symbol one above: an invocation that
// never named a query keeps ExitConfig.
func TestExitCodeContract_MalformedCallGraphInvocationStaysConfig(t *testing.T) {
	for name, err := range map[string]error{
		"callgraph-show, unparseable coordinate": runCallGraphShow(context.Background(), "not a coordinate at all",
			callGraphShowFlags{}, false, supersededStore(t), &bytes.Buffer{}),
		"callers --transitive --depth -1": checkDepthFlag(-1),
	} {
		if err == nil {
			t.Errorf("%s: want a refusal, got nil", name)
			continue
		}
		if code := ExitCodeForError(err); code != ExitConfig {
			t.Errorf("%s answers exit %d, want %d: the invocation itself was wrong", name, code, ExitConfig)
		}
	}
}

// ---- class: the project's checksums are in doubt -> ExitIntegrity(10) ------

// editGoSum rewrites, or with an empty hash drops, the go.sum line of the
// fixture's public module whose version field is version.
func (fx *privateFixture) editGoSum(t *testing.T, version, hash string) {
	t.Helper()
	goSum := filepath.Join(fx.project, "go.sum")
	body, err := os.ReadFile(goSum) // #nosec G304 -- a path under this test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	edited := false
	for line := range strings.SplitSeq(string(body), "\n") {
		if strings.HasPrefix(line, "example.org/pub "+version+" ") {
			edited = true
			if hash == "" {
				continue
			}
			line = "example.org/pub " + version + " " + hash
		}
		kept = append(kept, line)
	}
	if !edited {
		t.Fatalf("go.sum has no example.org/pub %s line:\n%s", version, body)
	}
	writePrivateFixtureFile(t, goSum, strings.Join(kept, "\n"))
}

// projectResolvingCommands are the commands whose go child reads the project's
// go.sum before kanonarion's own check does, on both module sources.
var projectResolvingCommands = [][]string{
	{"walk", "--gomod", "./go.mod", "--no-progress"},
	{"walk", "--gomod", "./go.mod", "--no-progress", "--from-modcache"},
	{"audit", "--no-progress"},
	{"audit", "--no-progress", "--from-modcache"},
	{"sbom", "--package", ".", "--no-progress"},
	{"sbom", "--package", ".", "--no-progress", "--from-modcache"},
}

// The go command itself refuses here, so this also pins the wording the
// recognition reads: a toolchain that rewords it fails this test.
func TestExitCodeContract_GoSumMismatchMetByTheGoCommandIsIntegrity(t *testing.T) {
	const wrong = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	for _, line := range []struct{ version, artefact string }{
		{"v1.0.0", "zip"},
		{"v1.0.0/go.mod", "go.mod"},
	} {
		t.Run(line.artefact, func(t *testing.T) {
			resetModcacheGlobals(t)
			fx := buildPrivateFixture(t)
			t.Setenv("GOSUMDB", "off")
			fx.editGoSum(t, line.version, wrong)
			commands := projectResolvingCommands
			if line.artefact == "go.mod" {
				// Only the build list's own go child meets this one, and the walk
				// is recorded partial: --allow-partial must not lift the refusal.
				commands = append(slices.Clone(commands),
					[]string{"walk", "--gomod", "./go.mod", "--project", "--allow-partial", "--no-progress"})
			}
			want := "example.org/pub@v1.0.0: go.sum expects " + line.artefact + " " + wrong + " but the go command computed h1:"
			for _, args := range commands {
				run := fx.run(t, fx.project, args...)
				if run.exit != ExitIntegrity || !strings.Contains(run.stderr, want) {
					t.Errorf("%v: exit %d, want %d naming %q\nstderr:\n%s", args, run.exit, ExitIntegrity, want, run.stderr)
				}
			}
		})
	}
}

// A missing entry follows kanonarion's own go.sum check: a verification
// failure where go.sum is the sole anchor, and otherwise a precondition stated
// in the go command's words, which carry the remedy.
func TestExitCodeContract_MissingGoSumEntryFollowsTheAnchor(t *testing.T) {
	resetModcacheGlobals(t)
	fx := buildPrivateFixture(t)
	t.Setenv("GOSUMDB", "off")
	fx.editGoSum(t, "v1.0.0", "")
	for _, args := range projectResolvingCommands {
		want, says := ExitConfig, "missing go.sum entry for module providing package example.org/pub"
		if slices.Contains(args, "--from-modcache") {
			want, says = ExitIntegrity, "go.sum has no entry for the module providing package example.org/pub"
		}
		run := fx.run(t, fx.project, args...)
		if run.exit != want || !strings.Contains(run.stderr, says) {
			t.Errorf("%v: exit %d, want %d saying %q\nstderr:\n%s", args, run.exit, want, says, run.stderr)
		}
	}
	// No checksum database is asked about a private module, so go.sum is its
	// sole anchor on every route.
	t.Setenv("GOPRIVATE", "example.org")
	for _, args := range projectResolvingCommands {
		if run := fx.run(t, fx.project, args...); run.exit != ExitIntegrity || !strings.Contains(run.stderr, "go.sum has no entry for") {
			t.Errorf("private, %v: exit %d, want %d\nstderr:\n%s", args, run.exit, ExitIntegrity, run.stderr)
		}
	}
}

// A go child that failed for any other reason is still the invocation's or the
// project's problem, and an intact project is not refused.
func TestExitCodeContract_OtherGoChildFailuresStayConfig(t *testing.T) {
	resetModcacheGlobals(t)
	fx := buildPrivateFixture(t)
	t.Setenv("GOSUMDB", "off")
	for _, args := range projectResolvingCommands[:2] {
		if run := fx.run(t, fx.project, args...); run.exit != ExitOK {
			t.Errorf("intact project, %v: exit %d, want %d\nstderr:\n%s", args, run.exit, ExitOK, run.stderr)
		}
	}
	writePrivateFixtureFile(t, filepath.Join(fx.project, "main.go"),
		"package main\n\nimport _ \"example.org/pub/nope\"\n\nfunc main() {}\n")
	for _, args := range projectResolvingCommands {
		run := fx.run(t, fx.project, args...)
		if run.exit != ExitConfig || !strings.Contains(run.stderr, "example.org/pub/nope") {
			t.Errorf("%v: exit %d, want %d naming the package\nstderr:\n%s", args, run.exit, ExitConfig, run.stderr)
		}
	}
}

// Every line the go command wrote survives: on the chain always, and in the
// message where the one-line statement does not cover it.
func TestExitCodeContract_GoSumRefusalKeepsTheToolchainsWords(t *testing.T) {
	const reworded = "a refusal in other words\n\nSECURITY ERROR\n"
	err := goSumRefusalFrom(reworded)
	if got := ExitCodeForError(err); got != ExitIntegrity {
		t.Fatalf("exit %d, want %d", got, ExitIntegrity)
	}
	if !strings.Contains(err.Error(), "a refusal in other words") {
		t.Errorf("the message hides the toolchain's text: %v", err)
	}
	refusal, ok := errors.AsType[*goSumRefusal](
		goSumRefusalFrom("verifying example.com/m@v1.0.0: checksum mismatch\n\tdownloaded: h1:a\n\tgo.sum:     h1:b\n\nSECURITY ERROR"))
	if !ok || !strings.Contains(refusal.toolchain.Error(), "SECURITY ERROR") {
		t.Errorf("the toolchain's text is not on the chain: %v", refusal)
	}
}

// ---- class: the verification asked for did not hold -> ExitFailed(2) -------

func TestExitCodeContract_StrictFetchUnverifiedIsFailed(t *testing.T) {
	fx := buildPrivateFixture(t)
	t.Setenv("GOSUMDB", "off")
	run := fx.run(t, fx.project, "fetch", "example.org/pub@v1.0.0", "--strict", "--skip-vcs-verify")
	if run.exit != ExitFailed || !strings.Contains(run.stderr, "verification failed: UnverifiedNoSumDB") {
		t.Errorf("exit %d, want %d naming the status\nstderr:\n%s", run.exit, ExitFailed, run.stderr)
	}
}
