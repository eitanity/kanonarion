package application_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	"code.eitanity.com/kanonarion/internal/vuln/application"
	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/vulntest"
	walkdomain "code.eitanity.com/kanonarion/internal/walk/domain"
)

// reuseWalkID is the walk every fixture below seeds and its runs analyse.
const reuseWalkID = "walk-1"

// reuseFixture wires the smallest use case that can answer the reuse question:
// it needs a walk store (reuse serves a run as evidence about a walk, so the
// walk must still be there), a vulnerability store for the snapshot and the
// stored runs, and a pipeline version. A scanner is deliberately absent — if the
// lookup ever reaches one, that is the defect.
func reuseFixture(t testing.TB, pipelineVersion string) (*application.ScanWalkUseCase, *fakeVulnStore) {
	t.Helper()
	uc, store, _ := reuseFixtureWithWalks(t, pipelineVersion)
	return uc, store
}

func reuseFixtureWithWalks(
	t testing.TB, pipelineVersion string,
) (*application.ScanWalkUseCase, *fakeVulnStore, *fakeWalkStore) {
	t.Helper()
	vulnStore := newFakeVulnStore()
	walkStore := newFakeWalkStore()
	if err := walkStore.PutWalk(context.Background(), walkdomain.WalkRecord{ID: reuseWalkID}); err != nil {
		t.Fatalf("seeding walk: %v", err)
	}
	uc := application.NewScanWalkUseCase(
		walkStore, vulnStore, nil, nil, nil, pipelineVersion, slog.Default(),
	)
	return uc, vulnStore, walkStore
}

// TestReusableRun_RefusesARunWhoseWalkIsGone pins the guarantee that reuse never
// serves half-preserved evidence. Reuse names the run AND the walk it analysed
// in the derivation output; a run whose walk has been purged has findings but no
// statement of what was scanned, so it cannot support that claim. Refusing costs
// a re-scan.
func TestReusableRun_RefusesARunWhoseWalkIsGone(t *testing.T) {
	uc, store, walks := reuseFixtureWithWalks(t, "v1")
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, store, snap)
	seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)

	// Sanity: this run is reusable while its walk is in the store, so the refusal
	// below is attributable to the purge and to nothing else.
	if _, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil || !ok {
		t.Fatalf("control: ReusableRun = (%v, %v), want a reusable run", ok, err)
	}

	walks.forget(reuseWalkID)

	runReused, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, "")

	run := runReused.Run
	if err != nil {
		t.Fatalf("ReusableRun: %v", err)
	}
	if ok {
		t.Fatalf("reused run %q whose walk is absent; the evidence has no subject", run.ID)
	}
}

// A walk that is present but unreadable is refused on the same terms: reuse
// needs a walk it can name, and "cannot be loaded" is not that.
func TestReusableRun_RefusesAnUnreadableWalk(t *testing.T) {
	uc, store, walks := reuseFixtureWithWalks(t, "v1")
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, store, snap)
	seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)

	walks.errOnGet = errors.New("walk record integrity check failed")

	if _, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil || ok {
		t.Fatalf("ReusableRun = (%v, %v), want no reuse and no error", ok, err)
	}
}

// seedRun stores one completed run of walkID against snapshot.
func seedRun(t testing.TB, store *fakeVulnStore, id, walkID string, snapshot domain.DatabaseSnapshot,
	pipelineVersion string, coverage domain.CoverageStatus,
) domain.WalkScanRun {
	t.Helper()
	run := domain.WalkScanRun{
		ID:              id,
		WalkID:          walkID,
		Snapshot:        snapshot,
		StartedAt:       time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC),
		CompletedAt:     time.Date(2026, 8, 1, 9, 4, 0, 0, time.UTC),
		CoverageStatus:  coverage,
		FindingsStatus:  domain.FindingsClean,
		PipelineVersion: pipelineVersion,
	}
	sealed, err := domain.WalkScanRunHasher{}.SetContentHash(run)
	if err != nil {
		t.Fatalf("sealing run: %v", err)
	}
	if perr := store.PutWalkScanRun(context.Background(), sealed); perr != nil {
		t.Fatalf("PutWalkScanRun: %v", perr)
	}
	return sealed
}

// seedSnapshot makes snapshot the store's latest, which is the one a scan
// started now would resolve.
func seedSnapshot(t testing.TB, store *fakeVulnStore, snapshot domain.DatabaseSnapshot) {
	t.Helper()
	if err := store.PutDatabaseSnapshot(context.Background(), snapshot, strings.NewReader("{}")); err != nil {
		t.Fatalf("PutDatabaseSnapshot: %v", err)
	}
}

// TestReusableRun_ServesACompletedRunAgainstTheSameSnapshot is the saving. The
// question a scan answers is fixed by the walk, the snapshot and the pipeline;
// when all three already have an answer, re-running govulncheck over the whole
// build list only reproduces it.
func TestReusableRun_ServesACompletedRunAgainstTheSameSnapshot(t *testing.T) {
	uc, store := reuseFixture(t, "v1")
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, store, snap)
	want := seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)

	gotReused, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, "")

	got := gotReused.Run
	if err != nil {
		t.Fatalf("ReusableRun: %v", err)
	}
	if !ok {
		t.Fatal("a completed run against the current snapshot was not offered for reuse")
	}
	if got.ID != want.ID {
		t.Errorf("reused run = %s, want %s", got.ID, want.ID)
	}
}

// TestReusableRun_RefusesADifferentSnapshot is the correctness gate. A new
// advisory generation is a new question, and the run that predates it did not
// answer it.
func TestReusableRun_RefusesADifferentSnapshot(t *testing.T) {
	uc, store := reuseFixture(t, "v1")
	seedRun(t, store, "vscan-1", reuseWalkID, vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z"), "v1", domain.CoverageComplete)
	seedSnapshot(t, store, vulntest.MustNew("vuln.go.dev", "2026-08-01T00:00:00Z"))

	if _, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil {
		t.Fatalf("ReusableRun: %v", err)
	} else if ok {
		t.Error("a run judged against an older advisory snapshot was served for a newer one")
	}
}

// TestReusableRun_RefusesAnIncompleteRun keeps reuse from freezing a coverage
// gap. A partial run left part of the build list unanalysed; serving it would
// report coverage this invocation never established and deny the operator the
// retry they are entitled to.
func TestReusableRun_RefusesAnIncompleteRun(t *testing.T) {
	for _, coverage := range []domain.CoverageStatus{domain.CoveragePartial, domain.CoverageFailed} {
		t.Run(string(coverage), func(t *testing.T) {
			uc, store := reuseFixture(t, "v1")
			snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
			seedSnapshot(t, store, snap)
			seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", coverage)

			if _, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil {
				t.Fatalf("ReusableRun: %v", err)
			} else if ok {
				t.Errorf("a %s run was offered for reuse", coverage)
			}
		})
	}
}

// TestReusableRun_RefusesASupersededPipeline makes a corrected scanner take
// effect on its own, exactly as the walk cache's pipeline check makes a
// corrected resolver take effect, rather than every caller having to know to
// pass a flag.
func TestReusableRun_RefusesASupersededPipeline(t *testing.T) {
	uc, store := reuseFixture(t, "v2")
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, store, snap)
	seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)

	if _, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil {
		t.Fatalf("ReusableRun: %v", err)
	} else if ok {
		t.Error("a run from a superseded pipeline version was served")
	}
}

// TestReusableRun_ServesARunAcrossARefetchOfTheSameDatabase pins the snapshot
// comparison on WHICH database, not on when it was downloaded. A --fresh fetch
// re-downloads the same advisory generation and holds it at nanosecond
// precision, while the store round-trips retrieval times at second precision; a
// comparison that included the time made a run unequal to the very snapshot it
// was judged against, and reuse never fired again after a fresh fetch.
func TestReusableRun_ServesARunAcrossARefetchOfTheSameDatabase(t *testing.T) {
	uc, store := reuseFixture(t, "v1")

	sealed, err := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z").
		WithContentHash("sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("WithContentHash: %v", err)
	}

	// The run was judged against a reading carrying sub-second precision.
	withNanos, err := domain.NewDatabaseSnapshot(sealed.Source(), sealed.Version(),
		sealed.RetrievedAt().Add(454*time.Millisecond), sealed.ContentHash())
	if err != nil {
		t.Fatalf("NewDatabaseSnapshot: %v", err)
	}
	seedRun(t, store, "vscan-1", reuseWalkID, withNanos, "v1", domain.CoverageComplete)

	// The store hands back the same generation at second precision.
	seedSnapshot(t, store, sealed)

	if _, ok, rerr := uc.ReusableRun(context.Background(), reuseWalkID, ""); rerr != nil {
		t.Fatalf("ReusableRun: %v", rerr)
	} else if !ok {
		t.Error("a run judged against this very advisory database was not reused because its download time differed")
	}
}

// TestReusableRun_RefusesAnotherWalksRun pins the key: verdicts belong to the
// dependency set they were derived over.
func TestReusableRun_RefusesAnotherWalksRun(t *testing.T) {
	uc, store := reuseFixture(t, "v1")
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, store, snap)
	seedRun(t, store, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)

	if _, ok, err := uc.ReusableRun(context.Background(), "walk-2", ""); err != nil {
		t.Fatalf("ReusableRun: %v", err)
	} else if ok {
		t.Error("one walk's scan run was offered as another walk's")
	}
}

// A prior run this build cannot reproduce cannot be shown to qualify, so it is
// never reused, and it is named rather than skipped unseen; a readable run
// beside it is still reused.
func TestReusableRun_SetAsideRunIsNotReusedAndIsNamed(t *testing.T) {
	var logged bytes.Buffer
	vulnStore := newFakeVulnStore()
	walkStore := newFakeWalkStore()
	if err := walkStore.PutWalk(context.Background(), walkdomain.WalkRecord{ID: reuseWalkID}); err != nil {
		t.Fatalf("seeding walk: %v", err)
	}
	uc := application.NewScanWalkUseCase(walkStore, vulnStore, nil, nil, nil, "v1",
		slog.New(slog.NewTextHandler(&logged, nil)))
	snap := vulntest.MustNew("vuln.go.dev", "2026-07-27T16:28:49Z")
	seedSnapshot(t, vulnStore, snap)
	vulnStore.runsAside = []recordseal.SetAsideRow{{
		Kind: "walk scan run", ID: "vscan-drifted", ContentHash: "sha256:d81f",
		Reason: recordseal.Drift(errors.New("content hash mismatch")),
	}}

	if reused, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil || ok {
		run := reused.Run
		t.Fatalf("ReusableRun = (%q, %v, %v), want no reuse and no error", run.ID, ok, err)
	}
	if !strings.Contains(logged.String(), "sha256:d81f") {
		t.Errorf("the set-aside run was not named:\n%s", logged.String())
	}

	seedRun(t, vulnStore, "vscan-1", reuseWalkID, snap, "v1", domain.CoverageComplete)
	if reused, ok, err := uc.ReusableRun(context.Background(), reuseWalkID, ""); err != nil || !ok || reused.Run.ID != "vscan-1" {
		run := reused.Run
		t.Errorf("ReusableRun = (%q, %v, %v), want the readable run reused", run.ID, ok, err)
	}
}
