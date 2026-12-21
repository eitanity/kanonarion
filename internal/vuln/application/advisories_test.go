package application_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/audit"
	"code.eitanity.com/kanonarion/internal/vuln/application"
	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/vulntest"
)

// fakeAdvisoryReader serves a fixed advisory set for any snapshot and records
// which snapshot it was asked for.
type fakeAdvisoryReader struct {
	advisories []domain.Advisory
	err        error
	asked      []domain.DatabaseSnapshot
}

func (f *fakeAdvisoryReader) SnapshotAdvisories(_ context.Context, s domain.DatabaseSnapshot) ([]domain.Advisory, error) {
	f.asked = append(f.asked, s)
	return slices.Clone(f.advisories), f.err
}

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// listedAdvisories are four advisories over two modules: one withdrawn, one
// naming no function, two published at the same instant to exercise the
// tie-break.
func listedAdvisories() []domain.Advisory {
	withdrawn := utc("2026-12-06T00:00:00Z")
	fn := func(path string, names ...string) []domain.AdvisoryModule {
		return []domain.AdvisoryModule{{Module: path, Packages: []domain.AdvisoryPackage{{Path: path, Functions: names}}}}
	}
	return []domain.Advisory{
		{ID: "GO-2026-0003", Aliases: []string{"CVE-2026-0003"}, Published: utc("2026-12-05T00:00:00Z"), Modified: utc("2026-12-05T00:00:00Z"), Affected: fn("example.com/a", "Parse")},
		{ID: "GO-2026-0001", Published: utc("2026-01-01T00:00:00Z"), Modified: utc("2026-12-06T00:00:00Z"), Withdrawn: &withdrawn, Affected: fn("example.com/b", "Open")},
		{ID: "GO-2026-0004", Published: utc("2026-12-05T00:00:00Z"), Modified: utc("2026-12-05T00:00:00Z"), Affected: fn("example.com/a")},
		{ID: "GO-2025-0009", Published: utc("2025-06-01T00:00:00Z"), Modified: utc("2025-06-01T00:00:00Z"), Affected: fn("example.com/b", "Parse")},
	}
}

func storeHolding(t *testing.T, version string) (*fakeVulnStore, domain.DatabaseSnapshot) {
	t.Helper()
	st := newFakeVulnStore()
	s := vulntest.MustNew("vuln.go.dev", version)
	if err := st.PutDatabaseSnapshot(t.Context(), s, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	return st, s
}

var errEOF = errors.New("unreadable")

func boolp(b bool) *bool { return &b }

func mustList(t *testing.T, uc *application.QueryAdvisoriesUseCase, req application.AdvisoryListRequest) application.AdvisoryListResult {
	t.Helper()
	res, err := uc.ListAdvisories(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func fmtBoolp(b *bool) string {
	if b == nil {
		return "nil"
	}
	return strconv.FormatBool(*b)
}

func ids(advs []domain.Advisory) []string {
	out := make([]string, len(advs))
	for i, a := range advs {
		out[i] = a.ID
	}
	return out
}

func TestListAdvisories_SortsFiltersAndPages(t *testing.T) {
	st, snap := storeHolding(t, "2026-12-11T21:51:05Z")
	reader := &fakeAdvisoryReader{advisories: listedAdvisories()}
	uc := application.NewQueryAdvisoriesUseCase(st, reader)

	list := func(req application.AdvisoryListRequest) application.AdvisoryListResult { return mustList(t, uc, req) }
	res := list(application.AdvisoryListRequest{})
	if res.Snapshot != snap || res.Total != 4 || res.Matched != 4 || res.Truncated || res.SinceCovered != nil {
		t.Errorf("unfiltered: %+v", res)
	}
	if got := ids(res.Advisories); !slices.Equal(got, []string{"GO-2026-0003", "GO-2026-0004", "GO-2026-0001", "GO-2025-0009"}) {
		t.Errorf("order = %v, want newest publication first, then id", got)
	}

	page := list(application.AdvisoryListRequest{Limit: 2, Offset: 1})
	if got := ids(page.Advisories); !slices.Equal(got, []string{"GO-2026-0004", "GO-2026-0001"}) || !page.Truncated || page.Matched != 4 {
		t.Errorf("page = %v truncated %v matched %d", got, page.Truncated, page.Matched)
	}
	last := list(application.AdvisoryListRequest{Limit: 2, Offset: 2})
	if last.Truncated || len(last.Advisories) != 2 {
		t.Errorf("last page: %d rows truncated %v", len(last.Advisories), last.Truncated)
	}
	past := list(application.AdvisoryListRequest{Offset: 9})
	if len(past.Advisories) != 0 || past.Matched != 4 {
		t.Errorf("paged past: %+v", past)
	}
}

func TestListAdvisories_FiltersByStateAndModule(t *testing.T) {
	st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
	uc := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{advisories: listedAdvisories()})
	list := func(req application.AdvisoryListRequest) application.AdvisoryListResult { return mustList(t, uc, req) }
	gone := list(application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{State: domain.AdvisoryWithdrawn}})
	if got := ids(gone.Advisories); !slices.Equal(got, []string{"GO-2026-0001"}) {
		t.Errorf("withdrawn = %v", got)
	}
	mod := list(application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{Module: "example.com/b"}})
	if got := ids(mod.Advisories); !slices.Equal(got, []string{"GO-2026-0001", "GO-2025-0009"}) {
		t.Errorf("module = %v", got)
	}
}

func TestListAdvisories_SymbolStatesHowManyCouldNotMatch(t *testing.T) {
	st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
	uc := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{advisories: listedAdvisories()})
	res, err := uc.ListAdvisories(t.Context(), application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{Module: "example.com/a", Symbol: "Parse"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res.Advisories); !slices.Equal(got, []string{"GO-2026-0003"}) {
		t.Errorf("matched %v", got)
	}
	if res.SymbolConsidered != 2 || res.SymbolNamesNoFunction != 1 {
		t.Errorf("considered %d, names no function %d; want 2 and 1", res.SymbolConsidered, res.SymbolNamesNoFunction)
	}
	plain := mustList(t, uc, application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{Module: "example.com/a"}})
	if plain.SymbolConsidered != 0 || plain.SymbolNamesNoFunction != 0 {
		t.Errorf("without --symbol the counts are %d/%d", plain.SymbolConsidered, plain.SymbolNamesNoFunction)
	}
}

func TestListAdvisories_SinceStatesWhetherTheSnapshotCoversTheWindow(t *testing.T) {
	for _, c := range []struct {
		version, since string
		want           *bool
	}{
		{"2026-12-11T21:51:05Z", "2026-12-04T00:00:00Z", boolp(true)},
		{"2026-12-11T21:51:05Z", "2026-12-11T21:51:05Z", boolp(true)},
		{"2026-12-11T21:51:05Z", "2026-12-11T21:51:06Z", boolp(false)},
		{"gen-7", "2026-12-04T00:00:00Z", nil},
	} {
		st, _ := storeHolding(t, c.version)
		uc := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{advisories: listedAdvisories()})
		since := utc(c.since)
		res, err := uc.ListAdvisories(t.Context(), application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{Since: &since}})
		if err != nil {
			t.Fatal(err)
		}
		if (res.SinceCovered == nil) != (c.want == nil) || (c.want != nil && *res.SinceCovered != *c.want) {
			t.Errorf("snapshot %s since %s: covered %s, want %s", c.version, c.since, fmtBoolp(res.SinceCovered), fmtBoolp(c.want))
		}
	}
	st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
	uc := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{advisories: listedAdvisories()})
	since := utc("2026-12-05T00:00:00Z")
	res := mustList(t, uc, application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{Since: &since}})
	if got := ids(res.Advisories); !slices.Equal(got, []string{"GO-2026-0003", "GO-2026-0004", "GO-2026-0001"}) {
		t.Errorf("since is inclusive on modified: %v", got)
	}
}

func TestShowAdvisory_FindsByIDOrAliasAndCountsOnAMiss(t *testing.T) {
	st, snap := storeHolding(t, "2026-12-11T21:51:05Z")
	uc := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{advisories: listedAdvisories()})
	for _, id := range []string{"GO-2026-0003", "CVE-2026-0003"} {
		res, err := uc.ShowAdvisory(t.Context(), id, "", "")
		if err != nil || !res.Found || res.Advisory.ID != "GO-2026-0003" || res.Snapshot != snap {
			t.Errorf("ShowAdvisory(%q) = %+v, %v", id, res, err)
		}
	}
	miss, err := uc.ShowAdvisory(t.Context(), "GO-2099-0001", "", "")
	if err != nil || miss.Found || miss.Total != 4 {
		t.Errorf("miss = %+v, %v", miss, err)
	}
}

func TestQueryAdvisories_ResolvesThePinOrRefuses(t *testing.T) {
	st, snap := storeHolding(t, "2026-12-11T21:51:05Z")
	reader := &fakeAdvisoryReader{advisories: listedAdvisories()}
	uc := application.NewQueryAdvisoriesUseCase(st, reader)
	if _, err := uc.ListAdvisories(t.Context(), application.AdvisoryListRequest{SnapshotSource: "vuln.go.dev", SnapshotVersion: snap.Version()}); err != nil {
		t.Fatalf("held pin: %v", err)
	}
	if reader.asked[len(reader.asked)-1] != snap {
		t.Errorf("read %v, want the pinned snapshot", reader.asked)
	}
	_, err := uc.ShowAdvisory(t.Context(), "x", "vuln.go.dev", "2020-01-01T00:00:00Z")
	var notHeld *application.SnapshotNotHeldError
	if !errors.As(err, &notHeld) || len(notHeld.Held) != 1 || !strings.Contains(err.Error(), "vuln.go.dev@2020-01-01T00:00:00Z") {
		t.Errorf("unheld pin: %v", err)
	}
	if _, err := uc.ListAdvisories(t.Context(), application.AdvisoryListRequest{SnapshotSource: "vuln.go.dev"}); err == nil {
		t.Error("a source without a version was accepted")
	}
	for _, st := range []domain.AdvisoryState{"Parse", "LIVE", "retracted"} {
		if _, err := uc.ListAdvisories(t.Context(), application.AdvisoryListRequest{Filter: domain.AdvisoryFilter{State: st}}); err == nil {
			t.Errorf("state %q was accepted, so it would list nothing as an answer", st)
		}
	}
	empty := application.NewQueryAdvisoriesUseCase(newFakeVulnStore(), reader)
	if _, err := empty.ListAdvisories(t.Context(), application.AdvisoryListRequest{}); !errors.Is(err, application.ErrNoAdvisorySnapshot) {
		t.Errorf("empty store: %v", err)
	}
	if _, err := empty.ShowAdvisory(t.Context(), "x", "", ""); !errors.Is(err, application.ErrNoAdvisorySnapshot) {
		t.Errorf("empty store show: %v", err)
	}
	broken := application.NewQueryAdvisoriesUseCase(st, &fakeAdvisoryReader{err: errEOF})
	if _, err := broken.ListAdvisories(t.Context(), application.AdvisoryListRequest{}); !errors.Is(err, errEOF) {
		t.Errorf("unreadable snapshot list: %v", err)
	}
	if _, err := broken.ShowAdvisory(t.Context(), "x", "", ""); !errors.Is(err, errEOF) {
		t.Errorf("unreadable snapshot show: %v", err)
	}
	failing := newFakeVulnStore()
	failing.errOnGetLatestSnap = errEOF
	if _, err := application.NewQueryAdvisoriesUseCase(failing, reader).ListAdvisories(t.Context(), application.AdvisoryListRequest{}); !errors.Is(err, errEOF) {
		t.Errorf("store failure: %v", err)
	}
}

func TestRefreshAdvisories_UnchangedGenerationDownloadsNothing(t *testing.T) {
	st, stored := storeHolding(t, "2026-12-11T21:51:05Z")
	db := &fakeDatabase{snapshot: stored}
	sink := &recordingAuditSink{}
	got, err := application.NewRefreshAdvisoriesUseCase(st, db, sink, nil).Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != application.RefreshUnchanged || got.Snapshot != stored || got.PriorVersion != stored.Version() || got.PublishedVersion != stored.Version() {
		t.Errorf("refresh = %+v", got)
	}
	if n := db.snapshotCalls.Load(); n != 0 {
		t.Errorf("downloaded the body %d time(s) for an unchanged generation", n)
	}
	if len(sink.events) != 0 || len(st.snapshots) != 1 {
		t.Errorf("wrote %d event(s), holds %d snapshot(s)", len(sink.events), len(st.snapshots))
	}
}

func TestRefreshAdvisories_NewGenerationStoresOneSnapshotByTheRefreshRoute(t *testing.T) {
	st, stored := storeHolding(t, "2026-12-11T21:51:05Z")
	fresh := vulntest.MustSealOver("vuln.go.dev", "2026-12-20T10:00:00Z", snapshotAuditNow, []byte("vulndb content"))
	db := &fakeDatabase{snapshot: fresh, content: "vulndb content"}
	sink := &recordingAuditSink{}
	got, err := application.NewRefreshAdvisoriesUseCase(st, db, sink, nil).Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != application.RefreshDownloaded || got.Snapshot.Version() != fresh.Version() || got.PriorVersion != stored.Version() {
		t.Errorf("refresh = %+v", got)
	}
	if db.snapshotCalls.Load() != 1 || len(st.snapshots) != 2 {
		t.Errorf("downloads %d, snapshots held %d", db.snapshotCalls.Load(), len(st.snapshots))
	}
	events := sink.ofType(audit.EventAdvisorySnapshotRecorded)
	if len(events) != 1 || len(sink.events) != 1 {
		t.Fatalf("events = %+v, want one advisory_snapshot_recorded", sink.events)
	}
	assertPayload(t, events[0].Payload, "acquisition_route", "advisory_refresh")
	assertPayload(t, events[0].Payload, "snapshot_version", fresh.Version())

	// An empty store has nothing to compare with, so it downloads.
	empty := newFakeVulnStore()
	first, err := application.NewRefreshAdvisoriesUseCase(empty, db, nil, nil).Refresh(t.Context())
	if err != nil || first.Outcome != application.RefreshDownloaded || first.PriorVersion != "" {
		t.Errorf("empty store refresh = %+v, %v", first, err)
	}
}

func TestRefreshAdvisories_EveryFailureIsReturned(t *testing.T) {
	cause := errors.New("unreachable")
	fresh := vulntest.MustNew("vuln.go.dev", "2026-12-20T10:00:00Z")
	for name, mk := range map[string]func() (*fakeVulnStore, *fakeDatabase){
		"generation read": func() (*fakeVulnStore, *fakeDatabase) {
			st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
			return st, &fakeDatabase{snapshot: fresh, latestVersionErr: cause}
		},
		"download": func() (*fakeVulnStore, *fakeDatabase) {
			st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
			return st, &fakeDatabase{snapshot: fresh, latestVersion: fresh.Version(), err: cause}
		},
		"persist": func() (*fakeVulnStore, *fakeDatabase) {
			st, _ := storeHolding(t, "2026-12-11T21:51:05Z")
			st.errOnPutSnap = cause
			return st, &fakeDatabase{snapshot: fresh}
		},
		"stored read": func() (*fakeVulnStore, *fakeDatabase) {
			st := newFakeVulnStore()
			st.errOnGetLatestSnap = cause
			return st, &fakeDatabase{snapshot: fresh}
		},
	} {
		st, db := mk()
		if _, err := application.NewRefreshAdvisoriesUseCase(st, db, nil, nil).Refresh(t.Context()); !errors.Is(err, cause) {
			t.Errorf("%s: err = %v, want the cause returned", name, err)
		}
	}
}
