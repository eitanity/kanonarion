package application_test

import (
	"testing"

	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/vuln/application"
	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/ports"
	"code.eitanity.com/kanonarion/internal/vuln/vulntest"
)

const (
	acrossOld = "2026-12-04T10:00:00Z"
	acrossNew = "2026-12-11T21:51:05Z"
)

// acrossIndex is the advisory index both snapshots hold for the walk's two
// modules, the stdlib among them, plus an entry for a module outside it.
func acrossIndex() ports.AdvisoryIndex {
	return ports.AdvisoryIndex{
		"example.com/mod":     {{ID: "GO-2026-0001", Modified: "2026-01-01T00:00:00Z", Fixed: "1.2.0"}},
		coordinate.StdlibPath: {{ID: "GO-2026-0002", Modified: "2026-02-01T00:00:00Z", Fixed: "1.25.1"}},
		"example.com/other":   {{ID: "GO-2026-0003", Modified: "2026-03-01T00:00:00Z"}},
	}
}

// acrossFixture stores a complete run against the older snapshot and makes the
// newer one the store's latest, with each snapshot's index as given.
func acrossFixture(t *testing.T, oldIndex, newIndex ports.AdvisoryIndex) (*fakeDatabase, func() (application.ReusedRun, bool)) {
	t.Helper()
	db := &fakeDatabase{indexBySnapshot: map[string]ports.AdvisoryIndex{acrossOld: oldIndex, acrossNew: newIndex}}
	uc, store := refreshFixture(t, db)
	old := vulntest.MustNew("vuln.go.dev", acrossOld)
	seedRun(t, store, "vscan-old", "walk-1", old, "v1", domain.CoverageComplete)
	seedSnapshot(t, store, vulntest.MustNew("vuln.go.dev", acrossNew))
	return db, func() (application.ReusedRun, bool) {
		r, ok, err := uc.ReusableRun(t.Context(), "walk-1", "")
		if err != nil {
			t.Fatalf("ReusableRun: %v", err)
		}
		return r, ok
	}
}

func TestReusableRun_ServesAcrossANewerSnapshotListingTheSameAdvisories(t *testing.T) {
	db, reuse := acrossFixture(t, acrossIndex(), acrossIndex())
	r, ok := reuse()
	if !ok {
		t.Fatal("a run whose walk the newer snapshot lists identically was not served")
	}
	if r.Run.ID != "vscan-old" || r.Run.Snapshot.Version() != acrossOld {
		t.Errorf("served %s against %s", r.Run.ID, r.Run.Snapshot.Version())
	}
	if !r.AcrossSnapshots() || r.Newest.Version() != acrossNew || r.ModulesCompared != 2 {
		t.Errorf("reuse = newest %q, compared %d; want %s and 2", r.Newest.Version(), r.ModulesCompared, acrossNew)
	}
	if n := db.snapshotCalls.Load() + db.latestVersionCalls.Load(); n != 0 {
		t.Errorf("reuse reached the network %d time(s)", n)
	}
}

func TestReusableRun_AnyDifferenceForAWalkModuleScans(t *testing.T) {
	for name, edit := range map[string]func(ports.AdvisoryIndex){
		"only the modified stamp": func(i ports.AdvisoryIndex) {
			i["example.com/mod"][0].Modified = "2026-12-10T00:00:00Z"
		},
		"a fixed version": func(i ports.AdvisoryIndex) { i[coordinate.StdlibPath][0].Fixed = "1.25.2" },
		"a new advisory": func(i ports.AdvisoryIndex) {
			i[coordinate.StdlibPath] = append(i[coordinate.StdlibPath], ports.AdvisoryIndexEntry{ID: "GO-2026-0009"})
		},
		"a removed module": func(i ports.AdvisoryIndex) { delete(i, "example.com/mod") },
	} {
		newer := acrossIndex()
		edit(newer)
		if r, ok := func() (application.ReusedRun, bool) { _, f := acrossFixture(t, acrossIndex(), newer); return f() }(); ok {
			t.Errorf("%s: served %s across a snapshot that changed the walk's advisories", name, r.Run.ID)
		}
	}
	// Control: a change outside the walk leaves the run served.
	newer := acrossIndex()
	newer["example.com/other"][0].Fixed = "9.9.9"
	if _, ok := func() (application.ReusedRun, bool) { _, f := acrossFixture(t, acrossIndex(), newer); return f() }(); !ok {
		t.Error("a change to a module outside the walk refused the run")
	}
}

func TestReusableRun_AnUnreadableIndexScans(t *testing.T) {
	for name, pair := range map[string][2]ports.AdvisoryIndex{
		"the run's snapshot": {nil, acrossIndex()},
		"the newest":         {acrossIndex(), nil},
	} {
		if _, ok := func() (application.ReusedRun, bool) { _, f := acrossFixture(t, pair[0], pair[1]); return f() }(); ok {
			t.Errorf("%s unreadable: the run was served", name)
		}
	}
}
