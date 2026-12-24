package osv_test

import (
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/vuln/adapters/vulndb/osv"
	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/ports"
)

// listingAdvisories cover the shapes a scan's decode flattens or ignores:
// functions in two packages, a fix stated only in custom_ranges, a platform
// limit, a review status, a CVE listed twice, and a withdrawal.
var listingAdvisories = map[string]string{
	"GO-2026-0001": `{
		"id": "GO-2026-0001", "summary": "two packages", "details": "d",
		"aliases": ["CVE-2026-0001", "GHSA-xxxx-yyyy-zzzz", "CVE-2026-0001"],
		"published": "2026-12-01T00:00:00Z", "modified": "2026-12-05T00:00:00Z",
		"database_specific": {"review_status": "REVIEWED"},
		"references": [{"type": "FIX", "url": "https://example.com/fix"}],
		"affected": [{
			"package": {"name": "golang.org/x/net"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.9.0"}]}],
			"ecosystem_specific": {"imports": [
				{"path": "golang.org/x/net/http2", "symbols": ["Framer.ReadFrame", "Framer.ReadFrame"], "goos": ["linux"], "goarch": ["amd64"]},
				{"path": "golang.org/x/net/html", "symbols": ["Parse"]}
			]}
		}]
	}`,
	"GO-2026-0002": `{
		"id": "GO-2026-0002", "summary": "custom range only",
		"published": "2024-01-02T00:00:00Z", "modified": "2025-08-18T00:00:00Z",
		"withdrawn": "2025-08-18T00:00:00Z",
		"database_specific": {"review_status": "UNREVIEWED"},
		"affected": [{
			"package": {"name": "example.com/mod/v5"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
			"ecosystem_specific": {"custom_ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.0.4-0.20231016150651-428517fef5b9"}]}]}
		}]
	}`,
}

func listingDB(t *testing.T, advisories map[string]string) *osv.Database {
	t.Helper()
	return advisorySnapshotDB(t, []map[string]any{{"path": "golang.org/x/net", "vulns": []map[string]any{{"id": "GO-2026-0001"}}}}, advisories)
}

func TestSnapshotAdvisories_KeepsWhatAScanFlattens(t *testing.T) {
	advs, err := listingDB(t, listingAdvisories).SnapshotAdvisories(t.Context(), pinnedSnapshot(t))
	if err != nil {
		t.Fatalf("SnapshotAdvisories: %v", err)
	}
	if len(advs) != 2 {
		t.Fatalf("got %d advisories, want 2", len(advs))
	}
	a, b := advs[0], advs[1]
	if a.ID != "GO-2026-0001" || b.ID != "GO-2026-0002" {
		t.Fatalf("ids %s, %s", a.ID, b.ID)
	}
	checkTwoPackageListing(t, a)
	checkCustomRangeListing(t, b)
	if a.ReviewStatus != "REVIEWED" || b.ReviewStatus != "UNREVIEWED" {
		t.Errorf("review status %q / %q", a.ReviewStatus, b.ReviewStatus)
	}
}

// checkTwoPackageListing checks the advisory naming functions in two packages.
func checkTwoPackageListing(t *testing.T, a domain.Advisory) {
	t.Helper()
	if !slices.Equal(a.Aliases, []string{"CVE-2026-0001", "GHSA-xxxx-yyyy-zzzz"}) {
		t.Errorf("aliases = %v, want the repeated CVE once", a.Aliases)
	}
	pkgs := a.Affected[0].Packages
	if len(pkgs) != 2 || pkgs[0].Path != "golang.org/x/net/http2" || pkgs[1].Path != "golang.org/x/net/html" {
		t.Fatalf("packages = %+v, want each function under its own package", pkgs)
	}
	if !slices.Equal(pkgs[0].Functions, []string{"Framer.ReadFrame"}) || !slices.Equal(pkgs[1].Functions, []string{"Parse"}) {
		t.Errorf("functions = %v / %v", pkgs[0].Functions, pkgs[1].Functions)
	}
	if !slices.Equal(pkgs[0].GOOS, []string{"linux"}) || !slices.Equal(pkgs[0].GOARCH, []string{"amd64"}) {
		t.Errorf("platforms = %v / %v", pkgs[0].GOOS, pkgs[0].GOARCH)
	}
	if a.State() != domain.AdvisoryLive {
		t.Errorf("state %s", a.State())
	}
	if len(a.References) != 1 || a.References[0].Type != "FIX" {
		t.Errorf("references = %+v", a.References)
	}
}

// checkCustomRangeListing checks the withdrawn advisory whose only fix is in a
// custom range.
func checkCustomRangeListing(t *testing.T, b domain.Advisory) {
	t.Helper()
	if b.State() != domain.AdvisoryWithdrawn {
		t.Errorf("state %s", b.State())
	}
	cr := b.Affected[0].CustomRanges
	if len(cr) != 1 || cr[0].Type != "ECOSYSTEM" || cr[0].Events[1].Fixed != "5.0.4-0.20231016150651-428517fef5b9" {
		t.Errorf("custom ranges = %+v, want the only fix kept", cr)
	}
	if b.Affected[0].Ranges[0].Events[0].Introduced != "0" {
		t.Errorf("ranges = %+v", b.Affected[0].Ranges)
	}
	if b.Affected[0].Packages != nil || b.Aliases != nil || b.References != nil {
		t.Errorf("absent arrays decoded as present: %+v", b)
	}
}

func TestSnapshotAdvisories_AnUndecodableEntryFailsTheRead(t *testing.T) {
	for name, body := range map[string]string{
		"not json": `{"id": `,
		"no id":    `{"summary": "x"}`,
		"oversize": `{"id": "GO-2026-0009", "details": "` + strings.Repeat("x", 1<<20) + `"}`,
	} {
		bad := map[string]string{"GO-2026-0001": listingAdvisories["GO-2026-0001"], "GO-2026-0009": body}
		if _, err := listingDB(t, bad).SnapshotAdvisories(t.Context(), pinnedSnapshot(t)); err == nil ||
			!strings.Contains(err.Error(), "ID/GO-2026-0009.json") {
			t.Errorf("%s: err = %v, want the read refused naming the entry", name, err)
		}
	}
	// Control: the same snapshot without the bad entry reads.
	if _, err := listingDB(t, map[string]string{"GO-2026-0001": listingAdvisories["GO-2026-0001"]}).
		SnapshotAdvisories(t.Context(), pinnedSnapshot(t)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// integrityFailingStore is a store whose snapshot bytes do not hash to their
// seal.
type integrityFailingStore struct{ fakeVulnStore }

func (integrityFailingStore) GetDatabaseSnapshot(context.Context, domain.DatabaseSnapshot) (io.ReadCloser, error) {
	return nil, ports.ErrSnapshotIntegrity
}

func TestSnapshotAdvisories_RefusesASnapshotFailingItsSeal(t *testing.T) {
	db := osv.New(goenv.New(), nil, &integrityFailingStore{}, testClock)
	if _, err := db.SnapshotAdvisories(t.Context(), pinnedSnapshot(t)); !errors.Is(err, ports.ErrSnapshotIntegrity) {
		t.Fatalf("err = %v, want the integrity refusal", err)
	}
	if _, err := db.SnapshotAdvisories(t.Context(), domain.DatabaseSnapshot{}); !errors.Is(err, domain.ErrZeroSnapshot) {
		t.Fatalf("zero snapshot: err = %v", err)
	}
}
