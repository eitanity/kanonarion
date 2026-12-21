package golden_test

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/sqlitestore"
	"code.eitanity.com/kanonarion/internal/cli"
	vulnsqlite "code.eitanity.com/kanonarion/internal/vuln/adapters/store/sqlite"
	"code.eitanity.com/kanonarion/internal/vuln/vulntest"
)

const (
	advisoryOlder = "2026-12-01T00:00:00Z"
	advisoryNewer = "2026-12-11T21:51:05Z"
)

// advisoryEntries are the advisory shapes the listing has to keep apart: two
// packages of one module with a platform limit and a repeated CVE, a withdrawn
// advisory, a fix stated only in custom_ranges with no function named, and an
// advisory with no fixed version, modified inside the window, stating one
// module in two affected entries that both name html.Parse.
var advisoryEntries = map[string]string{
	"GO-2026-0101": `{"id":"GO-2026-0101","summary":"two packages of example.com/net",
		"aliases":["CVE-2026-1101","GHSA-aaaa-bbbb-cccc","CVE-2026-1101"],
		"published":"2026-12-05T00:00:00Z","modified":"2026-12-05T00:00:00Z",
		"database_specific":{"review_status":"REVIEWED"},
		"affected":[{"package":{"name":"example.com/net"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.9.0"}]}],
			"ecosystem_specific":{"imports":[
				{"path":"example.com/net/http2","symbols":["Framer.ReadFrame"],"goos":["linux"],"goarch":["amd64"]},
				{"path":"example.com/net/html","symbols":["Parse","Tokenizer.Next"]}]}}],
		"references":[{"type":"FIX","url":"https://example.com/fix/101"}]}`,
	"GO-2026-0102": `{"id":"GO-2026-0102","summary":"WITHDRAWN: out-of-range index in example.com/db",
		"aliases":["CVE-2026-1102"],
		"published":"2026-04-06T17:49:14Z","modified":"2026-12-06T00:00:00Z","withdrawn":"2026-12-06T00:00:00Z",
		"affected":[{"package":{"name":"example.com/db"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"1.4.0"}]}],
			"ecosystem_specific":{"imports":[{"path":"example.com/db","symbols":["Tx.Check"]}]}}]}`,
	"GO-2023-0103": `{"id":"GO-2023-0103","summary":"pseudo-version fix in example.com/mod/v5",
		"published":"2023-12-14T00:00:00Z","modified":"2025-08-18T00:00:00Z",
		"database_specific":{"review_status":"UNREVIEWED"},
		"affected":[{"package":{"name":"example.com/mod/v5"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],
			"ecosystem_specific":{"custom_ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.0.4-0.20231016150651-428517fef5b9"}]}]}}]}`,
	"GO-2025-0104": `{"id":"GO-2025-0104","summary":"no fixed version in example.com/net",
		"published":"2025-01-01T00:00:00Z","modified":"2026-12-08T00:00:00Z",
		"affected":[{"package":{"name":"example.com/net"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0.5.0"}]}],
			"ecosystem_specific":{"imports":[{"path":"example.com/net/html","symbols":["Parse","Render"]}]}},
			{"package":{"name":"example.com/net"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0.5.0"}]}],
			"ecosystem_specific":{"imports":[{"path":"example.com/net/idna","symbols":["ToASCII"]},{"path":"example.com/net/html","symbols":["Parse"]}]}}]}`,
}

// advisoryZip is a database in the published layout naming version and
// holding the given advisories.
func advisoryZip(t *testing.T, version string, ids ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, body string) {
		w, err := fixtureZipEntry(zw, name)
		if err == nil {
			_, err = w.Write([]byte(body))
		}
		if err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}
	add("index/db.json", `{"modified":"`+version+`"}`)
	add("index/modules.json", `[]`)
	for _, id := range ids {
		add("ID/"+id+".json", advisoryEntries[id])
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("closing the advisory database: %v", err)
	}
	return buf.Bytes()
}

// putAdvisorySnapshot stores one sealed snapshot in the store at root.
func putAdvisorySnapshot(t *testing.T, root, version string, retrieved time.Time, body []byte) {
	t.Helper()
	db, err := sqlitestore.Open(filepath.Join(root, "mirror.db"), vulnsqlite.Migrations(), sqlitestore.IntentCreate)
	if err != nil {
		t.Fatalf("opening the advisory store: %v", err)
	}
	defer func() { _ = db.Close() }()
	s := vulntest.MustSealOver("vuln.go.dev", version, retrieved, body)
	if err := vulnsqlite.New(db).PutDatabaseSnapshot(context.Background(), s, bytes.NewReader(body)); err != nil {
		t.Fatalf("storing snapshot %s: %v", version, err)
	}
}

// buildAdvisoryStore holds an older snapshot with one advisory and a newer one
// with all four.
func buildAdvisoryStore(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	putAdvisorySnapshot(t, root, advisoryOlder, time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC), advisoryZip(t, advisoryOlder, "GO-2023-0103"))
	putAdvisorySnapshot(t, root, advisoryNewer, time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC),
		advisoryZip(t, advisoryNewer, "GO-2023-0103", "GO-2025-0104", "GO-2026-0101", "GO-2026-0102"))
	return root
}

// advisoryCases record the listing and the single-advisory read, both
// channels, populated, filtered, zero and refused.
func advisoryCases(t *testing.T, emptyStore string) []cmdCase {
	t.Helper()
	store := buildAdvisoryStore(t)
	both := func(name, why string, args ...string) []cmdCase {
		return []cmdCase{
			{name: name + "_text", args: args, storeRoot: store, why: why},
			{name: name + "_json", args: append(append([]string{}, args...), "--json"), storeRoot: store, why: why},
		}
	}
	var cases []cmdCase
	cases = append(cases, both("advisory_list", "every advisory of the newest snapshot: withdrawn state, names-no-function, CVEs once",
		"vuln-advisory-list")...)
	cases = append(cases, both("advisory_list_since", "the date form of --since, inclusive on modified, each row's change",
		"vuln-advisory-list", "--since", "2026-12-04")...)
	cases = append(cases, both("advisory_list_since_uncovered", "a window the newest snapshot was published before: stated, with --fresh",
		"vuln-advisory-list", "--since", "2026-12-12")...)
	cases = append(cases, both("advisory_list_symbol", "a qualified --symbol, and how many advisories name no function to match",
		"vuln-advisory-list", "--symbol", "example.com/net/html.Parse")...)
	cases = append(cases, both("advisory_list_zero", "the filtered zero names the filter and the snapshot",
		"vuln-advisory-list", "--module", "example.com/absent", "--state", "withdrawn")...)
	cases = append(cases, both("advisory_list_pinned", "a pinned older snapshot is read, not the newest",
		"vuln-advisory-list", "--snapshot-source", "vuln.go.dev", "--snapshot-version", advisoryOlder)...)
	cases = append(cases, both("advisory_list_pin_unheld", "a pin the store does not hold is exit 4 naming what it holds",
		"vuln-advisory-list", "--snapshot-source", "vuln.go.dev", "--snapshot-version", "2020-01-01T00:00:00Z")...)
	cases = append(cases, both("advisory_show", "one advisory: functions under their own package, platforms, ranges",
		"vuln-advisory-show", "GO-2026-0101")...)
	cases = append(cases, both("advisory_show_withdrawn_by_cve", "an alias reaches the advisory; the withdrawal date is stated",
		"vuln-advisory-show", "CVE-2026-1102")...)
	cases = append(cases, both("advisory_show_custom_range", "a fix stated only in a custom range, and no function named",
		"vuln-advisory-show", "GO-2023-0103")...)
	cases = append(cases, both("advisory_show_module_twice", "one module in two affected entries: both shown as stated, html.Parse counted once",
		"vuln-advisory-show", "GO-2025-0104")...)
	cases = append(cases, both("advisory_show_miss", "an id no advisory carries: exit 4, the snapshot searched, --fresh",
		"vuln-advisory-show", "GO-2099-0001")...)
	cases = append(cases,
		cmdCase{name: "advisory_list_since_unparseable_text", args: []string{"vuln-advisory-list", "--since", "04/12/2026"},
			storeRoot: store, why: "an unparseable --since is exit 20 naming both accepted forms"},
		cmdCase{name: "advisory_list_fresh_offline_text", args: []string{"vuln-advisory-list", "--fresh"},
			env: map[string]string{"GOPROXY": "off"}, storeRoot: store, why: "--fresh under GOPROXY=off is refused before anything is read"},
		cmdCase{name: "advisory_list_empty_store_text", args: []string{"vuln-advisory-list"},
			storeRoot: emptyStore, why: "a store with no snapshot says so and names --fresh"},
		cmdCase{name: "advisory_list_empty_store_json", args: []string{"vuln-advisory-list", "--json"},
			storeRoot: emptyStore, why: "a store with no snapshot says so and names --fresh"},
	)
	return cases
}

// refreshStore is a store holding the newer snapshot under the fixture
// version, configured to fetch from m.
func refreshStore(t *testing.T, m *vulnMirror, version string) string {
	t.Helper()
	root := t.TempDir()
	putAdvisorySnapshot(t, root, version, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), advisoryZip(t, version, "GO-2023-0103"))
	writeFile(t, filepath.Join(root, "config.yaml"), "version: \"3\"\nvulndb:\n  url: "+m.base()+"\n")
	return root
}

// runAdvisoryRefresh runs `vuln-advisory-list --fresh` against store.
func runAdvisoryRefresh(t *testing.T, store string, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	t.Setenv("GOPROXY", "https://127.0.0.1:1")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KANONARION_STORE", store)
	var out, errBuf bytes.Buffer
	err := cli.Run(append([]string{"vuln-advisory-list", "--fresh", "--limit", "1"}, args...), &out, &errBuf)
	if err != nil {
		errBuf.WriteString(err.Error())
	}
	return out.String(), errBuf.String(), cli.ExitCodeForError(err)
}

func TestAdvisoryRefresh_UnchangedGenerationDownloadsNoBodyAndWritesNothing(t *testing.T) {
	m := newVulnMirror(t, auditVulnDB(t), http.StatusOK)
	onlyTheMirror(t, m)
	store := refreshStore(t, m, auditSnapshotVersion)
	before := storedSnapshots(t, store)
	_, stderr, code := runAdvisoryRefresh(t, store)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
	for _, p := range m.requested() {
		if strings.HasSuffix(p, ".zip") {
			t.Errorf("downloaded %s for an unchanged generation", p)
		}
	}
	if after := storedSnapshots(t, store); len(after) != len(before) {
		t.Errorf("snapshots %d -> %d", len(before), len(after))
	}
	if !strings.Contains(stderr, "unchanged") {
		t.Errorf("stderr does not state the outcome:\n%s", stderr)
	}
}

func TestAdvisoryRefresh_NewGenerationStoresOneSnapshotByTheRefreshRoute(t *testing.T) {
	m := newVulnMirror(t, auditVulnDB(t), http.StatusOK)
	onlyTheMirror(t, m)
	store := refreshStore(t, m, "2026-01-01T00:00:00Z")
	stdout, stderr, code := runAdvisoryRefresh(t, store, "--json")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, stderr)
	}
	after := storedSnapshots(t, store)
	if len(after) != 2 {
		t.Fatalf("snapshots after the refresh: %v, want the stored one and the new one", after)
	}
	if !strings.Contains(stdout, `"outcome": "downloaded"`) || !strings.Contains(stdout, `"version": "`+auditSnapshotVersion+`",`+"\n"+`    "origin": "`+m.base()) {
		t.Errorf("the document does not list the new snapshot:\n%s", stdout)
	}
	if stderr != "" {
		t.Errorf("--json wrote to stderr:\n%s", stderr)
	}
	events := auditLinesOfType(t, store, "advisory_snapshot_recorded")
	if len(events) != 1 || !strings.Contains(events[0], `"acquisition_route":"advisory_refresh"`) {
		t.Errorf("events = %v, want one advisory_snapshot_recorded by advisory_refresh", events)
	}
}

func TestAdvisoryRefresh_FailureExitsTwoWithNothingListed(t *testing.T) {
	m := newVulnMirror(t, nil, http.StatusInternalServerError)
	onlyTheMirror(t, m)
	store := refreshStore(t, m, advisoryOlder)
	for _, extra := range [][]string{nil, {"--json"}} {
		stdout, stderr, code := runAdvisoryRefresh(t, store, extra...)
		if code != 2 || stdout != "" {
			t.Errorf("%v: exit %d, stdout %q; want exit 2 and nothing listed", extra, code, stdout)
		}
		if !strings.Contains(stderr, "refresh failed") {
			t.Errorf("%v: stderr does not state the failure:\n%s", extra, stderr)
		}
	}
	if n := len(storedSnapshots(t, store)); n != 1 {
		t.Errorf("a failed refresh left %d snapshots", n)
	}
}
