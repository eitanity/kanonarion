package cli

import (
	"archive/zip"
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// advisoryFixtureZip is a stored advisory database in the published layout:
// db.json naming version, an index, and one ID/<id>.json per advisory.
func advisoryFixtureZip(t *testing.T, version string, advisories map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, body string) {
		w, err := zw.Create(name)
		if err == nil {
			_, err = w.Write([]byte(body))
		}
		if err != nil {
			t.Fatalf("fixture zip %s: %v", name, err)
		}
	}
	add("index/db.json", `{"modified":"`+version+`"}`)
	add("index/modules.json", `[]`)
	for id, body := range advisories {
		add("ID/"+id+".json", body)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("fixture zip: %v", err)
	}
	return buf.Bytes()
}

func TestParseAdvisorySince_TakesRFC3339OrADateAndNothingElse(t *testing.T) {
	midnight := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		want time.Time
	}{
		{"2026-12-04", midnight},
		{"2026-12-04T00:00:00Z", midnight},
		// An offset is the same instant in UTC.
		{"2026-12-04T02:00:00+02:00", midnight},
		{"2026-12-04T21:12:45Z", time.Date(2026, 12, 4, 21, 12, 45, 0, time.UTC)},
	} {
		got, err := parseAdvisorySince(c.in)
		if err != nil || !got.Equal(c.want) || got.Location() != time.UTC {
			t.Errorf("parseAdvisorySince(%q) = %v, %v; want %v in UTC", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"04/12/2026", "2026-12-4", "2026-12-04 00:00:00", "2026-12-04T00:00:00", "yesterday", "2026-13-01", " 2026-12-04"} {
		_, err := parseAdvisorySince(bad)
		var ee *exitError
		if !errors.As(err, &ee) || ee.code != ExitConfig {
			t.Errorf("parseAdvisorySince(%q) = %v, want an exit-20 refusal", bad, err)
			continue
		}
		if !strings.Contains(ee.msg, "RFC3339") || !strings.Contains(ee.msg, "2026-12-04, read as midnight UTC") {
			t.Errorf("parseAdvisorySince(%q) refusal %q does not name both accepted forms", bad, ee.msg)
		}
	}
}

func TestAdvisoryListRequest_RefusesWhatCannotBeAnswered(t *testing.T) {
	t.Setenv("GOPROXY", "https://proxy.golang.org")
	for name, f := range map[string]vulnAdvisoryListFlags{
		"source without version": {snapshotSource: "vuln.go.dev"},
		"version without source": {snapshotVersion: "2026-12-11T21:51:05Z"},
		"fresh with a pin":       {fresh: true, snapshotSource: "vuln.go.dev", snapshotVersion: "2026-12-11T21:51:05Z"},
		"unknown state":          {state: "retracted"},
		"state in capitals":      {state: "LIVE"},
		"unparseable since":      {since: "04/12/2026"},
	} {
		_, err := advisoryListRequest(f)
		var ee *exitError
		if !errors.As(err, &ee) || ee.code != ExitConfig {
			t.Errorf("%s: err = %v, want exit 20", name, err)
		}
	}
	// Controls: the same flags, each made whole, are accepted.
	for name, f := range map[string]vulnAdvisoryListFlags{
		"pin":             {snapshotSource: "vuln.go.dev", snapshotVersion: "2026-12-11T21:51:05Z"},
		"fresh":           {fresh: true},
		"live":            {state: "live"},
		"withdrawn":       {state: "withdrawn"},
		"since as a date": {since: "2026-12-04"},
	} {
		if _, err := advisoryListRequest(f); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAdvisoryListRequest_FreshIsRefusedUnderGOPROXYOff(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	_, err := advisoryListRequest(vulnAdvisoryListFlags{fresh: true})
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != ExitConfig || !strings.Contains(ee.msg, "GOPROXY=off") {
		t.Fatalf("err = %v, want an exit-20 refusal naming GOPROXY=off", err)
	}
	// Without --fresh nothing is fetched, so the same environment lists.
	if _, err := advisoryListRequest(vulnAdvisoryListFlags{}); err != nil {
		t.Fatalf("control: %v", err)
	}
}
