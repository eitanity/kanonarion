package domain_test

import (
	"slices"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/vuln/domain"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func ptr(t time.Time) *time.Time { return &t }

// twoPackages names one function in each of two packages of one module, the
// shape a flattened symbol list loses.
func twoPackages() domain.Advisory {
	return domain.Advisory{
		ID:        "GO-2026-0002",
		Aliases:   []string{"CVE-2026-0002", "GHSA-aaaa-bbbb-cccc"},
		Published: at("2026-12-01T00:00:00Z"),
		Modified:  at("2026-12-05T00:00:00Z"),
		Affected: []domain.AdvisoryModule{{
			Module: "golang.org/x/net",
			Packages: []domain.AdvisoryPackage{
				{Path: "golang.org/x/net/http2", Functions: []string{"Framer.ReadFrame"}},
				{Path: "golang.org/x/net/html", Functions: []string{"Parse", "Tokenizer.Next"}},
			},
		}},
	}
}

func TestAdvisory_StateReadsTheWithdrawalTimeNotTheSummary(t *testing.T) {
	live := domain.Advisory{Summary: "WITHDRAWN: looks withdrawn"}
	if got := live.State(); got != domain.AdvisoryLive {
		t.Errorf("a summary prefix made the state %q; only the withdrawal time decides it", got)
	}
	gone := domain.Advisory{Withdrawn: ptr(at("2026-04-08T13:33:56Z"))}
	if got := gone.State(); got != domain.AdvisoryWithdrawn {
		t.Errorf("state = %q, want withdrawn", got)
	}
}

func TestAdvisory_FunctionCountIsPerPackage(t *testing.T) {
	a := twoPackages()
	if got := a.FunctionCount(); got != 3 {
		t.Errorf("FunctionCount = %d, want 3", got)
	}
	if a.NamesNoFunction() {
		t.Error("an advisory naming three functions reported naming none")
	}
	none := domain.Advisory{Affected: []domain.AdvisoryModule{{Module: "m", Packages: []domain.AdvisoryPackage{{Path: "m"}}}}}
	if none.FunctionCount() != 0 || !none.NamesNoFunction() {
		t.Errorf("a package with no function: count %d, names none %v", none.FunctionCount(), none.NamesNoFunction())
	}
}

func TestAdvisory_CVEsModulesAndNames(t *testing.T) {
	a := twoPackages()
	if got := a.CVEs(); !slices.Equal(got, []string{"CVE-2026-0002"}) {
		t.Errorf("CVEs = %v", got)
	}
	if got := (domain.Advisory{Aliases: []string{"GHSA-x"}}).CVEs(); got != nil {
		t.Errorf("CVEs of an advisory with none = %v, want nil", got)
	}
	if got := a.Modules(); !slices.Equal(got, []string{"golang.org/x/net"}) {
		t.Errorf("Modules = %v", got)
	}
	for _, id := range []string{"GO-2026-0002", "CVE-2026-0002", "GHSA-aaaa-bbbb-cccc"} {
		if !a.Names(id) {
			t.Errorf("Names(%q) = false", id)
		}
	}
	// The neighbours of a real id must not match.
	for _, id := range []string{"GO-2026-000", "cve-2026-0002", "CVE-2026-00021", ""} {
		if a.Names(id) {
			t.Errorf("Names(%q) = true, want an exact match only", id)
		}
	}
}

func TestAdvisory_NamesSymbolBareOrQualifiedAndNothingElse(t *testing.T) {
	a := twoPackages()
	for _, s := range []string{"Framer.ReadFrame", "golang.org/x/net/http2.Framer.ReadFrame", "Parse", "golang.org/x/net/html.Tokenizer.Next"} {
		if !a.NamesSymbol(s) {
			t.Errorf("NamesSymbol(%q) = false", s)
		}
	}
	for _, s := range []string{
		"golang.org/x/net/http2.(*Framer).ReadFrame", // callers spelling
		"golang.org/x/net/html.Framer.ReadFrame",     // the right function under the wrong package
		"ReadFrame", "Framer", "golang.org/x/net.Parse", "",
	} {
		if a.NamesSymbol(s) {
			t.Errorf("NamesSymbol(%q) = true", s)
		}
	}
}

func TestAdvisory_ChangeSinceRanksWithdrawnThenNewThenChanged(t *testing.T) {
	since := at("2026-12-04T00:00:00Z")
	cases := []struct {
		name string
		a    domain.Advisory
		want domain.AdvisoryChange
	}{
		{"published and withdrawn in the window", domain.Advisory{Published: since, Withdrawn: ptr(at("2026-12-06T00:00:00Z"))}, domain.AdvisoryChangeWithdrawn},
		{"withdrawn exactly at the bound", domain.Advisory{Published: at("2020-01-01T00:00:00Z"), Withdrawn: ptr(since)}, domain.AdvisoryChangeWithdrawn},
		{"withdrawn before the window", domain.Advisory{Published: at("2026-12-05T00:00:00Z"), Withdrawn: ptr(at("2026-12-03T23:59:59Z"))}, domain.AdvisoryChangeNew},
		{"published exactly at the bound", domain.Advisory{Published: since}, domain.AdvisoryChangeNew},
		{"published a second before", domain.Advisory{Published: at("2026-12-03T23:59:59Z")}, domain.AdvisoryChangeChanged},
	}
	for _, c := range cases {
		if got := c.a.ChangeSince(since); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAdvisoryFilter_EveryConditionMatchesExactly(t *testing.T) {
	a := twoPackages()
	gone := twoPackages()
	gone.Withdrawn = ptr(at("2026-12-06T00:00:00Z"))
	inclusive := at("2026-12-05T00:00:00Z")
	after := at("2026-12-05T00:00:01Z")
	cases := []struct {
		name string
		f    domain.AdvisoryFilter
		a    domain.Advisory
		want bool
	}{
		{"zero filter", domain.AdvisoryFilter{}, a, true},
		{"module", domain.AdvisoryFilter{Module: "golang.org/x/net"}, a, true},
		{"module prefix", domain.AdvisoryFilter{Module: "golang.org/x"}, a, false},
		{"state live", domain.AdvisoryFilter{State: domain.AdvisoryLive}, a, true},
		{"state withdrawn on a live one", domain.AdvisoryFilter{State: domain.AdvisoryWithdrawn}, a, false},
		{"state withdrawn", domain.AdvisoryFilter{State: domain.AdvisoryWithdrawn}, gone, true},
		{"since at the modification", domain.AdvisoryFilter{Since: &inclusive}, a, true},
		{"since a second after", domain.AdvisoryFilter{Since: &after}, a, false},
		{"symbol", domain.AdvisoryFilter{Symbol: "Parse"}, a, true},
		{"symbol missing", domain.AdvisoryFilter{Symbol: "Render"}, a, false},
		{"all together", domain.AdvisoryFilter{Module: "golang.org/x/net", Symbol: "Parse", State: domain.AdvisoryLive, Since: &inclusive}, a, true},
	}
	for _, c := range cases {
		if got := c.f.Matches(c.a); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
	if !(domain.AdvisoryFilter{Symbol: "Render"}).MatchesExceptSymbol(a) {
		t.Error("MatchesExceptSymbol applied the symbol")
	}
}

func TestSortAdvisories_NewestFirstThenByID(t *testing.T) {
	old := domain.Advisory{ID: "GO-2020-0001", Published: at("2020-01-01T00:00:00Z")}
	b := domain.Advisory{ID: "GO-2026-0009", Published: at("2026-12-01T00:00:00Z")}
	a := domain.Advisory{ID: "GO-2026-0002", Published: at("2026-12-01T00:00:00Z")}
	for _, in := range [][]domain.Advisory{{old, b, a}, {a, old, b}, {b, a, old}} {
		domain.SortAdvisories(in)
		var ids []string
		for _, x := range in {
			ids = append(ids, x.ID)
		}
		if !slices.Equal(ids, []string{"GO-2026-0002", "GO-2026-0009", "GO-2020-0001"}) {
			t.Errorf("order = %v", ids)
		}
	}
}

// An advisory may state one module in several affected entries, each with its
// own packages; the module is still one module.
func TestAdvisory_ModulesNamesEachModuleOnce(t *testing.T) {
	a := domain.Advisory{Affected: []domain.AdvisoryModule{
		{Module: "stdlib", Packages: []domain.AdvisoryPackage{{Path: "encoding/json", Functions: []string{"Unmarshal"}}}},
		{Module: "golang.org/x/net"},
		{Module: "stdlib", Packages: []domain.AdvisoryPackage{{Path: "encoding/json/v2", Functions: []string{"Unmarshal"}}}},
	}}
	if got := a.Modules(); !slices.Equal(got, []string{"stdlib", "golang.org/x/net"}) {
		t.Errorf("Modules = %v, want each module once in first-seen order", got)
	}
	if !(domain.AdvisoryFilter{Module: "stdlib"}).Matches(a) {
		t.Error("--module no longer matches a module stated twice")
	}
	if a.FunctionCount() != 2 {
		t.Errorf("FunctionCount = %d, want both entries' functions", a.FunctionCount())
	}
}

// A function repeated by a second entry for the same package — another version
// range, or the module under another path — is one function.
func TestAdvisory_FunctionCountCountsEachFunctionOnce(t *testing.T) {
	pkg := func(path string, fns ...string) []domain.AdvisoryPackage {
		return []domain.AdvisoryPackage{{Path: path, Functions: fns}}
	}
	a := domain.Advisory{Affected: []domain.AdvisoryModule{
		{Module: "stdlib", Packages: pkg("net/http/internal/httpcommon", "EncodeHeaders")},
		{Module: "stdlib", Packages: pkg("net/http/internal/httpcommon", "EncodeHeaders", "Other")},
		{Module: "example.com/beats", Packages: pkg("example.com/beats/v7/dissect", "newField")},
		{Module: "example.com/beats/v7", Packages: pkg("example.com/beats/v7/dissect", "newField")},
		// The same name in another package is another function.
		{Module: "example.com/x", Packages: pkg("example.com/x", "EncodeHeaders")},
	}}
	if got := a.FunctionCount(); got != 4 {
		t.Errorf("FunctionCount = %d, want 4 distinct package functions", got)
	}
}
