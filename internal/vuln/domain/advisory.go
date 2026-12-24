package domain

import (
	"slices"
	"strings"
	"time"
)

// Advisory is one advisory as a stored database snapshot states it: a read of
// the snapshot, never a record of its own, so nothing here is sealed.
//
// Functions stay grouped under the package that declares them, because a bare
// name such as Framer.ReadFrame says nothing about which package it is in.
type Advisory struct {
	ID string
	// Aliases are the advisory's CVE and GHSA ids, each once, in the order the
	// advisory lists them.
	Aliases   []string
	Published time.Time
	Modified  time.Time
	// Withdrawn is the OSV withdrawal time; nil on a live advisory.
	Withdrawn    *time.Time
	ReviewStatus string
	Summary      string
	Details      string
	Affected     []AdvisoryModule
	References   []AdvisoryReference
}

// AdvisoryModule is one affected module of an advisory.
type AdvisoryModule struct {
	Module string
	Ranges []AdvisoryRange
	// CustomRanges are the database's own ranges beside Ranges. They can carry
	// the only fix, for a pseudo-version, so they are kept rather than dropped.
	CustomRanges []AdvisoryRange
	Packages     []AdvisoryPackage
}

// AdvisoryRange is one OSV range: its type and its introduced/fixed events.
type AdvisoryRange struct {
	Type   string
	Events []AdvisoryEvent
}

// AdvisoryEvent is one boundary of a range; exactly one field is set.
type AdvisoryEvent struct {
	Introduced string
	Fixed      string
}

// AdvisoryPackage is one package an advisory names, with the functions in it
// and the platforms it is limited to. Empty GOOS or GOARCH means every one.
type AdvisoryPackage struct {
	Path      string
	Functions []string
	GOOS      []string
	GOARCH    []string
}

// AdvisoryState is whether an advisory is in force.
type AdvisoryState string

const (
	// AdvisoryLive is an advisory with no withdrawal time.
	AdvisoryLive AdvisoryState = "live"
	// AdvisoryWithdrawn is an advisory carrying an OSV withdrawal time.
	AdvisoryWithdrawn AdvisoryState = "withdrawn"
)

// AdvisoryChange is what happened to an advisory inside a --since window.
type AdvisoryChange string

const (
	// AdvisoryChangeWithdrawn: the withdrawal falls in the window.
	AdvisoryChangeWithdrawn AdvisoryChange = "withdrawn"
	// AdvisoryChangeNew: publication falls in the window.
	AdvisoryChangeNew AdvisoryChange = "new"
	// AdvisoryChangeChanged: only the modification falls in the window.
	AdvisoryChangeChanged AdvisoryChange = "changed"
)

// State reads the withdrawal timestamp, never the summary's prose prefix.
func (a Advisory) State() AdvisoryState {
	if a.Withdrawn != nil {
		return AdvisoryWithdrawn
	}
	return AdvisoryLive
}

// FunctionCount is how many distinct functions the advisory names, each a
// package path and a name. Entries for other version ranges or module paths
// that repeat a package's function do not count it again.
func (a Advisory) FunctionCount() int {
	type fn struct{ pkg, name string }
	seen := map[fn]bool{}
	for _, m := range a.Affected {
		for _, p := range m.Packages {
			for _, name := range p.Functions {
				seen[fn{p.Path, name}] = true
			}
		}
	}
	return len(seen)
}

// NamesNoFunction reports an advisory that names no function at all, which no
// --symbol filter can match.
func (a Advisory) NamesNoFunction() bool { return a.FunctionCount() == 0 }

// CVEs returns the aliases that are CVE ids.
func (a Advisory) CVEs() []string {
	var out []string
	for _, al := range a.Aliases {
		if strings.HasPrefix(al, "CVE-") {
			out = append(out, al)
		}
	}
	return out
}

// Modules returns each affected module path once, in the advisory's order.
func (a Advisory) Modules() []string {
	out := make([]string, 0, len(a.Affected))
	for _, m := range a.Affected {
		// One module may span several affected entries; it is named once.
		if !slices.Contains(out, m.Module) {
			out = append(out, m.Module)
		}
	}
	return out
}

// Names reports whether id is the advisory's own id or one of its aliases.
func (a Advisory) Names(id string) bool {
	return a.ID == id || slices.Contains(a.Aliases, id)
}

// ChangeSince classifies the advisory against a window opening at since. The
// caller has already kept only advisories modified at or after it.
func (a Advisory) ChangeSince(since time.Time) AdvisoryChange {
	switch {
	case a.Withdrawn != nil && !a.Withdrawn.Before(since):
		return AdvisoryChangeWithdrawn
	case !a.Published.Before(since):
		return AdvisoryChangeNew
	default:
		return AdvisoryChangeChanged
	}
}

// NamesSymbol reports whether the advisory names the function symbol: bare in
// the advisory's own spelling (Framer.ReadFrame), or prefixed with its package
// path (golang.org/x/net/http2.Framer.ReadFrame). Both match exactly.
func (a Advisory) NamesSymbol(symbol string) bool {
	for _, m := range a.Affected {
		for _, p := range m.Packages {
			for _, fn := range p.Functions {
				if fn == symbol || p.Path+"."+fn == symbol {
					return true
				}
			}
		}
	}
	return false
}

// AdvisoryFilter narrows a snapshot's advisories. Every set field must match,
// exactly; the zero value keeps everything.
type AdvisoryFilter struct {
	Module string
	Symbol string
	State  AdvisoryState
	// Since keeps advisories modified at or after it.
	Since *time.Time
}

// MatchesExceptSymbol applies every condition but Symbol, so a caller can say
// how many of the advisories a --symbol was compared with name no function.
func (f AdvisoryFilter) MatchesExceptSymbol(a Advisory) bool {
	if f.Module != "" && !slices.Contains(a.Modules(), f.Module) {
		return false
	}
	if f.State != "" && a.State() != f.State {
		return false
	}
	if f.Since != nil && a.Modified.Before(*f.Since) {
		return false
	}
	return true
}

// Matches applies every condition.
func (f AdvisoryFilter) Matches(a Advisory) bool {
	if !f.MatchesExceptSymbol(a) {
		return false
	}
	return f.Symbol == "" || a.NamesSymbol(f.Symbol)
}

// SortAdvisories orders newest publication first, then by id; ids are unique
// within a snapshot, so the order is total.
func SortAdvisories(advs []Advisory) {
	slices.SortFunc(advs, func(x, y Advisory) int {
		if c := y.Published.Compare(x.Published); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
}
