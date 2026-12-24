package goenv

import (
	"slices"
	"strings"

	"golang.org/x/mod/module"
)

// The private-module matcher. Go decides the proxy leg by GONOPROXY, else
// GOPRIVATE, and the checksum leg by GONOSUMDB, else GOPRIVATE; every
// kanonarion leg that names a module path to a third party asks here.

// NoProxy reports whether path must never be named to a module proxy, and the
// variable whose pattern said so: GONOPROXY when it is set, else GOPRIVATE.
func (e *Env) NoProxy(path string) (string, bool) {
	if e.Value("GONOPROXY") != "" {
		return e.matchVariable(path, "GONOPROXY")
	}
	return e.matchVariable(path, "GOPRIVATE")
}

// PrivateModulePath reports a module path GONOPROXY (else GOPRIVATE) names:
// no proxy is ever asked about it.
func (e *Env) PrivateModulePath(path string) bool {
	_, ok := e.NoProxy(path)
	return ok
}

// HasNoProxyPatterns reports whether NoProxy can match any path at all, so a
// caller can skip wiring a route no module will take.
func (e *Env) HasNoProxyPatterns() bool {
	if e.Value("GONOPROXY") != "" {
		return len(e.patternsOf("GONOPROXY")) > 0
	}
	return len(e.patternsOf("GOPRIVATE")) > 0
}

// NoSumDB reports whether the checksum database is skipped for path, and the
// variable whose pattern said so. It skips the union of GONOSUMDB, GONOSUMCHECK
// (in its pattern form) and GOPRIVATE, which is stricter than Go's either-or.
func (e *Env) NoSumDB(path string) (string, bool) {
	for _, name := range []string{"GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE"} {
		if v, ok := e.matchVariable(path, name); ok {
			return v, true
		}
	}
	return "", false
}

// NoSumDBPatterns returns every pattern NoSumDB matches against.
func (e *Env) NoSumDBPatterns() []string {
	var out []string
	for _, name := range []string{"GOPRIVATE", "GONOSUMCHECK", "GONOSUMDB"} {
		out = append(out, e.patternsOf(name)...)
	}
	return out
}

// IsBooleanTrue reports whether v is one of the spellings of "yes" Go's own
// boolean variables accept; GONOSUMCHECK in that form is not a pattern list.
func IsBooleanTrue(v string) bool {
	return slices.Contains([]string{"1", "t", "true", "y", "yes", "on"}, strings.ToLower(strings.TrimSpace(v)))
}

// MatchesPathPattern reports whether path matches pattern under the go
// command's own rule: a path.Match glob over the path's leading elements.
func MatchesPathPattern(pattern, path string) bool {
	return module.MatchPrefixPatterns(pattern, path)
}

func (e *Env) matchVariable(path, name string) (string, bool) {
	for _, p := range e.patternsOf(name) {
		if MatchesPathPattern(p, path) {
			return name, true
		}
	}
	return "", false
}

// patternsOf parses a variable's pattern list once per value it takes, so the
// list a process routes by is read once and a test that changes it is seen.
func (e *Env) patternsOf(name string) []string {
	raw := e.Value(name)
	// GONOSUMCHECK=1 switches the checksum database off for every module; read
	// as a pattern it would match only the module path "1".
	if name == "GONOSUMCHECK" && IsBooleanTrue(raw) {
		return nil
	}
	key := name + "=" + raw
	e.patternMu.Lock()
	defer e.patternMu.Unlock()
	if p, ok := e.patternMap[key]; ok {
		return p
	}
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	e.patternMap[key] = out
	return out
}
