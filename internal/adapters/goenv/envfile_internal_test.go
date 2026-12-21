package goenv

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// TestFileValues_AnUnchangedFileIsParsedOnce: every parse makes a new map, so
// one map across many reads is one parse; a rewrite makes the next one.
func TestFileValues_AnUnchangedFileIsParsedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("writing env file: %v", err)
		}
	}
	write("GOPROXY=off\n")
	t.Setenv("GOENV", path)
	e := New()
	first := reflect.ValueOf(e.fileValues()).Pointer()
	for range 100 {
		if got := reflect.ValueOf(e.fileValues()).Pointer(); got != first {
			t.Fatal("an unchanged env file was parsed again")
		}
	}
	write("GOPROXY=https://proxy.example\n")
	if got := reflect.ValueOf(e.fileValues()).Pointer(); got == first {
		t.Error("a rewritten env file was not parsed again")
	}
}

// TestPatternsOf_IsKeyedByValue is the control for the pattern cache: it is
// keyed by the variable's value, so a rewritten file adds a key and a value
// read again is served from the entry it already has.
func TestPatternsOf_IsKeyedByValue(t *testing.T) {
	for _, k := range []string{"GOPRIVATE", "GONOPROXY"} {
		t.Setenv(k, "")
	}
	path := filepath.Join(t.TempDir(), "env")
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("writing env file: %v", err)
		}
	}
	write("GOPRIVATE=a.example.com\n")
	t.Setenv("GOENV", path)
	e := New()
	first := e.patternsOf("GOPRIVATE")
	write("GOPRIVATE=b.example.com,c.example.com\n")
	if got := e.patternsOf("GOPRIVATE"); !slices.Equal(got, []string{"b.example.com", "c.example.com"}) {
		t.Errorf("patterns after the rewrite = %v", got)
	}
	write("GOPRIVATE=a.example.com\n")
	if got := e.patternsOf("GOPRIVATE"); &got[0] != &first[0] {
		t.Error("a value read before was parsed again rather than served from its entry")
	}
	keys := make([]string, 0, len(e.patternMap))
	for k := range e.patternMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"GOPRIVATE=a.example.com", "GOPRIVATE=b.example.com,c.example.com"}; !slices.Equal(keys, want) {
		t.Errorf("pattern cache keys = %v, want %v", keys, want)
	}
}
