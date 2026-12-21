package cgchild_test

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	cgsqlite "code.eitanity.com/kanonarion/internal/callgraph/adapters/store/sqlite"
	cgdomain "code.eitanity.com/kanonarion/internal/callgraph/domain"
	cgports "code.eitanity.com/kanonarion/internal/callgraph/ports"
	"code.eitanity.com/kanonarion/internal/composition/cgchild"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
)

// storeWithoutWriteReporter is a store adapter from before the capability: it
// has the port's methods and nothing else.
type storeWithoutWriteReporter struct{ cgports.CallGraphStore }

func sealedRecord(t *testing.T) cgdomain.CallGraphRecord {
	t.Helper()
	coord := coordinatetest.MustNew("example.com/mod", "v1.0.0")
	r := cgdomain.CallGraphRecord{
		SchemaVersion:  cgdomain.CallGraphSchemaVersion,
		Ecosystem:      fetchdomain.EcosystemGo,
		Coordinate:     coord,
		Algorithm:      cgdomain.AlgorithmCHA,
		Nodes:          []cgdomain.CallNode{{ID: "example.com/mod.Foo", Module: "example.com/mod", Package: "example.com/mod", Symbol: "Foo"}},
		OverallStatus:  cgdomain.CallGraphStatusExtracted,
		Completeness:   cgdomain.CompletenessBuiltWithBodies,
		ExtractedAt:    time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
		AnalysisSource: cgdomain.AnalysisSourceModuleZip, ArtefactIdentity: "zip:h1:example.com/mod@v1.0.0",
		PipelineVersion: "0.1.0",
	}
	for i := range 3 {
		r.Edges = append(r.Edges, cgdomain.CallEdge{
			FromID: "example.com/mod.Foo", ToID: fmt.Sprintf("example.com/mod.F%d", i),
			CallSite: cgdomain.SourcePosition{File: "foo.go", Line: i + 1}, Confidence: cgdomain.ConfidenceDirect,
		})
	}
	r.NodeCount, r.EdgeCount = len(r.Nodes), len(r.Edges)
	var h cgdomain.CallGraphRecordHasher
	sealed, err := h.SetContentHash(r)
	if err != nil {
		t.Fatalf("SetContentHash: %v", err)
	}
	return sealed
}

func openStore(t *testing.T) *cgsqlite.Store {
	t.Helper()
	s, err := cgsqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestNarrateStoreWrites_StoreWithTheCapabilityNarratesProgressLines(t *testing.T) {
	s := openStore(t)
	var narration bytes.Buffer
	cgchild.NarrateStoreWrites(s, &narration)
	if err := s.PutCallGraphRecord(t.Context(), sealedRecord(t)); err != nil {
		t.Fatalf("PutCallGraphRecord: %v", err)
	}
	want := "callgraph progress: example.com/mod@v1.0.0: writing the graph to the store (3 edges)\n" +
		"callgraph progress: example.com/mod@v1.0.0: committing the graph to the store (3 edges)\n"
	if got := narration.String(); got != want {
		t.Errorf("narration = %q, want %q", got, want)
	}
}

// No writer is no narration, not a write to a nil writer.
func TestNarrateStoreWrites_NilWriterNarratesNothing(t *testing.T) {
	s := openStore(t)
	cgchild.NarrateStoreWrites(s, nil)
	if err := s.PutCallGraphRecord(t.Context(), sealedRecord(t)); err != nil {
		t.Fatalf("PutCallGraphRecord: %v", err)
	}
}

// A store without the capability is accepted, writes the record it was given,
// and reports nothing.
func TestNarrateStoreWrites_StoreWithoutTheCapabilityWritesAndReportsNothing(t *testing.T) {
	inner := openStore(t)
	var narration bytes.Buffer
	var st cgports.CallGraphStore = storeWithoutWriteReporter{inner}
	if _, ok := st.(cgports.CallGraphWriteReporter); ok {
		t.Fatal("control: the double offers the capability")
	}
	cgchild.NarrateStoreWrites(st, &narration)

	rec := sealedRecord(t)
	if err := st.PutCallGraphRecord(t.Context(), rec); err != nil {
		t.Fatalf("PutCallGraphRecord: %v", err)
	}
	if narration.Len() != 0 {
		t.Errorf("a store without the capability reported %q", narration.String())
	}
	got, found, err := st.GetCallGraphRecord(t.Context(), rec.Coordinate, rec.PipelineVersion)
	if err != nil || !found {
		t.Fatalf("GetCallGraphRecord: found=%v err=%v", found, err)
	}
	if got.ContentHash != rec.ContentHash || len(got.Edges) != len(rec.Edges) {
		t.Errorf("stored %s with %d edges, want %s with %d", got.ContentHash, len(got.Edges), rec.ContentHash, len(rec.Edges))
	}
}
