package sqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/sqlitestore"
	"code.eitanity.com/kanonarion/internal/callgraph/adapters/store/sqlite"
	domain2 "code.eitanity.com/kanonarion/internal/callgraph/domain"
	"code.eitanity.com/kanonarion/internal/coordinate"
)

// recordWithEdges is makeRecord with n distinct edges, sealed.
func recordWithEdges(t *testing.T, n int) domain2.CallGraphRecord {
	t.Helper()
	r := makeRecord(testCoord, "0.1.0")
	r.Edges = make([]domain2.CallEdge, n)
	for i := range r.Edges {
		r.Edges[i] = domain2.CallEdge{
			FromID:     "example.com/mod.Foo",
			ToID:       fmt.Sprintf("example.com/mod.F%06d", i),
			CallSite:   domain2.SourcePosition{File: "foo.go", Line: i + 1},
			Confidence: domain2.ConfidenceDirect,
		}
	}
	r.EdgeCount = n
	r.ContentHash = ""
	var h domain2.CallGraphRecordHasher
	sealed, err := h.SetContentHash(r)
	if err != nil {
		t.Fatalf("SetContentHash: %v", err)
	}
	return sealed
}

// writeReports collects what a record write reports, safe for the concurrent
// use a store may make of it.
type writeReports struct {
	mu    sync.Mutex
	lines []string
}

func (w *writeReports) report(coord coordinate.ModuleCoordinate, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, coord.String()+": "+text)
}

func (w *writeReports) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.lines...)
}

func TestPutCallGraphRecord_ReportsBeginEachIntervalAndCommit(t *testing.T) {
	s := openTestStore(t)
	s.SetProgressEveryForTest(3)
	var got writeReports
	s.ReportWriteProgress(got.report)

	if err := s.PutCallGraphRecord(t.Context(), recordWithEdges(t, 7)); err != nil {
		t.Fatalf("PutCallGraphRecord: %v", err)
	}
	want := []string{
		testCoord.String() + ": writing the graph to the store (7 edges)",
		testCoord.String() + ": written 3 of 7 edges to the store",
		testCoord.String() + ": written 6 of 7 edges to the store",
		testCoord.String() + ": committing the graph to the store (7 edges)",
	}
	if lines := got.all(); !reflect.DeepEqual(lines, want) {
		t.Errorf("reports =\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestPutCallGraphRecord_FewerEdgesThanTheIntervalReportsBeginAndCommitOnly(t *testing.T) {
	s := openTestStore(t)
	s.SetProgressEveryForTest(3)
	var got writeReports
	s.ReportWriteProgress(got.report)

	if err := s.PutCallGraphRecord(t.Context(), recordWithEdges(t, 2)); err != nil {
		t.Fatalf("PutCallGraphRecord: %v", err)
	}
	want := []string{
		testCoord.String() + ": writing the graph to the store (2 edges)",
		testCoord.String() + ": committing the graph to the store (2 edges)",
	}
	if lines := got.all(); !reflect.DeepEqual(lines, want) {
		t.Errorf("reports =\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// Both constructors give a store the interval a real write runs at.
func TestPutCallGraphRecord_DefaultIntervalIsHalfAMillionEdges(t *testing.T) {
	if got := openTestStore(t).ProgressEveryForTest(); got != 500_000 {
		t.Errorf("Open: interval = %d, want 500000", got)
	}
	db, err := sqlitestore.Open(":memory:", sqlite.Migrations(), sqlitestore.IntentCreate)
	if err != nil {
		t.Fatalf("opening store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if got := sqlite.New(db).ProgressEveryForTest(); got != 500_000 {
		t.Errorf("New: interval = %d, want 500000", got)
	}
}

// storedRows is every row a put wrote for one record, as text, with the
// columns that carry the record's content hash left out.
func storedRows(t *testing.T, db *sql.DB) (records, edges [][]string) {
	t.Helper()
	read := func(q string) [][]string {
		rows, err := db.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatalf("query %q: %v", q, err)
		}
		defer func() { _ = rows.Close() }()
		cols, err := rows.Columns()
		if err != nil {
			t.Fatalf("columns: %v", err)
		}
		var out [][]string
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatalf("scan: %v", err)
			}
			row := make([]string, 0, len(cols))
			for i, c := range cols {
				if c == "id" {
					continue
				}
				row = append(row, fmt.Sprintf("%s=%v", c, vals[i]))
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows: %v", err)
		}
		return out
	}
	return read(`SELECT * FROM callgraph_records ORDER BY content_hash`),
		read(`SELECT * FROM callgraph_edges ORDER BY from_id, to_id, call_site_line`)
}

func TestPutCallGraphRecord_WithoutAReporterReportsNothingAndStoresTheSameRows(t *testing.T) {
	rec := recordWithEdges(t, 7)

	quiet := openTestStore(t)
	quiet.SetProgressEveryForTest(3)
	if err := quiet.PutCallGraphRecord(t.Context(), rec); err != nil {
		t.Fatalf("PutCallGraphRecord without a reporter: %v", err)
	}
	quiet.ReportWriteProgress(nil)
	if err := quiet.PutCallGraphRecord(t.Context(), rec); err != nil {
		t.Fatalf("PutCallGraphRecord with a nil reporter: %v", err)
	}

	reporting := openTestStore(t)
	reporting.SetProgressEveryForTest(3)
	var got writeReports
	reporting.ReportWriteProgress(got.report)
	if err := reporting.PutCallGraphRecord(t.Context(), rec); err != nil {
		t.Fatalf("PutCallGraphRecord with a reporter: %v", err)
	}
	if len(got.all()) == 0 {
		t.Fatal("control: the reporting store reported nothing")
	}

	qr, qe := storedRows(t, quiet.InternalDB().DB())
	rr, re := storedRows(t, reporting.InternalDB().DB())
	if len(qr) != 1 || len(qe) != 7 {
		t.Fatalf("quiet store holds %d records and %d edges, want 1 and 7", len(qr), len(qe))
	}
	if !reflect.DeepEqual(qr, rr) {
		t.Errorf("record rows differ:\nquiet     %v\nreporting %v", qr, rr)
	}
	if !reflect.DeepEqual(qe, re) {
		t.Errorf("edge rows differ:\nquiet     %v\nreporting %v", qe, re)
	}
}

// A write that lost the store lock is run again from the start. Its reports
// start again too, and the second begin line says it is a retry rather than
// repeating the first.
func TestPutCallGraphRecord_RetryAfterLockContentionSaysItIsARetry(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := sqlitestore.Open(path, sqlite.Migrations(), sqlitestore.IntentCreate)
	if err != nil {
		t.Fatalf("opening store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// The store's one connection gives up on the lock in milliseconds, so the
	// contention reaches RetryOnBusy instead of SQLite's own wait.
	if _, eerr := db.DB().ExecContext(ctx, `PRAGMA busy_timeout = 50`); eerr != nil {
		t.Fatalf("lowering busy_timeout: %v", eerr)
	}
	store := sqlite.New(db)
	store.SetProgressEveryForTest(3)
	var got writeReports
	store.ReportWriteProgress(got.report)

	release := holdWriteLock(t, path, 400*time.Millisecond)

	sqlitestore.ResetRetries()
	putErr := store.PutCallGraphRecord(ctx, recordWithEdges(t, 7))
	release()
	if putErr != nil {
		t.Fatalf("PutCallGraphRecord after contention: %v", putErr)
	}
	if sqlitestore.Retries() == 0 {
		t.Fatal("control: the put met no contention, so no retry was exercised")
	}

	lines := got.all()
	first := testCoord.String() + ": writing the graph to the store (7 edges)"
	if len(lines) == 0 || lines[0] != first {
		t.Fatalf("first report = %q, want %q", lines, first)
	}
	begins, again, commits := countWriteReports(lines, first)
	if begins != 1 || again == 0 || commits != 1 {
		t.Errorf("reports = %q: want one first begin line, at least one retry line and one commit line", lines)
	}
	// The retry line never quotes the contention marker: a parent reads that
	// sentence in a child's stderr as the write having failed.
	for _, l := range lines {
		if strings.Contains(l, sqlitestore.ContentionMarker) {
			t.Errorf("report %q quotes the contention marker", l)
		}
	}
	if last := lines[len(lines)-1]; last != testCoord.String()+": committing the graph to the store (7 edges)" {
		t.Errorf("last report = %q, want the commit line", last)
	}
}

// holdWriteLock takes the store's write lock from a second connection and
// releases it after hold; the returned function waits for the release.
func holdWriteLock(t *testing.T, path string, hold time.Duration) func() {
	t.Helper()
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("opening contender: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	holder.SetMaxOpenConns(1)

	var held, done sync.WaitGroup
	held.Add(1)
	done.Add(1)
	go func() {
		defer done.Done()
		tx, err := holder.BeginTx(context.Background(), nil)
		if err != nil {
			held.Done()
			t.Errorf("begin holder tx: %v", err)
			return
		}
		if _, err := tx.Exec(`CREATE TABLE lock_holder (v TEXT)`); err != nil {
			held.Done()
			_ = tx.Rollback() //nolint:errcheck // releasing the lock is the point
			t.Errorf("holder write: %v", err)
			return
		}
		held.Done()
		time.Sleep(hold)
		_ = tx.Rollback() //nolint:errcheck // releasing the lock is the point
	}()
	held.Wait()
	return done.Wait
}

// countWriteReports counts the first attempt's begin lines, the retries'
// begin lines and the commit lines among lines.
func countWriteReports(lines []string, first string) (begins, again, commits int) {
	for _, l := range lines {
		switch {
		case l == first:
			begins++
		case strings.Contains(l, "writing the graph to the store again after waiting for the store lock, attempt "):
			again++
		case strings.Contains(l, "committing the graph to the store"):
			commits++
		}
	}
	return begins, again, commits
}
