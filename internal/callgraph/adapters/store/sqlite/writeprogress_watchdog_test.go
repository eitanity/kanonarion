package sqlite_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/childproc"
	"code.eitanity.com/kanonarion/internal/callgraph/adapters/store/sqlite"
	"code.eitanity.com/kanonarion/internal/callgraph/ports"
	"code.eitanity.com/kanonarion/internal/coordinate"
)

// writingChildEnv makes the test binary act as a call-graph child that writes
// one record: "report" narrates the write on stderr, "silent" does not.
const (
	writingChildEnv    = "KANON_CG_WRITING_CHILD"
	writingChildDirEnv = "KANON_CG_WRITING_CHILD_DIR"
)

// The write is made slow by its reporter sleeping after each report, which is
// what a slow disk looks like from the parent: the same edges, more time
// between reports. A silent child sleeps the same and says nothing.
const (
	childEdges        = 1000
	childEvery        = 50
	childReportPause  = 100 * time.Millisecond
	childStallWindow  = 700 * time.Millisecond
	childWriteAtLeast = (childEdges/childEvery + 2) * childReportPause
)

// TestRecordWrite_WatchdogSparesAReportingWriteAndStopsASilentOne runs a child
// whose record write outlasts the parent's stall window, under the bound every
// spawner of the call-graph child uses.
func TestRecordWrite_WatchdogSparesAReportingWriteAndStopsASilentOne(t *testing.T) {
	if mode := os.Getenv(writingChildEnv); mode != "" {
		runWritingChild(t, mode)
		return
	}
	if childWriteAtLeast <= 2*childStallWindow {
		t.Fatalf("the child's write (%s) must outlast the stall window (%s)", childWriteAtLeast, childStallWindow)
	}

	// A race-enabled child otherwise sits silent for a second after it exits.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	run := func(mode string) (string, time.Duration, error) {
		t.Setenv(writingChildEnv, mode)
		t.Setenv(writingChildDirEnv, t.TempDir())
		var narration bytes.Buffer
		b := childproc.Bounds{
			Stall:          childStallWindow,
			Ceiling:        time.Minute,
			ProgressPrefix: ports.ProgressPrefix,
			Progress:       &narration,
		}
		start := time.Now()
		_, err := childproc.RunBounded(t.Context(), b, os.Args[0], // #nosec G204 G702 -- re-execs this very test binary
			"-test.run=^TestRecordWrite_WatchdogSparesAReportingWriteAndStopsASilentOne$")
		return narration.String(), time.Since(start), err
	}

	narration, elapsed, err := run("report")
	if err != nil {
		t.Fatalf("a child whose write reported progress was stopped after %s: %v\nnarration:\n%s", elapsed, err, narration)
	}
	if elapsed < 2*childStallWindow {
		t.Errorf("the reporting child finished in %s, inside two stall windows (%s); the write did not outlast the window", elapsed, childStallWindow)
	}
	for _, want := range []string{
		"writing the graph to the store (1000 edges)",
		"written 1000 of 1000 edges to the store",
		"committing the graph to the store (1000 edges)",
	} {
		if !strings.Contains(narration, ports.ProgressPrefix+testCoord.String()+": "+want+"\n") {
			t.Errorf("narration lacks %q:\n%s", want, narration)
		}
	}

	narration, elapsed, err = run("silent")
	if !errors.Is(err, childproc.ErrStalled) {
		t.Fatalf("a child whose write reported nothing for %s ended with %v after %s, want ErrStalled", childWriteAtLeast, err, elapsed)
	}
	if strings.Contains(narration, "to the store") {
		t.Errorf("the silent child reported its write:\n%s", narration)
	}
}

func runWritingChild(t *testing.T, mode string) {
	s, err := sqlite.Open(filepath.Join(os.Getenv(writingChildDirEnv), "store.db"))
	if err != nil {
		t.Fatalf("child: Open: %v", err)
	}
	defer func() { _ = s.Close() }()
	s.SetProgressEveryForTest(childEvery)
	out := io.Writer(os.Stderr)
	if mode == "silent" {
		out = io.Discard
	}
	narrate := ports.NarrateWriteProgress(out)
	s.ReportWriteProgress(func(coord coordinate.ModuleCoordinate, text string) {
		narrate(coord, text)
		time.Sleep(childReportPause)
	})
	// The analysis's last line, after which only the write can speak.
	_, _ = fmt.Fprintf(os.Stderr, "%s%s: graph assembled; storing\n", ports.ProgressPrefix, testCoord)
	if err := s.PutCallGraphRecord(t.Context(), recordWithEdges(t, childEdges)); err != nil {
		t.Fatalf("child: PutCallGraphRecord: %v", err)
	}
}
