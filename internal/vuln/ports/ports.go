package ports

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	"code.eitanity.com/kanonarion/internal/coordinate"

	"code.eitanity.com/kanonarion/internal/audit"

	"code.eitanity.com/kanonarion/internal/vuln/domain"
)

// AuditSink appends an audit event to the assurance log. The shared JSONL
// AuditLog satisfies this; the application depends only on this narrow port,
// not on the factstore adapter that persists it.
type AuditSink interface {
	RecordEvent(audit.Event) error
}

// WalkPresence reports whether the walks a stored scan run names are still held
// by the store. The walk store satisfies it; this context depends only on the
// narrow question, never on the walk adapter.
//
// A scan run is evidence about a dependency set it does not itself contain: the
// run says what was found, the walk says what was scanned, at which versions,
// from which root. Nothing in the schema ties the two, so a run can outlive its
// walk, and a reader that cannot tell reports the stale reference as though it
// resolved. Every id asked about is a key of the result.
type WalkPresence interface {
	PresentWalks(ctx context.Context, walkIDs []string) (map[string]bool, error)
}

// ErrCallGraphNotFound is returned by CallGraphLoader when no record exists for the
// requested coordinate. Callers can use errors.Is to distinguish absence from
// integrity failures.
var ErrCallGraphNotFound = errors.New("call graph record not found")

// ErrVulnIntegrity is returned by the vulnerability store's read paths when a
// stored record's content hash does not describe its contents, and by the write
// path when asked to persist a record whose hash does not describe what it is
// about to store.
//
// A read reports it instead of absence deliberately: a detected tamper reported
// as "nothing here" becomes a silent re-scan that overwrites the evidence of the
// tamper. It lives here rather than in the adapter so a caller can match the
// failure without importing the store.
var ErrVulnIntegrity = errors.New("vulnerability record integrity check failed")

// ErrWalkNotScanned is wrapped by WalkNotScanned: a walk-scoped read named a
// walk with no vulnerability scan run. It is an absent record, not a bad
// invocation, and the CLI exits 4 on it.
var ErrWalkNotScanned = errors.New("walk has no vulnerability scan run")

// WalkNotScanned is the refusal for a walk-scoped read of a walk that was never
// scanned. Its message is the one sentence every such read prints.
type WalkNotScanned struct{ WalkID string }

func (e WalkNotScanned) Error() string {
	return fmt.Sprintf("no vulnerability scan run for walk %s — run: kanonarion vuln-scan %s", e.WalkID, e.WalkID)
}

// Unwrap makes errors.Is(err, ErrWalkNotScanned) hold.
func (e WalkNotScanned) Unwrap() error { return ErrWalkNotScanned }

// ErrVulnConflict is wrapped by every refusal of composition to pick between
// vulnerability records that disagree: two toolchains' verdicts on one snapshot
// (domain.ToolchainConflict), or two analysed finding sets of one snapshot,
// frame, toolchain and pipeline (domain.FindingConflict). Readers call
// composition directly, so the domain declares it and this names it.
var ErrVulnConflict = domain.ErrVulnConflict

// ErrWalkScanRunExists is returned by PutWalkScanRun when the store already holds
// a run under the id being written. A run is written once: merging a second scan
// into it would leave one id naming two scans' records.
var ErrWalkScanRunExists = errors.New("walk scan run already recorded")

// ErrSnapshotIntegrity is returned by the vulnerability store when the advisory
// database snapshot itself fails its integrity check: on write when the
// caller-declared hash contradicts the bytes handed over, and on read when the
// stored blob no longer matches its stored hash or is not the snapshot the caller
// asked for.
//
// It is separate from ErrVulnIntegrity because the two failures have
// incomparable blast radius. A corrupt record invalidates one module's verdict; a
// corrupt snapshot invalidates every verdict derived from it, and the records in
// a working store reference a handful of snapshots between them. A caller that
// would fail the module on one and abort the run and re-fetch the database on the
// other could not tell them apart while both answered to one sentinel.
//
// It deliberately does not wrap ErrVulnIntegrity. Wrapping would make
// errors.Is(err, ErrVulnIntegrity) true for a snapshot failure — the exact
// conflation this removes — and would keep every existing broad match working
// while making the narrow one impossible to write.
//
// A snapshot that is absent is not an integrity failure and matches neither
// sentinel; nor is a snapshot stored before hashing existed, which reads back as
// unverifiable rather than as corrupt.
var ErrSnapshotIntegrity = errors.New("vulnerability database snapshot integrity check failed")

// SnapshotIntegrityAbort wraps a snapshot integrity failure into the error that
// ends the run, and lives beside the sentinel so both scan paths abort with the
// same sentence rather than each inventing one.
//
// The failure is not survivable by design. The snapshot is the evidence every
// finding in the run rests on, and the run's records name it, so continuing
// against a live database would answer from a different advisory set than the
// records claim — findings indistinguishable from ones actually derived from the
// snapshot they cite. Falling back is worse than the failure it papers over.
//
// This run leaves the corrupt blob alone: it is the evidence of the tamper, and
// re-fetching over it silently would destroy the one artefact an investigation
// needs. The message says so, and says the opposite thing too — that the remedy
// it recommends DOES overwrite it: a re-fetch of the bytes the hash names
// restores them in place and leaves nothing to examine. An operator who wants
// the evidence must copy the store first.
func SnapshotIntegrityAbort(snapshot domain.DatabaseSnapshot, err error) error {
	return fmt.Errorf(
		"%w: the advisory database snapshot %s@%s does not match the bytes it is recorded as, "+
			"so no finding derived from it can be vouched for and the run must not claim it; "+
			"this run left the stored blob untouched as evidence — copy the store before re-fetching, "+
			"because re-fetching overwrites this snapshot in place",
		err, snapshot.Source(), snapshot.Version())
}

// ErrSnapshotEmpty is returned when the advisory database a scan was about to be
// measured against was found to hold no advisories.
//
// It is separate from ErrSnapshotIntegrity because the two describe different
// failures of the same object. An integrity failure says the bytes are not the
// bytes that were recorded — something changed them. An empty database says the
// bytes are exactly what was recorded and there is nothing in them: nobody
// tampered, the evidence simply never arrived. A caller that would preserve the
// blob as evidence of a tamper on one, and re-fetch on the other, must be able to
// tell them apart.
//
// It is a precondition failure, not a per-module outcome. The operator asked for
// a measurement against a database that cannot produce one, and recording every
// module Unscannable would be technically honest and practically useless — it
// buries the single fact that matters under one row per module.
var ErrSnapshotEmpty = errors.New("vulnerability database snapshot holds no advisories")

// EmptySnapshotAbort wraps an empty-database finding into the error that ends the
// scan, naming the snapshot and the count that was measured.
//
// It lives beside the sentinel so every extraction site refuses in the same
// sentence, on the terms SnapshotIntegrityAbort already set. The count is in the
// message because it is the whole content of the finding: "no advisories" is what
// distinguishes this from a database that was merely small, and an operator who
// sees the number can tell an empty air-gapped mirror from a scan that worked.
//
// Nothing is written and nothing is left behind to preserve. Unlike a corrupt
// snapshot, an empty one is not evidence of anything having happened to it, so
// the remedy is simply to fetch a database that holds advisories.
func EmptySnapshotAbort(snapshot domain.DatabaseSnapshot, count int) error {
	return fmt.Errorf(
		"%w: the advisory database snapshot %s@%s holds %d advisories, so a scan against it can only report "+
			"that nothing was found because nothing was consulted; no status may be sealed against it — "+
			"fetch a populated database and re-run",
		ErrSnapshotEmpty, snapshot.Source(), snapshot.Version(), count)
}

// ErrSnapshotUnavailable is returned when the advisory database snapshot a scan
// was pinned to could not be put in front of the analyser: the store would not
// produce it, or it could not be unpacked where the analyser can read it.
//
// It is separate from the integrity and empty sentinels because it describes the
// snapshot's availability rather than its contents. The bytes may be perfectly
// good and simply out of reach — a full disk, a store that has lost the blob, a
// permissions failure on the scratch directory.
//
// It is a refusal rather than a fallback, and that is the whole point of naming
// it. The three paths that raise it used to log a warning and hand the analyser
// the live database instead, while the record went on naming the snapshot: an
// entirely live scan sealed under a pinned generation, announced only in a log
// line nothing downstream reads. A record states the database it was judged
// against, so a scan that cannot read that database has no verdict to state.
var ErrSnapshotUnavailable = errors.New("vulnerability database snapshot could not be made available to the analyser")

// UnavailableSnapshotAbort wraps a snapshot-availability failure into the error
// that ends the scan, naming the snapshot and what went wrong reaching it.
//
// It lives beside the sentinel on the terms SnapshotIntegrityAbort set, so every
// seam that cannot deliver the pinned database refuses in the same sentence
// rather than each inventing one — or, as three of them did, inventing none.
func UnavailableSnapshotAbort(snapshot domain.DatabaseSnapshot, stage string, err error) error {
	return fmt.Errorf(
		"%w: %s for the advisory database snapshot %s@%s: %v; the record this scan would write names that "+
			"snapshot, and answering from the live database instead would seal a status against an advisory "+
			"set the record does not state — fix the store or re-fetch the database and re-run",
		ErrSnapshotUnavailable, stage, snapshot.Source(), snapshot.Version(), err)
}

// RowKind names what sort of stored row a read could not verify, so a report
// says "record" where it means a record and "run" where it means a run.
//
// It is one word rather than two vocabularies because the fact is one fact: a
// stored row this build cannot reproduce. The listings that raise it and the
// commands that render it are shared, and a second set of names for the same
// thing is how the record reads came to abort where the run listings had
// already learned not to.
type RowKind string

const (
	// RowKindRun is a stored walk scan run.
	RowKindRun RowKind = "run"
	// RowKindRecord is a stored vulnerability record.
	RowKindRecord RowKind = "record"
)

// RowGeneration places a record row in the ledger. A coordinate alone does not
// pick one row out of a history — the ledger holds a coordinate at several
// pipeline versions and against several advisory snapshots — so the generation
// travels beside the identity rather than being spliced into it.
//
// The fields are separate because a caller reading this is a caller that could
// not read the row, and every one of them is optional: the head of a suspect
// blob may yield all three, some, or none. Each is empty when it was not there.
// All three are empty for a run, which has no generation.
type RowGeneration struct {
	PipelineVersion string
	SnapshotSource  string
	SnapshotVersion string
}

// String renders the generation for prose, empty when there is none to state.
func (g RowGeneration) String() string {
	var parts []string
	if g.PipelineVersion != "" {
		parts = append(parts, "pipeline "+g.PipelineVersion)
	}
	if g.SnapshotVersion != "" {
		parts = append(parts, "vuln-db "+g.SnapshotVersion)
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// UnreadableRow names one stored row a listing could not verify, together with
// the failure the read path reported.
type UnreadableRow struct {
	// Kind says what the row is. Empty renders as the neutral "row": a report
	// that cannot say which kind still says there is one.
	Kind RowKind

	// ID is the BARE identity carried by the stored bytes — a run's id, a
	// record's coordinate — or empty when they could not be parsed far enough to
	// name it. An unnamed row is still reported: "there is a row here I cannot
	// read" is an answer, and dropping it because it will not introduce itself is
	// not.
	//
	// Bare, because a machine surface renders this under the key its readable
	// siblings use, and a consumer must not have to pull a coordinate back out of
	// a display string. What else the head yielded belongs in Generation.
	ID string

	// Generation is the rest of what the head yielded about a record row. Zero
	// for a run.
	Generation RowGeneration

	// ContentHash is the seal the stored bytes carry, empty when the head did not
	// yield one. It is what names one generation among a coordinate's many.
	ContentHash string

	// Reason is the read failure exactly as it was reported, so a caller that
	// wants to tell generation drift from altered bytes can still match on it.
	Reason error
}

// String renders one unreadable row for a message, naming the row when the
// bytes named themselves. It is the prose form; a structured surface reads the
// fields.
func (r UnreadableRow) String() string {
	kind := string(r.Kind)
	if kind == "" {
		kind = "row"
	}
	named := r.ID
	if named == "" {
		named = "unidentified " + kind
	} else {
		named = kind + " " + named
	}
	if gen := r.Generation.String(); gen != "" {
		named += " " + gen
	}
	return fmt.Sprintf("%s: %v", named, r.Reason)
}

// UnreadableRows reports that a listing returned every row it could verify and
// names the ones it could not. The verified rows come back as the listing's
// ordinary result alongside it.
//
// It exists so one seam can serve both kinds of caller. It unwraps to
// ErrVulnIntegrity, so a consuming command — one whose answer would be wrong if
// it silently rested on a partial store — matches it exactly as it always did
// and still fails closed. A survey command matches this type instead, prints
// the rows it has and the rows it does not, and exits 0: the tool used to
// diagnose the problem is not the one that refuses to run.
//
// The verified rows are returned WITH the error rather than discarded because
// the alternative failure is worse than aborting. A listing that quietly
// omitted the rows it could not read would answer a question about the store
// with a clean list that is not true of it, and the reader would have no way to
// know.
type UnreadableRows struct {
	Rows []UnreadableRow
}

// Error renders every unreadable row, so a consuming command that only prints
// the error still says which rows were at fault.
func (e *UnreadableRows) Error() string {
	parts := make([]string, 0, len(e.Rows))
	for _, r := range e.Rows {
		parts = append(parts, r.String())
	}
	return fmt.Sprintf("%s: %s", ErrVulnIntegrity, strings.Join(parts, "; "))
}

// Unwrap keeps errors.Is(err, ErrVulnIntegrity) true, so every caller that
// classified this failure before this type existed classifies it the same way
// now.
func (e *UnreadableRows) Unwrap() error { return ErrVulnIntegrity }

// SetAsideKindRun and SetAsideKindRecord are how a set-aside run and record
// name their kind.
const (
	SetAsideKindRun    = "walk scan run"
	SetAsideKindRecord = "vulnerability record"
)

// SetAside converts a row this listing excused as drift into the shared
// set-aside row, under the kind and generation its readers state it in.
func (r UnreadableRow) SetAside() recordseal.SetAsideRow {
	if r.Kind == RowKindRun {
		return recordseal.SetAsideRow{
			Kind: SetAsideKindRun, ID: r.ID,
			Generation:  recordseal.Generation{PipelineVersion: r.Generation.PipelineVersion},
			ContentHash: r.ContentHash, Reason: r.Reason,
		}
	}
	return recordseal.SetAsideRow{
		Kind: SetAsideKindRecord,
		ID:   r.ID,
		Generation: recordseal.Generation{
			PipelineVersion: r.Generation.PipelineVersion,
			Snapshot: recordseal.Snapshot{
				Name:    "vuln-db",
				Source:  r.Generation.SnapshotSource,
				Version: r.Generation.SnapshotVersion,
			},
		},
		ContentHash: r.ContentHash,
		Reason:      r.Reason,
	}
}

// VulnerabilityStore defines the port for persisting vulnerability records.
//
// The zero coordinate is the one value the signatures cannot exclude: Go
// always permits coordinate.ModuleCoordinate{}, and it names no module.
// Implementations MUST refuse it with coordinate.ErrZeroCoordinate — on a
// write because it would key a row on the empty path at the empty version,
// which every later read treats as a genuine measurement, and on a read
// because absence is the wrong answer to a question about no module.
// coordinatetest.AssertRefusesZeroCoordinate pins the rule for every store.
//
// The zero snapshot is the same hazard on the other identity axis, and every
// method that takes a domain.DatabaseSnapshot MUST refuse it with
// domain.ErrZeroSnapshot, on both legs. vulnerability_records is an append-only
// ledger whose composition group is keyed on (coordinate, pipeline version,
// snapshot), so a record admitted under the zero snapshot joins the group
// holding every other record that also named none, and a read composes them as
// though they described one measurement against one advisory database. An empty
// ContentHash does NOT make a snapshot zero: rows written before the hash
// existed legitimately carry none, and refusing those would make every
// un-migrated store unreadable. vulntest.AssertRefusesZeroSnapshot pins the rule
// for every store.
type VulnerabilityStore interface {
	// PutVulnerabilityRecord appends a scan to the ledger. It never updates a
	// record: two distinct scans of one coordinate — under two snapshots, in two
	// analysis frames, or simply repeated — are always two records, and only a
	// byte-identical re-write is idempotent.
	//
	// The findings index is reconciled over the generations of the record's group
	// this build can reproduce. When it set any aside, the write has committed
	// and a *recordseal.SetAside naming them is returned; a generation whose bytes
	// do not hash to their own seal aborts the write.
	PutVulnerabilityRecord(ctx context.Context, record domain.VulnerabilityRecord) error

	// GetVulnerabilityRecordAt returns the composed record within one analysis
	// frame, and (zero, false, nil) when the ledger holds none reached in it.
	//
	// An isolated scan and a target-rooted scan answer different questions, so
	// serving one for the other attributes a reachability finding to a build it
	// was never computed against; every point read names its frame.
	//
	// It composes over the generations this build can reproduce and returns a
	// *recordseal.SetAside beside the answer naming the rest. A group whose every
	// generation was set aside answers found=false with that error: no record
	// this build can serve.
	GetVulnerabilityRecordAt(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
		pipelineVersion string,
		snapshot domain.DatabaseSnapshot,
		rooting domain.Rooting,
	) (domain.VulnerabilityRecord, bool, error)

	// HasVulnerabilityRecord reports whether the ledger holds the exact
	// generation named by contentHash. It answers "was this measurement kept",
	// which composition cannot: the record a read serves is not necessarily the
	// one a given run wrote, because an earlier generation may outrank it.
	HasVulnerabilityRecord(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
		pipelineVersion string,
		snapshot domain.DatabaseSnapshot,
		contentHash string,
	) (bool, error)

	// ListVulnerabilityRecordsForModuleInWalk returns every generation of a
	// coordinate the given walk's scan runs covered, regardless of snapshot,
	// ordered oldest first. An empty slice means that walk covered the module
	// with no readable record.
	//
	// It returns CANDIDATES, never an answer. The store cannot rank them,
	// because ranking them requires an analysis frame and the store has none:
	// the membership index keys on (coordinate, pipeline version, snapshot), so
	// every frame a coordinate was ever measured in at that generation joins to
	// the same walk — an isolated scan of the module and another project's
	// target-rooted scan alongside the walk's own. Composing here served
	// whichever won the frame-blind ladder, which is how a walk-pinned read came
	// to answer from a different walk entirely. The caller knows which frame it
	// asked about and selects on it.
	//
	// Partial results on the terms ListVulnerabilityRecordsByFindingID states.
	ListVulnerabilityRecordsForModuleInWalk(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
		pipelineVersion string,
		walkID string,
	) ([]domain.VulnerabilityRecord, error)

	// PutWalkScanRun persists the aggregate result of a walk scan. An id the
	// store already holds is refused with ErrWalkScanRunExists and the stored run
	// is left as it was.
	PutWalkScanRun(ctx context.Context, run domain.WalkScanRun) error

	// GetWalkScanRun retrieves a walk scan run by its ID. A run whose bytes do
	// not hash to their seal is *UnreadableRows; one whose bytes do but which
	// this build cannot reproduce is *recordseal.NothingServable.
	GetWalkScanRun(ctx context.Context, id string) (domain.WalkScanRun, bool, error)

	// ListWalkScanRuns lists all scan runs for a specific walk.
	//
	// A row that fails its seal does not end the listing — see the partial-result
	// rule on ListVulnerabilityRecordsByFindingID, which every listing on this
	// port follows, drifted runs coming back as *recordseal.SetAside.
	ListWalkScanRuns(ctx context.Context, walkID string) ([]domain.WalkScanRun, error)

	// ListAllWalkScanRuns lists all scan runs across all walks, most recent first,
	// on the same partial-result terms as ListWalkScanRuns.
	ListAllWalkScanRuns(ctx context.Context) ([]domain.WalkScanRun, error)

	// PutDatabaseSnapshot appends a vulnerability database snapshot blob, keyed
	// on source, version and content hash. It never replaces another row's
	// bytes; held bytes that fail their hash are restored by the same bytes.
	PutDatabaseSnapshot(ctx context.Context, snapshot domain.DatabaseSnapshot, content io.Reader) error

	// GetDatabaseSnapshot retrieves the blob content for a pinned snapshot: the
	// row with its content hash, else the latest row for its version.
	GetDatabaseSnapshot(ctx context.Context, snapshot domain.DatabaseSnapshot) (io.ReadCloser, error)

	// GetLatestDatabaseSnapshot returns the most recently stored snapshot metadata.
	// Returns (zero, false, nil) if no snapshot has been stored yet.
	GetLatestDatabaseSnapshot(ctx context.Context) (domain.DatabaseSnapshot, bool, error)

	// ListDatabaseSnapshots returns all stored snapshot metadata, most recent first.
	ListDatabaseSnapshots(ctx context.Context) ([]domain.DatabaseSnapshot, error)

	// ListVulnerabilityRecordsByFindingID returns the vulnerability records that
	// contain a finding with the given OSV/CVE/GHSA identifier.
	//
	// An empty walkID answers across the whole store — every module version,
	// pipeline version and snapshot generation it holds, including versions no
	// current build contains. A non-empty walkID restricts the answer to the
	// modules a scan run of that walk covered, and an unknown walkID is an
	// error rather than an empty result.
	//
	// A row that fails its seal does not end the listing. This is where the rule
	// every listing on this port follows is stated: implementations return every
	// row they could verify AND an *UnreadableRows naming the rest, so the caller
	// decides. A consumer sees a non-nil error and fails closed exactly as it did
	// before the type existed, because *UnreadableRows unwraps to
	// ErrVulnIntegrity; a survey matches the type, reports the named rows in
	// place and carries on. One unreadable row must never make the store
	// unlistable, because the listing is how an operator finds it — and a row
	// silently dropped instead would answer a question about the store with a
	// list that is not true of it.
	//
	// When every row it could not verify is a generation this build cannot
	// reproduce — its bytes hash to their own seal — the error is a
	// *recordseal.SetAside instead, which does not unwrap to ErrVulnIntegrity: a
	// consumer serves the rows it has and states the ones set aside. One altered
	// row makes it *UnreadableRows again, every unreadable row included.
	//
	// The reads that COMPOSE a verdict — ListVulnerabilityRecords and the
	// point-in-time get — compose over the
	// generations this build can reproduce, return the rest as set aside, and
	// fail closed on an altered row.
	ListVulnerabilityRecordsByFindingID(ctx context.Context, findingID, walkID string) ([]domain.VulnerabilityRecord, error)

	// ListCoordinatesByFindingID returns, in a stable order, every module version
	// the findings index lists for findingID, under walkID's runs when it is set,
	// whatever its served record now says. It is the lookup a history read starts
	// from; an unknown walkID is an error, as on ListVulnerabilityRecordsByFindingID.
	ListCoordinatesByFindingID(ctx context.Context, findingID, walkID string) ([]coordinate.ModuleCoordinate, error)

	// ListVulnerabilityRecords returns all vulnerability records for a walk scan
	// run.
	//
	// It composes one verdict per module out of the generations the run reached,
	// so it fails closed on an altered row. A generation this build cannot
	// reproduce is set aside and named in a *recordseal.SetAside returned beside
	// the records; a module whose pinned generation was set aside is left out,
	// because composing its other generations would report a record the run
	// never produced.
	ListVulnerabilityRecords(ctx context.Context, walkScanRunID string) ([]domain.VulnerabilityRecord, error)

	// ListVulnerabilityRecordsForModule returns every generation the ledger holds
	// for a coordinate AT ONE PIPELINE VERSION, across all walks, snapshots and
	// analysis frames, ordered by scanned_at descending (most recent first).
	// Within that generation the superseded snapshots and frames are still here,
	// each stating the evidence it rested on. It is not the history read: a
	// history spanning generations comes from
	// ListVulnerabilityRecordsForModuleAllGenerations.
	//
	// The pipeline version is part of the key, so this read cannot see the
	// generations a bump left behind, and an empty answer from it means "nothing
	// at this generation" — never "nothing at all". A caller turning that empty
	// answer into a statement about the store asks
	// ListVulnerabilityRecordGenerationsForModule which generations exist.
	//
	// Partial results on the terms ListVulnerabilityRecordsByFindingID states.
	ListVulnerabilityRecordsForModule(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
		pipelineVersion string,
	) ([]domain.VulnerabilityRecord, error)

	// ListVulnerabilityRecordsForModuleAllGenerations returns every record the
	// ledger holds for a coordinate, at every pipeline version, across all walks,
	// snapshots and analysis frames, ordered by scanned_at descending.
	//
	// It takes no pipeline version, for the reason
	// ListVulnerabilityRecordsByFindingID takes no walk: spanning generations is
	// the question, not a relaxation of it. This is the read behind a history
	// listing, where the whole point is what the ledger has ever held — including
	// the generations a bump left behind, which the keyed read cannot see and
	// which the census can only count.
	//
	// Nothing point-in-time may be served from it. A record from a superseded
	// generation is not what a current scan would answer, so a caller that
	// renders these rows states which generation each came from.
	//
	// Partial results on the terms ListVulnerabilityRecordsByFindingID states.
	ListVulnerabilityRecordsForModuleAllGenerations(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
	) ([]domain.VulnerabilityRecord, error)

	// ListVulnerabilityRecordGenerationsForModule reports which pipeline
	// versions the ledger holds records for a coordinate at, and how much it
	// holds at each. It takes no pipeline version: answering "what does the
	// store hold for this module" is the one question the keyed reads above
	// cannot ask, and it is the question every empty answer needs before it can
	// name its own cause.
	//
	// It returns a census, never an answer. Counts come from the index columns,
	// so a generation this build cannot decode is still counted — which is what
	// a diagnostic needs, and is exactly why nothing may be served from it.
	// Ordered by pipeline version.
	ListVulnerabilityRecordGenerationsForModule(
		ctx context.Context,
		coord coordinate.ModuleCoordinate,
	) ([]VulnerabilityRecordGeneration, error)
}

// VulnerabilityRecordGeneration is one pipeline version the ledger holds
// records for a coordinate at, with what it holds there.
//
// Findings is the number of finding rows across those records, not a count of
// distinct advisories: one advisory measured in four scans is four rows. It
// sizes what a generation holds; it does not claim how many things are wrong.
type VulnerabilityRecordGeneration struct {
	PipelineVersion string
	Records         int
	Findings        int
	// Walks names the walks whose scans wrote these records, the walk that
	// wrote the newest of them first. A refusal that must name a re-scan needs
	// it: vuln-scan takes a walk id, and its --module form resolves only a walk
	// ROOTED at the coordinate, which a module measured in a consumer's build
	// has none of.
	Walks []string
	// LastScannedAt is the newest scanned_at among these records, and it is what
	// ranks one generation against another: pipeline version strings do not
	// order, and this census is returned in their order for display. Zero when
	// the stored instant cannot be read, which ranks it last rather than
	// failing a diagnostic.
	LastScannedAt time.Time
}

// ScanRequest carries the inputs for one isolated per-module scan.
type ScanRequest struct {
	Coordinate   coordinate.ModuleCoordinate
	ModuleSource io.Reader
	Snapshot     domain.DatabaseSnapshot
	// GoModCache is a pre-populated GOMODCACHE dir; empty lets govulncheck
	// download as needed.
	GoModCache string
	// DBDir is a pre-extracted vuln DB dir; empty extracts from the store on
	// each call.
	DBDir string
	// ScanMode selects source or binary analysis; empty defaults to source.
	ScanMode domain.ScanMode
	// BuildList is the set of module versions the walk resolved and supplies as
	// source. A module zip published before Go modules carries no go.mod, so one
	// is synthesised in the scan's scratch directory and these become its
	// require directives — letting the isolated scan resolve the versions the
	// project actually built instead of whatever a network tidy would pick.
	// Empty means the module is scanned against its own zip alone, which is
	// sufficient whenever it imports nothing outside the standard library.
	BuildList map[coordinate.ModuleCoordinate]struct{}
}

// TargetScanRequest carries the inputs for one target-rooted scan of a walk
// whose root is a published module rather than a local project. The target's
// own zip is the main module of the analysis, and every dependency is reached
// through the target's import graph rather than scanned in isolation.
type TargetScanRequest struct {
	// Coordinate is the walk target: the module the analysis is rooted at.
	Coordinate   coordinate.ModuleCoordinate
	ModuleSource io.Reader
	Snapshot     domain.DatabaseSnapshot
	// GoModCache is the walk's pre-populated GOMODCACHE, holding the versions the
	// target's build selects, so the scan resolves them offline rather than
	// re-resolving against the network.
	GoModCache string
	// DBDir is a pre-extracted vuln DB dir; empty extracts from the store.
	DBDir string
	// BuildList is the set of module versions the walk resolved, used only to
	// synthesise a go.mod when the target's own zip predates Go modules.
	BuildList map[coordinate.ModuleCoordinate]struct{}
}

// ProjectScanRequest carries the inputs for one project-rooted scan of a local
// working tree.
type ProjectScanRequest struct {
	// ProjectDir is the project's working-tree directory (the one holding go.mod).
	ProjectDir string
	Snapshot   domain.DatabaseSnapshot
	// DBDir is a pre-extracted vuln DB dir; empty extracts from the store.
	DBDir string
	// Vendored asks for the analysis to be rooted at the project's vendor/ tree
	// under -mod=vendor, so the bytes measured are the bytes the project
	// compiles. The scanner reports back which surface it could actually use.
	//
	// False is not merely "no preference": for a project that carries
	// vendor/modules.txt the Go toolchain defaults to -mod=vendor on its own, so
	// the fetch path has to be forced explicitly. That is what makes a
	// deliberate fetched-surface comparison run a real comparison rather than a
	// re-run of the vendored one.
	Vendored bool
}

// VendoredClosure is what a project's vendored tree says about its own closure:
// which modules vendor/modules.txt lists, and which of them the tree actually
// holds files for.
type VendoredClosure struct {
	// Vendored is false when the project has no vendor/modules.txt at all, in
	// which case the other fields are empty and mean nothing.
	Vendored bool
	// Listed maps module path → version for every entry in vendor/modules.txt.
	Listed map[string]string
	// Present is the set of module paths the tree holds files for. It is a
	// subset of Listed's keys plus any unlisted module directory found under
	// vendor/; a listed module missing from it is listed-but-absent.
	Present map[string]bool
	// ReplacedBy maps a replacement module path to the original module path it
	// stands in for.
	//
	// A replaced module is vendored under its ORIGINAL path — `go mod vendor`
	// records the replacement only on the modules.txt comment line — while a
	// resolved build list keys on the REPLACEMENT coordinate. The two names
	// never meet in Listed or Present, so a coordinate must be resolved through
	// this mapping before its absence from either means anything.
	//
	// Listed and Present are deliberately left as a faithful reading of
	// modules.txt rather than having the replacement names folded into them: a
	// consumer asking what the tree says gets what the tree says, and the
	// aliasing is applied where the question about a coordinate is actually
	// asked.
	ReplacedBy map[string]string
}

// VendoredClosureReader reads a project's vendored closure from its working
// tree. It is how the vuln stage learns which modules a -mod=vendor analysis
// could have measured, without re-implementing modules.txt parsing: the vendor
// bounded context already owns that parser and this port is satisfied by an
// adapter over it.
type VendoredClosureReader interface {
	// VendoredClosure reads the project rooted at goModPath. A project with no
	// vendor/modules.txt yields a zero VendoredClosure and a nil error — not
	// being vendored is an answer, not a failure.
	VendoredClosure(ctx context.Context, goModPath string) (VendoredClosure, error)
}

// VulnerabilityScanner defines the port for a vulnerability scanner implementation.
type VulnerabilityScanner interface {
	// Preflight verifies the scanner's external prerequisites are available
	// (e.g. the govulncheck binary on PATH) so callers can fail fast with an
	// actionable error before any expensive scan setup. It returns nil when
	// the scanner is ready to run.
	Preflight(ctx context.Context) error
	Scan(ctx context.Context, req ScanRequest) (domain.VulnerabilityRecord, error)
	// ScanProject runs one project-rooted scan over the project's live working
	// tree (the local main module a project walk is rooted at) and returns every
	// reachable finding grouped by the module that owns the vulnerable symbol.
	// It is how a project walk derives a per-module verdict for the whole build
	// from a single analysis the project actually produces, instead of scanning
	// each dependency in isolation. The working tree resolves its own build, so
	// the scan is live and uncached. A genuine fault is carried in the result's
	// Status; the error return is reserved for infrastructure failures.
	ScanProject(ctx context.Context, req ProjectScanRequest) (domain.ProjectScanResult, error)
	// ScanTargetModule runs one target-rooted scan for a walk whose root is a
	// published module, returning every finding grouped by the module that owns
	// the vulnerable symbol. It is the coordinate-keyed counterpart of
	// ScanProject: the target's zip stands in for the project working tree, so
	// each dependency contributes the packages the target's build imports instead
	// of every package it contains. A genuine fault is carried in the result's
	// Status so the caller can fall back to isolated per-module scanning; the
	// error return is reserved for infrastructure failures.
	ScanTargetModule(ctx context.Context, req TargetScanRequest) (domain.ProjectScanResult, error)
	ScannerMetadata() ScannerMetadata
}

// ScannerMetadata provides identity and version information for a scanner.
type ScannerMetadata struct {
	Name    string
	Version string
}

// AdvisoryIndexEntry is one advisory as the database's module index lists it.
//
// All three fields are compared when two generations are diffed for a module,
// and each carries a different change: a new ID is a new advisory, a changed
// Fixed is a changed remediation, and a changed Modified is any other edit the
// upstream made to the advisory — a withdrawal among them. Comparing only IDs
// would report a withdrawn or re-scoped advisory as no change at all.
type AdvisoryIndexEntry struct {
	// ID is the advisory identifier, e.g. GO-2026-5579.
	ID string
	// Modified is the advisory's own last-modified stamp as the index states it.
	Modified string
	// Fixed is the version that fixes the advisory; empty when unfixed.
	Fixed string
}

// AdvisoryIndex maps a module path to the advisories the database lists for it.
// A module absent from the map has no advisories, which is the same statement as
// an empty slice and is compared as one.
type AdvisoryIndex map[string][]AdvisoryIndexEntry

// AdvisoryReader reads every advisory a stored snapshot holds. It reads the
// store's integrity-checked bytes and never the network.
type AdvisoryReader interface {
	SnapshotAdvisories(ctx context.Context, identity domain.DatabaseSnapshot) ([]domain.Advisory, error)
}

// VulnerabilityDatabase defines the port for managing vulnerability database snapshots.
type VulnerabilityDatabase interface {
	// Snapshot returns a pinned snapshot of the database at this point.
	// Subsequent calls may return different snapshots; the snapshot
	// itself is immutable.
	Snapshot(ctx context.Context) (domain.DatabaseSnapshot, io.ReadCloser, error)

	// LatestVersion returns the generation the database currently publishes,
	// without downloading its body. It is the cheap half of Snapshot: the same
	// string Snapshot would report as the snapshot's Version, read from the
	// database's own index, so a caller can tell whether a download would bring
	// anything new before paying for one.
	LatestVersion(ctx context.Context) (string, error)

	// PublishedAdvisoryIndex returns the module index the database currently
	// publishes, without downloading its body. It is what makes "the generation
	// advanced" a question that can be asked about a particular set of modules
	// rather than about the database as a whole.
	PublishedAdvisoryIndex(ctx context.Context) (AdvisoryIndex, error)

	// SnapshotAdvisoryIndex returns the same index as carried by an
	// already-stored snapshot, read from the store rather than the network.
	SnapshotAdvisoryIndex(ctx context.Context, identity domain.DatabaseSnapshot) (AdvisoryIndex, error)

	// SnapshotToolchainAdvisories returns what an already-stored snapshot says
	// under its toolchain key — the advisories against the go command, compiler
	// and linker, which are keyed separately from stdlib and which no scanned
	// project imports. Both the index and each advisory record are read out of
	// the stored snapshot itself, so the read costs no network.
	//
	// A snapshot whose index carries no toolchain key returns a set with
	// KeyPresent false and no error: that snapshot cannot judge a toolchain, and
	// saying so is the answer rather than a failure.
	SnapshotToolchainAdvisories(ctx context.Context, identity domain.DatabaseSnapshot) (domain.ToolchainAdvisorySet, error)

	// GetSnapshot retrieves a previously-pinned snapshot by identity,
	// for replay or re-scanning.
	GetSnapshot(ctx context.Context, identity domain.DatabaseSnapshot) (io.ReadCloser, error)

	// CheckVulnerable checks if the given modules at specific versions have any
	// known vulnerabilities in the snapshot named by identity. This is a
	// lightweight metadata check, and like LookupFindings it reads the stored
	// snapshot rather than the live database.
	CheckVulnerable(ctx context.Context, modules []coordinate.ModuleCoordinate, identity domain.DatabaseSnapshot) (map[coordinate.ModuleCoordinate][]string, error)

	// LookupFindings returns enriched advisory metadata for every known
	// vulnerability affecting coord, sourced from the per-advisory OSV records:
	// summary, affected range, fixed version, affected symbols, and timestamps.
	// It is the metadata-path equivalent of source-mode findings — used when a
	// module cannot be scanned from source so each finding still answers "will a
	// version bump fix it?" and "which symbol is at risk?" without the user
	// leaving the tool to query the advisory database directly.
	//
	// IT READS THE SNAPSHOT NAMED BY IDENTITY, AND ONLY THAT. The snapshot is a
	// parameter rather than an implicit "whatever the database serves now"
	// because this route runs beside the source analysis and both go into one
	// record. When it read the live database instead, a record could report an
	// advisory published after the pinned generation — an advisory the analyser
	// was never given — and the caller then attributed the analysis's silence
	// about it as a reachability answer. A record states one advisory database,
	// so both routes must read that one.
	//
	// The identity must name a snapshot the store holds; there is no fallback to
	// the network, because a fallback is exactly how the two routes came to read
	// different databases.
	LookupFindings(ctx context.Context, coord coordinate.ModuleCoordinate, identity domain.DatabaseSnapshot) ([]domain.VulnerabilityFinding, error)
}

// ModuleFetcher is a narrow port used by ScanWalkUseCase to pre-fetch modules
// that are missing from the fact store before populating the GOMODCACHE.
type ModuleFetcher interface {
	// FetchModule acquires the full module artefact (zip + go.mod), the source a
	// scan analyses.
	FetchModule(ctx context.Context, coord coordinate.ModuleCoordinate) error
	// FetchModuleGoMod acquires only the module's go.mod, persisting a go.mod-only
	// record (see fetch domain FactRecord.IsGoModOnly). It is used to populate the
	// go.mod closure a pre-pruning module reads while rebuilding its module graph:
	// those versions are never compiled, so downloading their zips is discarded
	// work.
	FetchModuleGoMod(ctx context.Context, coord coordinate.ModuleCoordinate) error
}

// HostMemory reports how much memory the host can hand to new work right now.
// It exists so the module-scan worker pool can size itself against a real
// budget instead of against the CPU count alone: each govulncheck source-mode
// scan of a cloud-SDK-heavy module holds multiple GB, so a pool sized purely by
// cores can exhaust the host and be OOM-killed, which reports every module as
// unanalysed rather than as scanned.
//
// It is a port rather than a direct /proc read so the cap is injectable in
// tests, and so a host that cannot answer degrades to the CPU-only cap instead
// of failing the scan.
type HostMemory interface {
	// AvailableBytes returns the memory available for new allocations without
	// swapping. An error means the reading could not be taken — never that the
	// host has no memory — and callers MUST treat it as "unknown" and fall back
	// to their CPU-derived cap rather than refusing to run.
	AvailableBytes() (uint64, error)
}

// ReachabilityAnalyser defines the port for call-graph-based reachability analysis.
type ReachabilityAnalyser interface {
	Analyse(
		ctx context.Context,
		targetCoord coordinate.ModuleCoordinate,
		targetSymbols []SymbolReference,
		callGraphLoader CallGraphLoader,
	) (domain.ReachabilityResult, error)
}

// SymbolReference uniquely identifies a symbol in the fact base.
type SymbolReference struct {
	Module  string
	Package string
	Symbol  string
}

// CallGraphLoader loads a vuln-local projection of a module's call graph.
// It returns CallGraphProjection rather than callgraph/domain.CallGraphRecord
// so a callgraph schema change does not ripple into this port; the mapping
// lives in the reachability adapter.
type CallGraphLoader interface {
	Load(ctx context.Context, coord coordinate.ModuleCoordinate) (CallGraphProjection, error)
}

// WalkProjectDirReader answers where the working tree a walk was rooted at is,
// for a refusal that has to name the command that analyses it.
//
// It exists because the directory is recorded and was being ignored. A
// project-rooted walk stores the tree it ran in, so a refusal that said "no
// stored record names the working tree" about such a frame was stating
// something the store contradicts — and printing a sentence where a command
// belongs. It is a read of ONE column and is declared narrowly rather than
// taken as the walk store, because nothing here may walk, scan or write.
//
// The bool is false when the walk names no directory, which a coordinate walk
// legitimately does not. An error is a store fault and leaves the caller with
// no directory, never with a wrong one.
type WalkProjectDirReader interface {
	WalkProjectDir(ctx context.Context, walkID string) (string, bool, error)
}

// BuildModule is one module a walk selected for its build. LocalReplace marks
// a module replaced by a directory, which no stored call graph is taken of.
type BuildModule struct {
	Coordinate   coordinate.ModuleCoordinate
	LocalReplace bool
}

// WalkModuleReader answers which modules a walk selected, so a joined search
// can load the call graph the store holds for each. Declared narrowly for the
// same reason as WalkProjectDirReader. The bool is false for a walk not found.
type WalkModuleReader interface {
	WalkModules(ctx context.Context, walkID string) ([]BuildModule, bool, error)
}

// CallGraphProjection is the minimal view of a call graph the reachability
// analyser consumes: the nodes and the directed call edges between them, plus
// the fidelity signature that backed them.
type CallGraphProjection struct {
	Nodes []CallGraphNode
	Edges []CallGraphEdge
	// Completeness and Algorithm carry the per-module fidelity level and the
	// algorithm/devirt tier the graph was built at, as opaque strings so this
	// port stays free of the callgraph domain. A reachability determination is
	// only as sound as this fidelity, so a diff records it on the resulting
	// verdict and checks completeness parity before trusting a green result.
	Completeness string
	Algorithm    string
	// PipelineVersion is the call-graph pipeline the graph was built by, so an
	// answer read from it names the generation it came from.
	PipelineVersion string
	// ArtifactKind is what the analysed module is (application, library, or not
	// established), as an opaque string for the same reason. Reachability roots
	// are conditioned on it: an application's own code is all reachable, because
	// functions the runtime dispatches to dynamically are still shipped code. A
	// kind the analysis could not establish takes the library roots, and the
	// answer states that it did.
	ArtifactKind string
	// ReflectiveDispatch is every edge in this graph whose callee is a reflective
	// method lookup, from a caller outside package reflect. It is selected once,
	// against the vuln domain's own list — see domain.IsReflectiveLookup — so no
	// consumer has to re-derive it and get the population wrong.
	//
	// It is a small derived slice rather than a flag on every edge because the
	// edge list is the hot part of this projection: a real graph holds hundreds of
	// thousands of edges and a handful of reflective dispatch sites.
	ReflectiveDispatch []CallGraphReflectSite
	// ServableAsCacheHit reports whether the stored graph this projection came
	// from may stand in for a fresh analysis, or whether the coordinate must be
	// analysed again. It is false for a record that failed because the analysis
	// environment could not run: nothing was measured about the module, so the
	// on-demand spawner must not read its presence as "already done".
	//
	// It is a projected boolean rather than the callgraph domain's own rule
	// because this port must stay free of that domain — the rule lives beside
	// composition and the reachability adapter applies it.
	ServableAsCacheHit bool
	// StdlibPackages is the standard-library closure of the build this graph was
	// taken of: every standard-library import path the go command resolved for
	// it. It says what the binary CONTAINS, which the graph itself cannot — a
	// package the build links and never calls holds no node either.
	//
	// It is what lets a read continue a traversal into the standard library's own
	// graph without following edges into packages the binary does not link. Empty
	// means the record predates the field and the closure is unknown, never that
	// the build links no standard library: a reader must refuse to act on it
	// rather than read it as an empty set.
	StdlibPackages []string
	// DependencyPackages is the build's dependency closure: every import path
	// placed in a module other than the analysed one. A join keeps only these
	// packages of a dependency's own graph. Empty on a record from before the
	// field, so a reader refuses the join rather than read it as an empty set.
	DependencyPackages []string
	// AnalysisRoot is the working tree this graph was taken of, empty for a graph
	// built from anything else. It is carried so a refusal about this graph can
	// name the directory a re-analysis must run in, rather than telling the
	// reader a tree is unnamed when the record names it.
	AnalysisRoot string
	// TinyGoTarget and TinyGoVersion are the graph's TinyGo frame, empty for a
	// graph with none. TinyGo's reflect decides what a method lookup returns.
	TinyGoTarget  string
	TinyGoVersion string
	// LoweringGap states that the graph holds none of the calls TinyGo's compiler
	// inserts, naming the release; empty for a graph with them, or no TinyGo frame.
	LoweringGap string
}

// CallGraphNode is the subset of a call graph node the analyser needs.
type CallGraphNode struct {
	ID            string
	Module        string
	Package       string
	Symbol        string
	Receiver      string
	IsExternal    bool
	IsExportedAPI bool
	// IsTest is the graph's test axis for the node. It is projected so the root
	// selection is fed the fact rather than a zero value that reads as "not a
	// test", leaving the scope the only thing that decides.
	IsTest bool
	// ExportKind and ExportName are the node's export directive, as opaque
	// strings so this port stays free of the callgraph domain; both empty when
	// it carries none.
	ExportKind string
	ExportName string
	// HandlerKind, HandlerFile and HandlerLine are the node's interrupt-handler
	// registration, opaque for the same reason; all zero when nothing installs it.
	HandlerKind string
	HandlerFile string
	HandlerLine int
	// DependencyDispatch is the node's dependency dispatch detail, opaque for the
	// same reason; empty when its type never escapes the module.
	DependencyDispatch string
}

// CallGraphEdge is a directed call edge between two node IDs.
type CallGraphEdge struct {
	FromID string
	ToID   string
}

// CallGraphReflectSite is one call site the analysis could not bound: the callee
// is one of the reflect.Value methods that choose what runs at run time.
//
// It carries the call site's position, which CallGraphEdge does not, because a
// reader told only "this module reflects somewhere" cannot go and look. Two
// edges from one function to reflect.(Value).FieldByName at different lines are
// two sites, not one.
type CallGraphReflectSite struct {
	CallerID string
	CalleeID string
	// File and Line are where in the calling module's source the graph recorded
	// the site. Both are zero when the edge carried no position.
	File string
	Line int
	// LookupName is the edge's recorded name set, as the call graph spells it;
	// empty where none is known.
	LookupName string
}

// CallSiteKey names one directed call site: the caller node and the callee node,
// in the call graph's own node-ID form.
type CallSiteKey struct {
	FromID string
	ToID   string
}

// CallSiteFact is what a module's call graph records about one call site.
//
// The first three fields are the edge's own, copied verbatim and never
// combined here: deciding what they MEAN is the vuln domain's job, and doing it
// in two places is how a reflect edge comes to be reported as unresolved in one
// surface and as a call in another.
type CallSiteFact struct {
	// Confidence is the edge's resolution label as the graph stored it.
	Confidence string
	// ReflectDispatch is the edge's reflect origin. Such edges carry an
	// unresolved confidence, so this is the only field that distinguishes them.
	ReflectDispatch bool
	// Reference is true when the edge records a function VALUE being taken rather
	// than a call being made.
	Reference bool
	// CallSiteFile and CallSiteLine are where in the calling module's source the
	// graph recorded the site. Both are zero when the edge carries no position.
	CallSiteFile string
	CallSiteLine int
	// InterfaceID is the interface the callee satisfies at this method, where the
	// analysed module's own implementation relation attributes it to exactly one.
	// Empty when it attributes none, or more than one — the edge does not carry
	// the interface it dispatched through, so an ambiguous recovery is no answer.
	InterfaceID string
	// Implementers is how many concrete types the analysed module records as
	// satisfying InterfaceID, including the callee. Zero when InterfaceID is empty.
	Implementers int
	// ImplementationModule is the module the callee node belongs to in this graph.
	ImplementationModule string
}

// CallSiteAnswer is one module graph's answer about the call sites asked of it.
//
// Served distinguishes the two absences a bare empty map cannot. A graph that is
// not held answers nothing about any site in the module; a graph that IS held
// and records no edge is a measurement — the analysis of that module built no
// such call — and the two lead a reader to different remedies.
type CallSiteAnswer struct {
	// Served reports whether the store produced a graph for the coordinate at all.
	Served bool
	// Completeness is the fidelity the served graph was built at, as an opaque
	// string. Empty when nothing was served, or when the graph does not state one.
	Completeness string
	// KnownCallers holds the requested caller node IDs the graph names. A caller
	// the graph does not name and a caller it names with no edge to the callee are
	// different findings and both must be sayable.
	KnownCallers map[string]bool
	// Edges holds one fact per call site the graph records out of the requested
	// callers. A site the graph does not record is absent, never a zero fact.
	Edges map[CallSiteKey]CallSiteFact
	// FrameMiss, when nothing was served, says the graph is held only under other
	// build frames, and FrameMissRemedy produces this frame's. Empty otherwise.
	FrameMiss       string
	FrameMissRemedy string
}

// CallSiteReader reads what one module's SERVED call graph records about
// specific call sites inside it.
//
// The coordinate is the module the CALL SITE is in — the caller's module, not
// the callee's. An edge is recorded by the analysis of the module whose source
// makes the call, so the callee's own graph, which never saw the caller, cannot
// answer for it.
//
// It reads the served generation, never a coordinate's whole history. The
// call-graph ledger is append-only and a coordinate names every generation at
// once, so an edge read by coordinate could come from a superseded generation —
// plausibly a metadata-only one with almost no edges — and the annotation would
// silently disagree with the graph the reachability answer itself was computed
// against.
//
// It takes the caller node IDs up front rather than one site at a time because
// serving a graph is expensive: one read answers every site in that module.
type CallSiteReader interface {
	ReadCallSites(ctx context.Context, coord coordinate.ModuleCoordinate, fromIDs []string) (CallSiteAnswer, error)
}

// RouteAnnotator states, on every hop of every route a record carries, how
// control reached that hop, and returns the decomposition of what it could and
// could not read.
//
// It runs at SCAN time, before the record is sealed. A route is inside the
// record's content hash, so annotating at read time would either mutate a sealed
// record or produce two renderings of one stored route that disagree.
//
// It never withholds, alters, drops or reorders a route. The annotation enriches
// a route the producing analyser reported and that analyser remains the
// instrument; a hop the call graph cannot corroborate is left unannotated and
// says so.
type RouteAnnotator interface {
	AnnotateRecord(ctx context.Context, record *domain.VulnerabilityRecord) domain.DispatchTally
}

// CallGraphSpawner runs a callgraph extraction subprocess for a module so that
// a vuln-scan can populate the callgraph store on demand for findings-only
// modules. On exit 0 the record is persisted in the store and available via
// the CallGraphLoader. The raw stderr and any exec error are returned so the
// caller can compose an actionable ReachabilityNote.
type CallGraphSpawner interface {
	// walkID names the walk whose resolved build list the child may pin a
	// pre-modules module's require directives against; empty when the scan names
	// no walk.
	Spawn(ctx context.Context, coord coordinate.ModuleCoordinate, force bool, walkID string) (stderr []byte, err error)
}
