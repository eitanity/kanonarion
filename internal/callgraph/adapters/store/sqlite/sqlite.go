// Package sqlite implements ports.CallGraphStore using a SQLite database via
// modernc.org/sqlite (pure Go, no CGO).
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
	"code.eitanity.com/kanonarion/internal/recordstamp"
	"code.eitanity.com/kanonarion/internal/versionorder"

	"code.eitanity.com/kanonarion/internal/adapters/blobcodec"
	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	domain2 "code.eitanity.com/kanonarion/internal/callgraph/domain"
	"code.eitanity.com/kanonarion/internal/callgraph/ports"
	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"

	"code.eitanity.com/kanonarion/internal/adapters/sqlitestore"
)

// syntheticLocalVersion is the module version `kanonarion local` used to write
// working trees under, before it was retired for coordinate.LocalVersion. It
// survives only so migration 10 can name the rows it strands; nothing writes it.
const syntheticLocalVersion = "v0.0.0"

// Store is the SQLite-backed call graph store.
type Store struct {
	db sqlitestore.DB
	// worktree is the tree the reader is standing in. It is configuration of the
	// read rather than an argument to it, because it must reach BOTH answer paths
	// — the record read and the edge read, which resolves the served generation
	// through the same composition — and threading a working directory through
	// every caller of a port method would put a process detail in a dozen
	// signatures to be forgotten in one of them.
	worktree ports.WorktreePreference
	// setAside receives the stored generations a read or a write left out
	// because this build cannot reproduce them; see ReportSetAside.
	setAside recordseal.Reporter
	// readFrame is the build frame a composing read selects when its request
	// names none; zero leaves the read unrestricted. See WithReadFrame.
	readFrame domain2.BuildFrame
	// superseded names the artefacts a published coordinate's read leaves out;
	// nil leaves every generation in. See WithSupersededArtefacts.
	superseded fetchports.SupersededArtefacts
	// writeProgress receives the record write's reports; nil reports none.
	// progressEvery is how many edges are inserted between two reports: a count
	// rather than a timer, so what a write reports does not depend on the clock.
	writeProgress ports.WriteProgress
	progressEvery int
}

// defaultProgressEvery is how many edges a record write inserts between two
// progress reports.
const defaultProgressEvery = 500_000

// WithSupersededArtefacts makes the store's reads of a published coordinate
// leave out generations derived from a directory read under it before local
// code had its own identity. The generations stay in the ledger.
func (s *Store) WithSupersededArtefacts(fn fetchports.SupersededArtefacts) *Store {
	s.superseded = fn
	return s
}

// recordKind is how a set-aside call graph generation names its kind.
const recordKind = "call graph record"

// New returns a new Store using the provided database handle.
func New(db sqlitestore.DB) *Store {
	return &Store{db: db, progressEvery: defaultProgressEvery}
}

// ReportWriteProgress states where PutCallGraphRecord reports how far it has
// got: when it begins, every progressEvery edges, and before it commits.
func (s *Store) ReportWriteProgress(report ports.WriteProgress) { s.writeProgress = report }

// reportWrite passes one write report on, when a reporter is wired.
func (s *Store) reportWrite(coord coordinate.ModuleCoordinate, text string) {
	if s.writeProgress != nil {
		s.writeProgress(coord, text)
	}
}

// PreferWorktree states which working tree the reader is standing in, so a query
// about that module's local coordinate is answered from that tree's newest
// generation rather than from whichever tree was analysed last.
//
// A preference for a tree the ledger holds no generation of is not an error and
// not an empty answer: the read falls back to the newest generation of any tree,
// exactly as it did before, and WorktreeRouting reports that it did. The
// alternative — answering nothing — would be the common case rather than the
// edge one, because the caller's tree only matches a stored generation while it
// is unedited.
func (s *Store) PreferWorktree(p ports.WorktreePreference) { s.worktree = p }

// WithReadFrame states the build frame every composing read selects when the
// request names none. It is configuration of the read for the reason
// PreferWorktree gives: the record read and the edge read must select alike.
func (s *Store) WithReadFrame(f domain2.BuildFrame) { s.readFrame = f }

// frameFilter is the predicate selecting rows of frame f, empty for the zero
// frame, which selects nothing out.
func frameFilter(f domain2.BuildFrame) (string, []any) {
	if f.IsZero() {
		return "", nil
	}
	return " AND goos = ? AND goarch = ? AND goarm = ? AND tinygo_target = ?",
		[]any{f.GOOS, f.GOARCH, f.GOARM, f.TinyGoTarget}
}

// ReportSetAside states where the store names a generation it set aside. It is
// configuration rather than a return value for the reason PreferWorktree gives:
// the composing read sits under every record and edge read, and the answer each
// returns stays the answer. Without a reporter they are logged at warn level.
func (s *Store) ReportSetAside(r func([]recordseal.SetAsideRow)) { s.setAside = r }

// preferredRoot returns the root a read of coord should prefer, and whether
// there is one. The preference applies only to the local coordinate of the
// module the caller's tree declares: standing in one project says nothing about
// which checkout of another should answer.
func (s *Store) preferredRoot(coord coordinate.ModuleCoordinate) (string, bool) {
	if s.worktree.IsZero() || !coord.IsLocal() || s.worktree.ModulePath != coord.Path() {
		return "", false
	}
	return s.worktree.Root, true
}

// Migrations returns the schema migrations for the callgraph module.
func Migrations() []sqlitestore.Migration {
	return []sqlitestore.Migration{
		{Module: "callgraph", Version: 1, SQL: `CREATE TABLE IF NOT EXISTS callgraph_records (
            module_path        TEXT NOT NULL,
            module_version     TEXT NOT NULL,
            pipeline_version   TEXT NOT NULL,
            algorithm          TEXT NOT NULL,
            overall_status     INTEGER NOT NULL,
            node_count         INTEGER NOT NULL,
            edge_count         INTEGER NOT NULL,
            extracted_at       TEXT NOT NULL,
            content_hash       TEXT NOT NULL,
            serialised         BLOB NOT NULL,
            PRIMARY KEY (module_path, module_version, pipeline_version)
        );
        CREATE TABLE IF NOT EXISTS callgraph_edges (
            from_module        TEXT NOT NULL,
            from_version       TEXT NOT NULL,
            pipeline_version   TEXT NOT NULL,
            from_id            TEXT NOT NULL,
            to_id              TEXT NOT NULL,
            confidence         TEXT NOT NULL,
            PRIMARY KEY (from_module, from_version, pipeline_version, from_id, to_id)
        );
        CREATE INDEX IF NOT EXISTS callgraph_edges_to_idx
            ON callgraph_edges(to_id, pipeline_version)`},
		{Module: "callgraph", Version: 2, SQL: `CREATE INDEX IF NOT EXISTS callgraph_edges_from_idx
            ON callgraph_edges(from_id, pipeline_version)`},
		// Migration v3: add call_site_file and call_site_line to callgraph_edges so
		// edges can be fully reconstructed from the table (enabling the v2 blob format
		// that omits edges from the serialised column). Existing rows are migrated with
		// default empty/0 call-site values; they remain readable via the v1 blob path.
		{Module: "callgraph", Version: 3, SQL: `
CREATE TABLE callgraph_edges_v3 (
    from_module      TEXT    NOT NULL,
    from_version     TEXT    NOT NULL,
    pipeline_version TEXT    NOT NULL,
    from_id          TEXT    NOT NULL,
    to_id            TEXT    NOT NULL,
    confidence       TEXT    NOT NULL,
    call_site_file   TEXT    NOT NULL DEFAULT '',
    call_site_line   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (from_module, from_version, pipeline_version, from_id, to_id, call_site_file, call_site_line)
);
INSERT INTO callgraph_edges_v3 (from_module, from_version, pipeline_version, from_id, to_id, confidence)
    SELECT from_module, from_version, pipeline_version, from_id, to_id, confidence FROM callgraph_edges;
DROP TABLE callgraph_edges;
ALTER TABLE callgraph_edges_v3 RENAME TO callgraph_edges;
CREATE INDEX IF NOT EXISTS callgraph_edges_to_idx   ON callgraph_edges(to_id, pipeline_version);
CREATE INDEX IF NOT EXISTS callgraph_edges_from_idx ON callgraph_edges(from_id, pipeline_version)`},
		// Migration v4: the ecosystem field joined the canonical hash and bumped
		// the schema version, so every pre-existing blob carries a stale hash and
		// no ecosystem field — unreadable under the new schema. Purge the legacy
		// rows; they are regenerable by re-extracting.
		{Module: "callgraph", Version: 4, SQL: `DELETE FROM callgraph_records;
DELETE FROM callgraph_edges`},
		// Migration v5: per-node body-level facts (uses_unsafe_pointer,
		// is_assembly_or_linkname) joined the canonical node schema and bumped the
		// schema version. Pre-existing blobs lack these fields, so capability
		// analysis would silently under-report UNSAFE_POINTER and
		// ARBITRARY_EXECUTION over them. Purge the legacy rows; re-extraction
		// repopulates them with the new facts.
		{Module: "callgraph", Version: 5, SQL: `DELETE FROM callgraph_records;
DELETE FROM callgraph_edges`},
		// Migration v6: the edge confidence vocabulary was redesigned
		// (DynamicDispatch -> CHA-overapprox, Reflection folded into Unknown) and
		// the per-edge reflect_dispatch attribute joined the canonical edge hash,
		// bumping the schema version. Pre-existing blobs carry stale hashes and the
		// old vocabulary, so purge the legacy rows — they are regenerable by
		// re-extracting — and add the reflect_dispatch column for new records.
		{Module: "callgraph", Version: 6, SQL: `DELETE FROM callgraph_records;
DELETE FROM callgraph_edges;
ALTER TABLE callgraph_edges ADD COLUMN reflect_dispatch INTEGER NOT NULL DEFAULT 0`},
		// Migration v7: _test.go declarations became graph nodes and the
		// interface/implementer relation joined the record, bumping the schema
		// version. Pre-existing rows carry stale hashes, and — the reason a purge
		// rather than a backfill is right — they were produced by an analysis that
		// never looked at test files, so leaving them in place would answer test
		// scope questions from a measurement that did not make one. The is_test
		// column lets an edge query exclude the test surface in SQL rather than
		// reconstructing node roles per row.
		{Module: "callgraph", Version: 7, SQL: `DELETE FROM callgraph_records;
DELETE FROM callgraph_edges;
ALTER TABLE callgraph_edges ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0`},
		// Migration v8: callgraph_records becomes an append-only ledger and
		// callgraph_edges is rekeyed onto the parent record. Both tables are rebuilt
		// because both keys change.
		//
		// WHY THIS ONE DOES NOT PURGE, WHEN FOUR OF THE SEVEN ABOVE DO.
		//
		// Each of those purges is individually well argued — migration 7's is a good
		// example: test declarations became nodes, so the pre-existing rows "were
		// produced by an analysis that never looked at test files, so leaving them in
		// place would answer test scope questions from a measurement that did not
		// make one." The individual arguments are right. The aggregate is the
		// problem: a table cannot be an append-only ledger and also have its entire
		// history deleted on every analyser shape change, and the analyser is the
		// component that changes shape most.
		//
		// The resolution is that the mechanism the purges exist for is ALREADY here
		// and is not a purge. GetCallGraphRecord gates on SchemaVersion: a record
		// written at an older canonical shape decodes with every later field at its
		// zero value, cannot be told apart from one whose analysis genuinely found
		// nothing, and is therefore treated as not-found and re-derived. That gate
		// makes a shape bump self-enforcing without deleting the evidence, exactly as
		// the vulnerability records gate stale generations out of reads by pipeline
		// version rather than removing them. So from here: a shape change bumps
		// CallGraphSchemaVersion and the gate keeps the stale generation out of every
		// answer, while the row survives for a history read. Superseded rows cost
		// disk; deleted rows cost the ledger its reason to exist.
		//
		// THE PARENT KEY. extracted_at and the record's own content hash join it, so
		// two distinct extractions are always two rows and the same record written
		// twice is one. The artefact identity is deliberately NOT a key column: it
		// could only be back-filled '', which would state in a key column that rows
		// describe no artefact when they name one, and it is inside the hashed shape
		// already, so records describing different artefacts carry different content
		// hashes.
		//
		// THE SATELLITE. Edges were keyed on the coordinate, so under an append-only
		// parent every generation's edges would collide on one row and a
		// METADATA_ONLY graph's edges would be indistinguishable from a
		// BUILT_WITH_BODIES one's — the distinction the whole composition ladder is
		// built on. They are rekeyed onto record_content_hash, unique per row because
		// extracted_at is inside the hashed shape. The back-fill joins on the
		// coordinate, which is exact here and only here: measured read-only on the
		// maintainer's store before the change, no (path, version, pipeline) group
		// held more than one callgraph_records row. That property stops being true
		// the moment this migration lands, which is why the rekey happens in the same
		// step. The coordinate columns stay on the satellite as denormalised copies:
		// they are no longer identity, but every edge query answers with a
		// coordinate, and joining millions of rows back to their parents to render a
		// result would cost far more than carrying them.
		//
		// THE NEW COLUMNS. completeness drives composition and analysis_source is the
		// dimension composition must never pick across, so both are readable without
		// decoding a blob; worktree_digest is what distinguishes two checkouts of one
		// module path. All three are back-filled '' — the honest value for a record
		// written before the field existed, and the one the record's own decoded
		// shape already carries.
		{Module: "callgraph", Version: 8, SQL: `
CREATE TABLE callgraph_records_ledger (
    module_path        TEXT NOT NULL,
    module_version     TEXT NOT NULL,
    pipeline_version   TEXT NOT NULL,
    algorithm          TEXT NOT NULL,
    overall_status     INTEGER NOT NULL,
    completeness       TEXT NOT NULL DEFAULT '',
    analysis_source    TEXT NOT NULL DEFAULT '',
    worktree_digest    TEXT NOT NULL DEFAULT '',
    node_count         INTEGER NOT NULL,
    edge_count         INTEGER NOT NULL,
    extracted_at       TEXT NOT NULL,
    content_hash       TEXT NOT NULL,
    serialised         BLOB NOT NULL,
    PRIMARY KEY (module_path, module_version, pipeline_version, extracted_at, content_hash)
);

INSERT INTO callgraph_records_ledger (
    module_path, module_version, pipeline_version,
    algorithm, overall_status, node_count, edge_count,
    extracted_at, content_hash, serialised
)
SELECT
    module_path, module_version, pipeline_version,
    algorithm, overall_status, node_count, edge_count,
    extracted_at, content_hash, serialised
FROM callgraph_records;

CREATE TABLE callgraph_edges_ledger (
    record_content_hash TEXT    NOT NULL,
    from_module         TEXT    NOT NULL,
    from_version        TEXT    NOT NULL,
    pipeline_version    TEXT    NOT NULL,
    from_id             TEXT    NOT NULL,
    to_id               TEXT    NOT NULL,
    confidence          TEXT    NOT NULL,
    call_site_file      TEXT    NOT NULL DEFAULT '',
    call_site_line      INTEGER NOT NULL DEFAULT 0,
    -- reflect_dispatch marks an edge whose callee is in package reflect. It is
    -- not a count of reflective dispatches: nearly all of what it marks bounds
    -- perfectly, so summing it overstates that population by two orders of
    -- magnitude.
    reflect_dispatch    INTEGER NOT NULL DEFAULT 0,
    is_test             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (record_content_hash, from_id, to_id, call_site_file, call_site_line)
);

INSERT INTO callgraph_edges_ledger (
    record_content_hash,
    from_module, from_version, pipeline_version,
    from_id, to_id, confidence, call_site_file, call_site_line,
    reflect_dispatch, is_test
)
SELECT
    r.content_hash,
    e.from_module, e.from_version, e.pipeline_version,
    e.from_id, e.to_id, e.confidence, e.call_site_file, e.call_site_line,
    e.reflect_dispatch, e.is_test
FROM callgraph_edges e
JOIN callgraph_records r
  ON r.module_path      = e.from_module
 AND r.module_version   = e.from_version
 AND r.pipeline_version = e.pipeline_version;

DROP TABLE callgraph_edges;
DROP TABLE callgraph_records;
ALTER TABLE callgraph_records_ledger RENAME TO callgraph_records;
ALTER TABLE callgraph_edges_ledger   RENAME TO callgraph_edges;

CREATE INDEX IF NOT EXISTS callgraph_edges_to_idx   ON callgraph_edges(to_id, pipeline_version);
CREATE INDEX IF NOT EXISTS callgraph_edges_from_idx ON callgraph_edges(from_id, pipeline_version);
CREATE INDEX IF NOT EXISTS callgraph_records_generation_idx
    ON callgraph_records(module_path, module_version, pipeline_version, extracted_at)`},
		// Migration v9: back-fill the completeness column migration 8 left empty.
		//
		// Migration 8 added three columns and back-filled all three with ''. That is
		// correct for analysis_source and worktree_digest — those facts were never
		// recorded, and '' is the honest "not recorded" value the decoded record also
		// carries. It is WRONG for completeness, and the difference is the whole
		// point: completeness has been inside the serialised record since schema v8,
		// so a row whose column says '' while its own blob says BUILT_WITH_BODIES is a
		// denormalised copy that contradicts what it copies.
		//
		// Measured on the maintainer's store when this was found: 234 rows carried an
		// empty column while their records stated 189 BUILT_WITH_BODIES, 41
		// METADATA_ONLY, 3 FAILED and 1 TYPE_ONLY. Nothing read the column into a
		// wrong answer — composition reads the decoded record, not the column — but a
		// column that has to be distrusted is worse than no column, because the next
		// reader will not know to distrust it.
		//
		// SQLite cannot do this: the value is inside a zstd-compressed blob. This is
		// the caller that brings back sqlitestore.Migration.Fn, which was previously
		// removed for having none — reintroduced together with its use, in one change,
		// which is the condition its own doc comment sets.
		{Module: "callgraph", Version: 9, Fn: backfillCompleteness},
		// Migration v10: retire the working-tree records stranded at the synthetic
		// "v0.0.0" coordinate.
		//
		// `kanonarion local` used to store a working tree at <path>@v0.0.0. That
		// version was retired because it states something untrue — v0.0.0 names a
		// published release, and nothing published the tree — and local ingests now
		// write at coordinate.LocalVersion instead.
		//
		// Retiring the label left the old rows behind, and that is a defect rather
		// than untidiness. Before the change, each `local` run OVERWROTE the v0.0.0
		// row, so it tracked the tree. Now nothing writes that coordinate ever again:
		// the row is frozen at whatever the tree looked like on the last run before
		// the upgrade, it can never be superseded, and an unscoped caller/callee query
		// spans every stored coordinate — so it answers alongside the live @local
		// record forever. Measured on the maintainer's store: every symbol in the
		// project reported TWICE, and the stale half named a test that had since been
		// deleted. Any user who had ever run `kanonarion local` inherits this on
		// upgrade.
		//
		// WHY THIS PURGE, WHEN MIGRATION 8 ARGUES AGAINST PURGING. Migration 8's
		// argument is about ANALYSER SHAPE CHANGES: a superseded generation of the
		// same question, which the SchemaVersion read gate already keeps out of every
		// answer while leaving the evidence in place. These rows are a different
		// thing. They are not a weaker answer to the same question — they are a
		// correct measurement filed under a name that misdescribes it, at a coordinate
		// no producer will ever write again, actively serving stale answers with no
		// read gate that can recognise them. And they are regenerable in one command:
		// `kanonarion local` reproduces the measurement at the coordinate that is true
		// of it.
		//
		// THE DISCRIMINATOR IS NARROW, BECAUSE v0.0.0 IS LEGAL SEMVER. A genuinely
		// fetched module at v0.0.0 must not be touched. The test is: version is
		// exactly "v0.0.0", AND the record names no artefact, AND it names no analysis
		// source. A fetched record always names the artefact it read — the store now
		// refuses one that does not — and a working-tree record written since the
		// change names its source and lives at @local. Measured before writing this:
		// of 240 rows, exactly 3 satisfy it, and they are exactly the three local
		// ingests. The artefact identity lives inside the compressed blob, which is
		// why this needs a Go step.
		{Module: "callgraph", Version: 10, Fn: retireSyntheticLocalRecords},
		// Migration v11: add the failure_cause column.
		//
		// The cause axis says whether a failed extraction is a statement about the
		// module or about the run that tried to analyse it, and the cache gate reads
		// it — see domain.RecordIsCacheable. It lives inside the serialised record
		// like every other fact; this column is the denormalised copy, on the same
		// terms completeness and analysis_source are, so the population can be
		// counted without decompressing a blob per row.
		//
		// NO BACK-FILL AND NO PURGE, and the two have different reasons.
		//
		// No back-fill because '' is the true value. No record written before this
		// migration states a cause — the axis did not exist — and the decoded record
		// carries exactly the same empty value. This is the opposite of migration 9's
		// situation, where the column contradicted a fact the blob already held.
		// Inventing a cause here would be exactly the collapse the axis exists to
		// prevent: an unattributed failure asserted to be the module's fault.
		//
		// No purge because the record shape did not move. The field is omitzero in
		// the canonical encoding, so a record that states no cause marshals to the
		// bytes it always did and verifies against the content hash it was written
		// with. CallGraphSchemaVersion is unchanged and so is PipelineVersion, so the
		// read gate lets every existing generation through and they keep answering.
		//
		// What DOES change for the existing rows is cache eligibility, and only for
		// the failures among them: a record that failed and states no cause is
		// re-attempted once, because "no cause recorded" is not evidence the module
		// was at fault. Measured read-only on the maintainer's store before writing
		// this: of 264 rows, 46 are failures (5 at FAILED completeness, 41 at
		// METADATA_ONLY) and 218 carry a graph and are untouched by the rule.
		{Module: "callgraph", Version: 11, SQL: `
ALTER TABLE callgraph_records ADD COLUMN failure_cause TEXT NOT NULL DEFAULT ''`},
		// Migration v12: edges gain a kind, so a function value taken can be told
		// from a function called. Existing rows back-fill '' — the zero value,
		// which reads as a call, and which is the truth about every edge written
		// before reference extraction existed: nothing recorded a reference, so
		// nothing stored is one.
		//
		// No purge, and no schema-version bump above it. The kind is omitted from
		// the sealed shape when empty, so every stored record still re-marshals to
		// the bytes it was sealed over; and the one thing an old record would
		// otherwise say falsely — that an empty callers answer is a measured
		// absence — is closed by CallGraphRecord.ReferenceScope, which reads
		// "not measured" on every record written before it and qualifies what the
		// record states rather than deleting the evidence.
		{Module: "callgraph", Version: 12, SQL: `
ALTER TABLE callgraph_edges ADD COLUMN kind TEXT NOT NULL DEFAULT ''`},
		// Migration v13: add the analysis_root column, so a query can be answered
		// from the working tree the caller is standing in rather than from whichever
		// tree was analysed last.
		//
		// It lives inside the serialised record like every other fact; this column is
		// the denormalised copy, on the same terms completeness, analysis_source and
		// worktree_digest are, so the fast path that already decides the served
		// generation from columns can add one predicate rather than decode a blob per
		// generation.
		//
		// NO BACK-FILL. '' is the true value for every existing row: no record
		// written before this states where its tree was, and the decoded record
		// carries exactly the same empty value. Inventing a root — the store's own
		// directory, the module path, anything — would answer "which tree did this
		// come from" with a guess, in the one table whose whole job is to keep two
		// checkouts apart.
		//
		// NO PURGE. The record shape did not move: the field is omitted from the
		// canonical encoding when empty, so every stored record marshals to the bytes
		// it was sealed over and verifies against the hash it was written with. What
		// an unlocated generation cannot do is match a caller's tree, and it is not
		// silently dropped for that — the read falls back to it and says so.
		{Module: "callgraph", Version: 13, SQL: `
ALTER TABLE callgraph_records ADD COLUMN analysis_root TEXT NOT NULL DEFAULT ''`},
		// Migration v14: add the worktree_scan_digest column, so a run can ask
		// whether the tree in front of it is the tree a stored generation was
		// computed from, and a read can tell two generations of ONE tree state from
		// two observations of a changing one.
		//
		// It lives inside the serialised record like every other fact; this column
		// is the denormalised copy, on the same terms analysis_root is, so a
		// generation can be ruled in or out from columns rather than by decoding a
		// blob and reconstructing its entire edge set.
		//
		// NO BACK-FILL. '' is the true value for every existing row: no record
		// written before this stated the tree it was handed, and the decoded record
		// carries exactly the same empty value. There is nothing to derive it from
		// — the tree that produced a record two months ago is not on this disk in
		// that state — and an invented value would make a run reuse a graph of a
		// tree it never saw.
		//
		// NO PURGE. The record shape did not move: the field is omitted from the
		// canonical encoding when empty, so every stored record marshals to the
		// bytes it was sealed over and verifies against the hash it was written
		// with. An empty digest matches nothing, so every existing generation
		// behaves exactly as it did — it is re-derived rather than reused, and it
		// composes by sequence position rather than by ladder.
		{Module: "callgraph", Version: 14, SQL: `
ALTER TABLE callgraph_records ADD COLUMN worktree_scan_digest TEXT NOT NULL DEFAULT ''`},
		// Migration v15: add the analyser column, so a record names the
		// golang.org/x/tools that parsed it and not only the toolchain that
		// compiled it.
		//
		// The library decides what the graph CONTAINS. One that predates a language
		// construct degrades extraction two ways: loudly, where type-checking fails
		// and the record says LoadFailed, and silently, where SSA builds anyway and
		// omits the construct, so CHA under-reports and a `callers` answer comes
		// back short with nothing said. Nothing on the record could tell those two
		// graphs apart, and bumping x/tools is a go.mod change — pipeline_version
		// does not move for it — so a graph built by a library that understood the
		// code and one built by a library that did not were peers on the ladder.
		//
		// ONE COLUMN, CARRYING THE PROVENANCE WITH THE VERSION. See
		// domain.AnalyserIdentity.Column: splitting them would let a query, an index
		// or an export read the number without the strength behind it, and this is
		// the one axis where that is the whole defect.
		//
		// NO PIPELINE BUMP AND NO PURGE, because the RECORD SHAPE DOES NOT MOVE.
		// The fact is metadata about the producer rather than a claim about the
		// module, so it lives outside the seal: the canonical encoding is untouched,
		// every stored record marshals to the bytes it was sealed over, and every
		// content_hash in the table is left exactly as written. A bump would have
		// stranded every stored generation and its edge rows to state a fact about
		// which binary wrote them.
		//
		// A BACK-FILL THAT SAYS IT IS ONE. This is walk migration 9's shape with
		// walk 9's provenance removed, and the difference is the point. Walk 9 read
		// a value that was already inside each record and merely unprojected. Here
		// there is no such source: no record ever captured the analyser version, so
		// the back-fill INFERS it from extracted_at against the pin history of this
		// repository's own go.mod. Every back-filled row is therefore written as
		// `inferred:`, which no rendering of this type shows the way it shows
		// `observed:` — an inferred value that reads as observed is worse than an
		// absent one on a field whose whole job is to say what the graph could see.
		//
		// NO INDEX, unlike walk 9. Walk 9 indexed because its reads FILTER on the
		// toolchain; nothing filters on this. The generations of one coordinate are
		// already found by the primary key, and the only read is over that handful.
		// An index nothing queries is a write cost and a second place to be wrong.
		{Module: "callgraph", Version: 15, SQL: `
ALTER TABLE callgraph_records ADD COLUMN analyser TEXT NOT NULL DEFAULT ''`,
			Fn: backfillAnalyser},
		// Migration v16: add the foreign_modules_built column, so an edge query can
		// qualify its answer without decoding the record.
		//
		// A record holds another module's code built with real bodies whenever the
		// analysed module's path nests one — target selection for the syntax load is
		// by path prefix, deliberately wider than membership, so the nested module's
		// dispatch is resolved rather than lost. The record now NAMES those modules
		// and the version resolution gave each. What that leaves is a read problem:
		// `callers` is answered out of callgraph_edges alone, and deciding whether an
		// answer's rows are one of those modules' nodes meant composing the record
		// they came from. Measured against one store with three binaries differing
		// only in that read: a one-row `callers` answer over a 16,005-node,
		// 213,828-edge working-tree record cost 1,574 ms unqualified, 2,078 ms
		// qualified from a composed record, and 1,582 ms qualified from this column —
		// for a set that is empty on almost every record in the store.
		//
		// THIS TABLE ALREADY DENORMALISES EXACTLY THIS CLASS OF FIELD. completeness,
		// node_count and edge_count are each a column AND a field inside the sealed
		// blob, for this reason and no other: a read that qualifies an answer must not
		// have to decompress one. This axis does the same job, so it takes the same
		// shape.
		//
		// THE BLOB REMAINS AUTHORITATIVE. The column is a derived copy, written in the
		// same transaction as the blob it copies so the two cannot diverge, and
		// nothing reads it to decide what a record IS — composition reads the decoded
		// record, as it always has.
		//
		// BACK-FILLED FROM THE BLOB, which is what a migration is for: one decode per
		// row, offline, once. Measured population at the time of writing: 476
		// coordinates, 836 generations. A row whose record predates the field
		// back-fills to the empty string, and that is the truth about it rather than a
		// default — the analysis named no foreign module, so the set of modules it can
		// name is empty. "Predates the field" stays readable where it belongs, on the
		// record's own SchemaVersion.
		//
		// NO PIPELINE BUMP AND NO PURGE, because THE SEAL DOES NOT MOVE. The canonical
		// encoding omits foreign_modules_built when empty, so every stored record
		// marshals to the bytes it was sealed over and every content_hash in the table
		// is left exactly as written; this column is derived from bytes the store
		// already holds. No stored record is made to say anything false: they were
		// silent about holding another module's built code, and silence is what is
		// being replaced.
		//
		// NO INDEX. Nothing filters on it. The column is read for rows already found by
		// the coordinate's own primary-key prefix, over the handful of generations it
		// holds, and an index nothing queries is a write cost and a second place to be
		// wrong — the same reasoning migration 15 records for the analyser column.
		{Module: "callgraph", Version: 16, SQL: `
ALTER TABLE callgraph_records ADD COLUMN foreign_modules_built TEXT NOT NULL DEFAULT ''`,
			Fn: backfillForeignModulesBuilt},
		// Migration v17: the build frame a record was extracted under, so a read
		// selects its own frame from columns. NO BACK-FILL: every existing row is at
		// a pipeline before the frame existed, never served at the current one, and
		// '' is "unrecorded", never the host.
		{Module: "callgraph", Version: 17, SQL: `
ALTER TABLE callgraph_records ADD COLUMN goos TEXT NOT NULL DEFAULT '';
ALTER TABLE callgraph_records ADD COLUMN goarch TEXT NOT NULL DEFAULT '';
ALTER TABLE callgraph_records ADD COLUMN goarm TEXT NOT NULL DEFAULT '';
ALTER TABLE callgraph_records ADD COLUMN tinygo_target TEXT NOT NULL DEFAULT '';
ALTER TABLE callgraph_records ADD COLUMN tinygo_version TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS callgraph_records_frame_idx
    ON callgraph_records (module_path, module_version, pipeline_version, goos, goarch, goarm, tinygo_target)`},
		// Migration v18: the constant name a reflect MethodByName call passes, the
		// column copy of CallEdge.LookupName. NO BACK-FILL: every existing row is
		// at a pipeline before the field existed and is never served at 0.14.0.
		{Module: "callgraph", Version: 18, SQL: `
ALTER TABLE callgraph_edges ADD COLUMN lookup_name TEXT NOT NULL DEFAULT ''`},
		// Migration v19: the row copy of each node's dependency dispatch fact, so
		// an edge answer is qualified without decoding the record. NO BACK-FILL:
		// every existing record is at a pipeline before the fact existed and is
		// never served at 0.16.0.
		{Module: "callgraph", Version: 19, SQL: `
CREATE TABLE IF NOT EXISTS callgraph_dependency_dispatch (
    record_content_hash TEXT NOT NULL,
    module_path         TEXT NOT NULL,
    module_version      TEXT NOT NULL,
    pipeline_version    TEXT NOT NULL,
    node_id             TEXT NOT NULL,
    detail              TEXT NOT NULL,
    PRIMARY KEY (record_content_hash, node_id)
);
CREATE INDEX IF NOT EXISTS callgraph_dependency_dispatch_node_idx
    ON callgraph_dependency_dispatch (node_id, pipeline_version)`},
	}
}

// analyserPin is one golang.org/x/tools version this repository's go.mod pinned,
// and the date that pin took effect.
type analyserPin struct {
	// from is the UTC date the pin landed, in "2006-01-02" form.
	from string
	// version is the x/tools version that pin selected.
	version domain2.AnalyserVersion
}

// analyserPinHistory is every x/tools version this repository has pinned,
// oldest first, read from the commits that changed the line in go.mod:
//
//	3caa505  2026-07-05  v0.47.0   (the line first appears)
//	8d5dc4f  2026-08-15  v0.49.0   (the only change since)
//
// It is the ONLY evidence a pre-column row can be attributed from, and it is
// weak evidence on purpose: it says which library a binary built from this
// repository at that date would have linked, not which one the binary that
// actually wrote the row did. A row written by a local build of an older
// checkout is attributed wrongly by it. That is why nothing derived from this
// list is ever written as observed, and why the read surface says "inferred"
// in as many words.
//
// A row extracted BEFORE the first entry predates the pin entirely; it is left
// at the empty value, because there is no version to infer.
var analyserPinHistory = []analyserPin{
	{from: "2026-07-05", version: "v0.47.0"},
	{from: "2026-08-15", version: "v0.49.0"},
}

// analyserAtExtraction returns the x/tools version this repository pinned when
// a record was extracted, and whether the pin history covers that date at all.
func analyserAtExtraction(extractedAt time.Time) (domain2.AnalyserVersion, bool) {
	day := extractedAt.UTC().Format(time.DateOnly)
	found := false
	var version domain2.AnalyserVersion
	for _, pin := range analyserPinHistory {
		if day < pin.from {
			break
		}
		version, found = pin.version, true
	}
	return version, found
}

// backfillAnalyser fills migration 15's column for every row that states
// nothing, by inferring the analyser version from the row's extraction date.
//
// It reads a COLUMN, not a blob, and that is the whole difference from the
// migration it is modelled on. Walk 9 decompressed each record to project a
// value the record already held; there is nothing to decompress here, because no
// record ever recorded this. Every value it writes is a reconstruction and every
// value it writes says so.
//
// Rows are drained fully before any UPDATE is issued. The store runs on a single
// connection, so writing while the SELECT's result set is still open deadlocks.
//
// A row whose extracted_at cannot be parsed, or whose date predates the pin
// history, is LEFT AT THE EMPTY VALUE rather than failing the migration — walk
// 9's rule, for walk 9's reason. A store that refuses to open because one
// historical timestamp is unreadable is a worse outcome than a row that honestly
// states no analyser, and "not recorded" is exactly what such a row is.
//
// content_hash is never touched. The column is outside the seal, so a row's
// integrity check is the same computation after this migration as before it.
func backfillAnalyser(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT rowid, extracted_at FROM callgraph_records WHERE analyser = ''`)
	if err != nil {
		return fmt.Errorf("selecting rows to attribute to an analyser: %w", err)
	}
	type pending struct {
		rowID       int64
		extractedAt string
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if serr := rows.Scan(&p.rowID, &p.extractedAt); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return fmt.Errorf("scanning row to attribute to an analyser: %w", serr)
		}
		todo = append(todo, p)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return fmt.Errorf("iterating rows to attribute to an analyser: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return fmt.Errorf("closing analyser back-fill rows: %w", cerr)
	}

	for _, p := range todo {
		at, perr := time.Parse(time.RFC3339, p.extractedAt)
		if perr != nil {
			continue
		}
		version, covered := analyserAtExtraction(at)
		if !covered {
			continue
		}
		identity := domain2.InferredAnalyser(version)
		if _, uerr := tx.Exec(`UPDATE callgraph_records SET analyser = ? WHERE rowid = ?`,
			identity.Column(), p.rowID); uerr != nil {
			return fmt.Errorf("attributing record %d to an analyser: %w", p.rowID, uerr)
		}
	}
	return nil
}

// retireSyntheticLocalRecords deletes the working-tree records stranded at the
// synthetic "v0.0.0" coordinate, and the edge rows belonging to them.
//
// Rows are drained fully before any DELETE is issued: the store runs on a single
// connection, so writing while the SELECT's result set is still open deadlocks.
//
// A row that cannot be decoded is an error rather than a skip. Guessing whether
// an unreadable row is one of these is exactly the judgement this migration must
// not make on its own.
func retireSyntheticLocalRecords(tx *sql.Tx) error {
	rows, err := tx.Query(
		`SELECT content_hash, serialised FROM callgraph_records WHERE module_version = ?`,
		syntheticLocalVersion)
	if err != nil {
		return fmt.Errorf("selecting synthetic-local records: %w", err)
	}
	type candidate struct {
		hash string
		blob []byte
	}
	var found []candidate
	for rows.Next() {
		var c candidate
		if serr := rows.Scan(&c.hash, &c.blob); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return fmt.Errorf("scanning synthetic-local record: %w", serr)
		}
		found = append(found, c)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return fmt.Errorf("iterating synthetic-local records: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return fmt.Errorf("closing synthetic-local rows: %w", cerr)
	}

	var h domain2.CallGraphRecordHasher
	for _, c := range found {
		raw, derr := blobcodec.Decode(c.blob)
		if derr != nil {
			return fmt.Errorf("decompressing record %s: %w", c.hash, derr)
		}
		rec, uerr := h.Unmarshal(raw)
		if uerr != nil {
			return fmt.Errorf("unmarshalling record %s: %w", c.hash, uerr)
		}
		if rec.ArtefactIdentity != "" || rec.AnalysisSource != domain2.AnalysisSourceUnrecorded {
			// A genuinely fetched module that happens to sit at v0.0.0, or a record
			// written since the source field existed. Not ours to remove.
			continue
		}
		if _, eerr := tx.Exec(`DELETE FROM callgraph_edges WHERE record_content_hash = ?`, c.hash); eerr != nil {
			return fmt.Errorf("deleting edges for stranded record %s: %w", c.hash, eerr)
		}
		if _, rerr := tx.Exec(`DELETE FROM callgraph_records WHERE content_hash = ?`, c.hash); rerr != nil {
			return fmt.Errorf("deleting stranded record %s: %w", c.hash, rerr)
		}
	}
	return nil
}

// backfillCompleteness populates callgraph_records.completeness from each row's
// own serialised record.
//
// Rows are drained fully before any UPDATE is issued. The store runs on a single
// connection, so writing while the SELECT's result set is still open deadlocks.
//
// A row that cannot be decoded is an error rather than a skip. The migration runs
// inside the caller's transaction, so failing rolls back the schema change it
// accompanies — leaving a store whose column disagrees with its rows for the
// second time is the outcome worth refusing.
func backfillCompleteness(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT rowid, serialised FROM callgraph_records WHERE completeness = ''`)
	if err != nil {
		return fmt.Errorf("selecting rows to back-fill: %w", err)
	}
	type pending struct {
		rowID int64
		blob  []byte
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if serr := rows.Scan(&p.rowID, &p.blob); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return fmt.Errorf("scanning row to back-fill: %w", serr)
		}
		todo = append(todo, p)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return fmt.Errorf("iterating rows to back-fill: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return fmt.Errorf("closing back-fill rows: %w", cerr)
	}

	var h domain2.CallGraphRecordHasher
	for _, p := range todo {
		raw, derr := blobcodec.Decode(p.blob)
		if derr != nil {
			return fmt.Errorf("decompressing record %d: %w", p.rowID, derr)
		}
		rec, uerr := h.Unmarshal(raw)
		if uerr != nil {
			return fmt.Errorf("unmarshalling record %d: %w", p.rowID, uerr)
		}
		if rec.Completeness == domain2.CompletenessUnknown {
			// The record genuinely records no level — written before the field, or by
			// a path that makes no fidelity claim. '' is already correct for it.
			continue
		}
		if _, uerr := tx.Exec(`UPDATE callgraph_records SET completeness = ? WHERE rowid = ?`,
			string(rec.Completeness), p.rowID); uerr != nil {
			return fmt.Errorf("back-filling completeness for record %d: %w", p.rowID, uerr)
		}
	}
	return nil
}

// backfillForeignModulesBuilt copies each record's foreign-module set out of its
// own sealed blob into the column migration 16 added.
//
// Every row is visited, not only the ones that turn out to hold something. The
// column's empty value has exactly one meaning — the empty set — and it only has
// that meaning because this pass decided it from the record rather than leaving
// the DEFAULT in place unexamined. A row skipped here would carry a value nothing
// measured, which is the state migration 9 exists because of.
//
// Rows are drained fully before any UPDATE is issued: the store runs on a single
// connection, so writing while the SELECT's result set is still open deadlocks.
//
// A row that cannot be decoded is an error rather than a skip, on the same terms
// as migration 10: guessing what an unreadable row holds is exactly the judgement
// a migration must not make on its own.
func backfillForeignModulesBuilt(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT rowid, serialised FROM callgraph_records`)
	if err != nil {
		return fmt.Errorf("selecting rows to back-fill foreign modules: %w", err)
	}
	type pending struct {
		rowID int64
		blob  []byte
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if serr := rows.Scan(&p.rowID, &p.blob); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return fmt.Errorf("scanning row to back-fill foreign modules: %w", serr)
		}
		todo = append(todo, p)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return fmt.Errorf("iterating rows to back-fill foreign modules: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return fmt.Errorf("closing foreign module back-fill rows: %w", cerr)
	}

	var h domain2.CallGraphRecordHasher
	for _, p := range todo {
		raw, derr := blobcodec.Decode(p.blob)
		if derr != nil {
			return fmt.Errorf("decompressing record %d: %w", p.rowID, derr)
		}
		rec, uerr := h.Unmarshal(raw)
		if uerr != nil {
			return fmt.Errorf("unmarshalling record %d: %w", p.rowID, uerr)
		}
		column := domain2.ForeignModulesColumn(rec.ForeignModulesBuilt)
		if column == "" {
			// The DEFAULT is already this value, and it is now a measured one: this
			// record names no foreign module, so its set is empty.
			continue
		}
		if _, uerr := tx.Exec(`UPDATE callgraph_records SET foreign_modules_built = ? WHERE rowid = ?`,
			column, p.rowID); uerr != nil {
			return fmt.Errorf("back-filling foreign modules for record %d: %w", p.rowID, uerr)
		}
	}
	return nil
}

// Open opens (or creates) the SQLite database at dsn and runs migrations.
// Use ":memory:" for tests.
func Open(dsn string) (*Store, error) {
	db, err := sqlitestore.Open(dsn, Migrations(), sqlitestore.IntentCreate)
	if err != nil {
		return nil, fmt.Errorf("opening callgraph store: %w", err)
	}
	return New(db), nil
}

// InternalDB returns the underlying sqlite.DB for testing purposes.
func (s *Store) InternalDB() sqlitestore.DB {
	return s.db
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("closing callgraph store: %w", err)
	}
	return nil
}

// PutCallGraphRecord appends an extraction to the ledger, together with the edge
// rows belonging to it.
//
// It never updates. The record key carries the time of measurement and the
// record's own content hash, so two distinct extractions are always two rows;
// the edge rows carry the parent record's content hash, so each generation's
// edges are its own. The only collision left is the same record written twice,
// which the conflict clauses make a no-op because it is one measurement rather
// than two — and it must not be an error, or a retried write would fail a run
// that had already succeeded.
//
// The edge rows are appended, never deleted. Deleting the previous generation's
// edges is what an overwriting store had to do; here it would strand the earlier
// record with no graph to reconstruct — and since the content hash is verified
// over the reconstructed record, that earlier record would then fail its own
// integrity check. That is the orphaning this conversion exists to prevent.
//
// The serialised blob stores the full record minus the Edges slice; edges are
// stored separately in callgraph_edges so that GetCallGraphRecord can
// reconstruct the record without a second full parse of a large blob.
func (s *Store) PutCallGraphRecord(ctx context.Context, r domain2.CallGraphRecord) error {
	if err := refuseUnidentifiedRecord(r); err != nil {
		return err
	}
	var h domain2.CallGraphRecordHasher
	if err := h.VerifyContentHash(r); err != nil {
		return fmt.Errorf("verifying content hash before put: %w", err)
	}

	// Store the record without the Edges slice to avoid duplicating data that
	// lives in callgraph_edges. The hash was computed over the full record, so
	// GetCallGraphRecord must reconstruct edges from the table before verifying.
	rBlob := r
	rBlob.Edges = nil
	raw, err := h.Marshal(rBlob)
	if err != nil {
		return fmt.Errorf("marshalling callgraph record: %w", err)
	}
	blob := blobcodec.Encode(raw)

	// Retried when another writer holds the single-writer lock: the condition is
	// transient and what this carries is expensive to redo. See RetryOnBusy.
	attempt := 0
	if err := sqlitestore.RetryOnBusy(ctx, "callgraph record for "+r.Coordinate.String(), func(ctx context.Context) error {
		attempt++
		s.reportWriteBegins(r, attempt)
		tx, err := s.db.DB().BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("beginning transaction: %w", err)
		}
		defer func() {
			_ = tx.Rollback() //nolint:errcheck
		}()

		const qRecord = `
INSERT INTO callgraph_records (
    module_path, module_version, pipeline_version,
    algorithm, overall_status, completeness, analysis_source, worktree_digest,
    analysis_root, worktree_scan_digest,
    failure_cause, analyser, foreign_modules_built,
    goos, goarch, goarm, tinygo_target, tinygo_version,
    node_count, edge_count,
    extracted_at, content_hash, serialised
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (module_path, module_version, pipeline_version, extracted_at, content_hash)
DO NOTHING`

		// The analyser is written as the record states it and is never invented here.
		// A record produced by something that could not read its own build info states
		// none, and the honest column for it is the empty one: the back-fill's
		// inference is for rows written before the axis existed, not for rows written
		// now by a binary that declined to say.
		_, err = tx.ExecContext(ctx, qRecord,
			r.Coordinate.Path(), r.Coordinate.Version(), r.PipelineVersion,
			string(r.Algorithm), int(r.OverallStatus),
			string(r.Completeness), string(r.AnalysisSource), r.WorktreeDigest,
			r.AnalysisRoot, r.WorktreeScanDigest,
			string(r.FailureCause), r.Analyser.Column(),
			// Written in the same statement as the blob it copies, so the derived column
			// and the sealed record cannot diverge on any row this leg writes.
			domain2.ForeignModulesColumn(r.ForeignModulesBuilt),
			r.Frame.GOOS, r.Frame.GOARCH, r.Frame.GOARM, r.Frame.TinyGoTarget, r.Frame.TinyGoVersion,
			r.NodeCount, r.EdgeCount,
			recordstamp.Format(r.ExtractedAt),
			r.ContentHash, blob,
		)
		if err != nil {
			return fmt.Errorf("inserting callgraph record: %w", err)
		}

		if err := s.insertEdges(ctx, tx, r); err != nil {
			return err
		}

		if err := insertDependencyDispatch(ctx, tx, r); err != nil {
			return err
		}

		s.reportWrite(r.Coordinate, fmt.Sprintf("committing the graph to the store (%d edges)", len(r.Edges)))
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("committing callgraph record: %w", err)
		}
		return nil
	}); err != nil {
		return err //nolint:wrapcheck // RetryOnBusy already names the write and wraps the driver's error; wrapping again would say it twice
	}
	return nil
}

// reportWriteBegins reports that an attempt at writing r begins. A retried
// attempt writes every edge again, so it reports from zero and says it is a
// retry rather than repeating the first attempt's line.
func (s *Store) reportWriteBegins(r domain2.CallGraphRecord, attempt int) {
	if attempt == 1 {
		s.reportWrite(r.Coordinate, fmt.Sprintf("writing the graph to the store (%d edges)", len(r.Edges)))
		return
	}
	s.reportWrite(r.Coordinate, fmt.Sprintf(
		"writing the graph to the store again after waiting for the store lock, attempt %d (%d edges)", attempt, len(r.Edges)))
}

// insertEdges writes r's edge rows in tx, reporting every progressEvery edges.
func (s *Store) insertEdges(ctx context.Context, tx *sql.Tx, r domain2.CallGraphRecord) error {
	const qEdge = `
INSERT OR IGNORE INTO callgraph_edges (
    record_content_hash,
    from_module, from_version, pipeline_version,
    from_id, to_id, confidence,
    call_site_file, call_site_line, reflect_dispatch, is_test, kind, lookup_name
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	stmtEdge, err := tx.PrepareContext(ctx, qEdge)
	if err != nil {
		return fmt.Errorf("preparing callgraph edge statement: %w", err)
	}
	defer func() { _ = stmtEdge.Close() }()

	// An edge is test-scope when either end is: a production function calling a
	// test fake, and a test calling production code, are both part of the test
	// surface a query may want to set aside. The role is denormalised onto the
	// edge because the edge queries are answered from this table alone — they
	// never load the record the node roles live in.
	testNode := make(map[string]bool, len(r.Nodes))
	for _, n := range r.Nodes {
		if n.IsTest {
			testNode[n.ID] = true
		}
	}

	for i, e := range r.Edges {
		if _, err := stmtEdge.ExecContext(ctx,
			r.ContentHash,
			r.Coordinate.Path(), r.Coordinate.Version(), r.PipelineVersion,
			e.FromID, e.ToID, string(e.Confidence),
			e.CallSite.File, e.CallSite.Line, e.ReflectDispatch,
			testNode[e.FromID] || testNode[e.ToID],
			string(e.Kind), e.LookupName,
		); err != nil {
			return fmt.Errorf("inserting callgraph edge %s→%s: %w", e.FromID, e.ToID, err)
		}
		if written := i + 1; written%s.progressEvery == 0 {
			s.reportWrite(r.Coordinate, fmt.Sprintf("written %d of %d edges to the store", written, len(r.Edges)))
		}
	}
	return nil
}

// insertDependencyDispatch writes the row copy of every node's dependency
// dispatch fact, in the transaction that writes the blob it copies.
func insertDependencyDispatch(ctx context.Context, tx *sql.Tx, r domain2.CallGraphRecord) error {
	const q = `
INSERT OR IGNORE INTO callgraph_dependency_dispatch (
    record_content_hash, module_path, module_version, pipeline_version, node_id, detail
) VALUES (?, ?, ?, ?, ?, ?)`
	var stmt *sql.Stmt
	for _, n := range r.Nodes {
		if n.DependencyDispatch.IsZero() {
			continue
		}
		if stmt == nil {
			var err error
			if stmt, err = tx.PrepareContext(ctx, q); err != nil {
				return fmt.Errorf("preparing dependency dispatch statement: %w", err)
			}
			defer func() { _ = stmt.Close() }()
		}
		if _, err := stmt.ExecContext(ctx, r.ContentHash, r.Coordinate.Path(), r.Coordinate.Version(),
			r.PipelineVersion, n.ID, n.DependencyDispatch.Describe()); err != nil {
			return fmt.Errorf("inserting dependency dispatch of %s: %w", n.ID, err)
		}
	}
	return nil
}

// refuseUnidentifiedRecord refuses a record that names no coordinate, no
// artefact, or, for a worktree, no tree or root.
func refuseUnidentifiedRecord(r domain2.CallGraphRecord) error {
	// A record whose coordinate is the zero value would key a row on the empty
	// path at the empty version, which every later read treats as a genuine
	// measurement of a module that does not exist.
	if r.Coordinate.IsZero() {
		return coordinate.ErrZeroCoordinate
	}
	// A record produced by analysing a fetched artefact must name which artefact,
	// because composition reads the identity to decide which records describe the
	// same bytes: a zero identity does not merely record nothing, it groups
	// together every record that also recorded nothing.
	//
	// A worktree record is exempt, and that exemption is the point rather than a
	// loophole. Nothing was fetched, so there is no artefact identity to name —
	// inapplicable, not missing — and WorktreeDigest is what identifies it
	// instead. The refusal is therefore written against what the record says it
	// analysed, not against the field being empty.
	//
	// The read leg deliberately does NOT refuse either. Records written before the
	// field existed carry an empty identity legitimately, and refusing on read
	// would make every one of them unreadable. They are read, never rewritten, so
	// the write-leg refusal costs them nothing.
	if r.AnalysisSource != domain2.AnalysisSourceWorktree && r.ArtefactIdentity == "" {
		return fmt.Errorf("call graph record for %s names no artefact: %w", r.Coordinate, fetchdomain.ErrZeroIdentity)
	}
	if r.AnalysisSource == domain2.AnalysisSourceWorktree && r.WorktreeDigest == "" {
		return fmt.Errorf("worktree call graph record for %s identifies no tree: %w",
			r.Coordinate, ports.ErrUnidentifiedWorktree)
	}
	// And it must say WHERE that tree was, for the same reason and on the same
	// leg. The digest tells two trees apart; the root is what lets a reader
	// standing in one of them be answered from it. A record that states neither is
	// not merely less useful — it is served to a caller whose tree it may have
	// nothing to do with, silently, which is the defect the field exists to close.
	//
	// The read leg deliberately does NOT refuse. Records written before the field
	// existed carry an empty root legitimately; they are read, never rewritten, and
	// the routing read names them as unlocated rather than dropping them.
	if r.AnalysisSource == domain2.AnalysisSourceWorktree && r.AnalysisRoot == "" {
		return fmt.Errorf("worktree call graph record for %s states no analysis root: %w",
			r.Coordinate, ports.ErrUnlocatedWorktree)
	}
	return nil
}

// GetCallGraphRecord returns the composed call graph answer for the coordinate
// and pipeline version. Returns (zero, false, nil) when the ledger holds none.
//
// Composition serves the highest completeness, then the most recent. Recency
// alone never wins: a METADATA_ONLY record appended after a BUILT_WITH_BODIES
// one analysed less of the same module, so it is a weaker measurement rather
// than a newer answer. The analysis source is not on that ladder at all — see
// domain.Compose for the dimension rule and for the disagreements composition
// refuses to resolve by picking.
//
// A stored record whose bytes do not hash to their seal is ErrCallGraphIntegrity,
// and it stops the read rather than being skipped: dropping it would serve a
// composition computed over fewer records than the ledger holds and report it as
// the whole answer. A record whose bytes hash to their seal but which this build
// cannot reproduce is set aside, named through ReportSetAside, and composed
// around; when every generation is set aside the answer is
// *recordseal.NothingServable.
func (s *Store) GetCallGraphRecord(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) (domain2.CallGraphRecord, bool, error) {
	return s.composeFor(ctx, coord, pipelineVersion, domain2.ComposeRequest{})
}

// GetCallGraphRecordFrom answers the same question as GetCallGraphRecord but
// restricted to the dimension values the request names.
//
// It exists because the source and the toolchain are dimensions: a graph built
// from a published module zip and one built from a working tree describe
// different bytes, and two toolchains carry two stdlibs, so "which does the
// caller want" is a real question the coordinate cannot answer.
// GetCallGraphRecord applies a stated default (see domain.Compose); this is how
// a caller asks for the other one.
func (s *Store) GetCallGraphRecordFrom(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, req domain2.ComposeRequest) (domain2.CallGraphRecord, bool, error) {
	return s.composeFor(ctx, coord, pipelineVersion, req)
}

func (s *Store) composeFor(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, req domain2.ComposeRequest) (domain2.CallGraphRecord, bool, error) {
	// The invocation's frame applies wherever the request names none, so every
	// read through this store selects the same frame.
	if req.Frame.IsZero() {
		req.Frame = s.readFrame
	}
	// A working tree's generations are a SEQUENCE, so composition serves the last
	// one and needs none of the others — see domain.Compose. Loading N generations
	// to return the Nth is pure waste, and it is unbounded waste: `kanonarion
	// local` appends a generation on every run, forever, and each one costs a full
	// blob decode plus a reconstruction of its entire edge set. Measured before
	// this path existed, on a 115k-edge project: every additional generation added
	// ~0.45s to EVERY callers/callees/implementers query, permanently.
	//
	// Reading only the newest row makes that O(1) in the depth of the history. It
	// is exactly equivalent, not an approximation: the sequence rule's "last" is by
	// insertion order, which is what this query returns.
	if latest, ok, err := s.latestWorktreeGeneration(ctx, coord, pipelineVersion, req); ok || err != nil {
		return latest, ok, err
	}

	records, err := s.listRecordsFor(ctx, coord, pipelineVersion, req.Frame)
	if err != nil {
		return domain2.CallGraphRecord{}, false, err
	}
	records, err = fetchports.DropSuperseded(ctx, s.superseded, coord, records, func(r domain2.CallGraphRecord) string { return r.ArtefactIdentity })
	if err != nil {
		return domain2.CallGraphRecord{}, false, fmt.Errorf("reading call graph records of %s: %w", coord, err)
	}
	if len(records) == 0 {
		return domain2.CallGraphRecord{}, false, nil
	}
	// Where the reader is standing is composition's, not the store's: it selects
	// between the two questions a local coordinate holds answers to. It is
	// supplied here rather than by every caller because it is configuration of the
	// read — see PreferWorktree — and a caller that had to remember it is one that
	// gets a different answer from the fast path above.
	if root, ok := s.preferredRoot(coord); ok {
		req.CallerRoot = root
	}
	composed, err := domain2.Compose(records, req)
	if errors.Is(err, domain2.ErrNoRecordsToCompose) {
		// The ledger holds generations, but none from the source the caller asked
		// for. That is an absence of an answer to THIS question, not an error.
		return domain2.CallGraphRecord{}, false, nil
	}
	if err != nil {
		return domain2.CallGraphRecord{}, false, markConflict(err)
	}
	return composed, true, nil
}

// markConflict tags err as ports.ErrCallGraphConflict for callers that route on
// the sentinel, WITHOUT restating its text.
//
// Wrapping with "%w: %w" did both at once, and the sentence an operator read
// paid for it: the wrapper, the omission summary and the conflict itself each
// prefixed "conflicting call graph records", so a refused traversal said it
// three times in one line before naming the coordinate. The domain's own message
// opens with the phrase and names the coordinate, the pipeline, the field, the
// values and the remedy, so nothing is lost by the sentinel staying silent.
func markConflict(err error) error { return conflictError{err: err} }

// conflictError renders as the error it carries and unwraps to the sentinel
// beside it, so errors.Is(err, ports.ErrCallGraphConflict) holds on a message
// that never mentions it.
type conflictError struct{ err error }

func (c conflictError) Error() string   { return c.err.Error() }
func (c conflictError) Unwrap() []error { return []error{ports.ErrCallGraphConflict, c.err} }

// latestWorktreeGeneration answers a compose request from the newest row alone,
// when the coordinate's generations are a working-tree sequence.
//
// It reports ok=false when the fast path does not apply, and the caller falls
// back to composing the full history. It applies only when BOTH hold:
//
//   - the coordinate is local — nothing else stores a working tree; and
//   - no generation at that coordinate came from a module zip, OR the reader is
//     standing in a tree this ledger holds a generation of.
//
// The second condition is the one that is easy to miss, and it has two halves. A
// local coordinate can legitimately hold a zip-sourced record (a walk over a
// local-path replace target fetches and analyses one), and then the answer is
// decided by the source dimension and the completeness ladder rather than by the
// sequence — so the fast path stands aside. But a zip record of the PROJECT's own
// coordinate is a by-product of the project's extraction rather than a competing
// analysis, and standing aside for it meant a reader inside the checkout was
// permanently answered from a stale snapshot. Where the reader is standing is
// what tells the two apart; domain.Compose applies the same rule over whole
// records. Every condition is decided from COLUMNS, without decoding anything.
//
// A request that explicitly names the module-zip source also stands aside: it is
// asking the other question.
func (s *Store) latestWorktreeGeneration(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, req domain2.ComposeRequest) (domain2.CallGraphRecord, bool, error) {
	if !coord.IsLocal() || req.Source == domain2.AnalysisSourceModuleZip {
		return domain2.CallGraphRecord{}, false, nil
	}
	sources, err := s.sequenceSources(ctx, coord, pipelineVersion, req.Frame)
	if err != nil || len(sources) == 0 {
		return domain2.CallGraphRecord{}, false, err
	}
	for _, src := range sources {
		if domain2.AnalysisSource(src) != domain2.AnalysisSourceModuleZip {
			continue
		}
		standing, serr := s.callerTreeIsAnalysed(ctx, coord, pipelineVersion, req.Frame)
		if serr != nil {
			return domain2.CallGraphRecord{}, false, serr
		}
		if !standing {
			return domain2.CallGraphRecord{}, false, nil
		}
		break
	}

	row, found, qerr := s.latestGenerationRow(ctx, coord, pipelineVersion, req.Frame)
	if qerr != nil {
		return domain2.CallGraphRecord{}, false, qerr
	}
	if !found {
		return domain2.CallGraphRecord{}, false, nil
	}
	// The newest row decides which TREE STATE answers; within that state the
	// completeness ladder decides which measurement of it does. See
	// domain.LatestObservation, which is the same rule stated over whole records
	// for the composing read.
	row, qerr = s.bestGenerationOfTreeState(ctx, coord, pipelineVersion, row, req.Frame)
	if qerr != nil {
		return domain2.CallGraphRecord{}, false, qerr
	}
	sel := selection{coord: coord, pipeline: pipelineVersion, frame: req.Frame, root: row.root, scanDigest: row.scanDigest}
	rec, ok, _, derr := s.decodeRecord(ctx, row.blob, row.hash, row.analyser, newIdentifierPool(), sel)
	if derr != nil {
		return domain2.CallGraphRecord{}, false, derr
	}
	if !ok {
		// The newest generation was written at an older schema, or in a shape this
		// build cannot reproduce. Fall back to the full read, which skips or sets
		// it aside, names it, and may find an older readable one.
		return domain2.CallGraphRecord{}, false, nil
	}
	return rec, true, nil
}

// sequenceSources is analysisSources for the newest-row path, empty when that
// path must stand aside: no generation of the frame, or a read naming no frame
// over generations of several, which is composition's refusal to raise.
func (s *Store) sequenceSources(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, frame domain2.BuildFrame) ([]string, error) {
	sources, err := s.analysisSources(ctx, coord, pipelineVersion, frame)
	if err != nil || len(sources) == 0 || !frame.IsZero() {
		return sources, err
	}
	many, err := s.holdsSeveralFrames(ctx, coord, pipelineVersion)
	if err != nil || many {
		return nil, err
	}
	return sources, nil
}

// analysisSources lists the analysis sources recorded for coord at
// pipelineVersion.
func (s *Store) analysisSources(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, frame domain2.BuildFrame) ([]string, error) {
	pred, fargs := frameFilter(frame)
	qSources := `SELECT DISTINCT analysis_source FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?` + pred
	rows, err := s.db.DB().QueryContext(ctx, qSources, append([]any{coord.Path(), coord.Version(), pipelineVersion}, fargs...)...)
	if err != nil {
		return nil, fmt.Errorf("querying analysis sources for %s: %w", coord, err)
	}
	var sources []string
	for rows.Next() {
		var src string
		if serr := rows.Scan(&src); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, fmt.Errorf("scanning analysis source: %w", serr)
		}
		sources = append(sources, src)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, fmt.Errorf("iterating analysis sources: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return nil, fmt.Errorf("closing analysis source rows: %w", cerr)
	}
	return sources, nil
}

// holdsSeveralFrames reports whether coord's generations at pipelineVersion
// were extracted under more than one build frame.
func (s *Store) holdsSeveralFrames(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) (bool, error) {
	const q = `SELECT COUNT(*) FROM (SELECT DISTINCT goos, goarch, goarm, tinygo_target FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?)`
	var n int
	if err := s.db.DB().QueryRowContext(ctx, q, coord.Path(), coord.Version(), pipelineVersion).Scan(&n); err != nil {
		return false, fmt.Errorf("counting the build frames of %s: %w", coord, err)
	}
	return n > 1, nil
}

// callerTreeIsAnalysed reports whether the ledger holds a worktree generation
// analysed in the tree the reader is standing in.
//
// It is the question that separates a zip record which competes with the working
// tree from one that does not. A reader inside a checkout the ledger has analysed
// is asking about that checkout; a reader outside every one of them has made no
// such claim, and the stated default answers instead.
//
// It asks about the ROOT rather than the tree's content, on the same reasoning
// latestGenerationRow does: the digest identifies a tree by its bytes, so a
// caller with one uncommitted edit is standing in a tree no generation matches,
// and that caller is exactly who this exists for.
func (s *Store) callerTreeIsAnalysed(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, frame domain2.BuildFrame) (bool, error) {
	root, ok := s.preferredRoot(coord)
	if !ok {
		return false, nil
	}
	pred, fargs := frameFilter(frame)
	q := `SELECT 1 FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?
  AND analysis_source = ? AND analysis_root = ?` + pred + `
LIMIT 1`
	var one int
	err := s.db.DB().QueryRowContext(ctx, q, append([]any{
		coord.Path(), coord.Version(), pipelineVersion,
		string(domain2.AnalysisSourceWorktree), root}, fargs...)...).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("querying analysed trees of %s at %s: %w", coord, root, err)
	}
	return true, nil
}

// latestGenerationRow returns the newest generation's blob for one coordinate,
// preferring the working tree the reader is standing in.
//
// "Newest" is by insertion order, because extracted_at persists at second
// precision — the precision the canonical hash covers — and two runs within one
// second share it.
//
// The tree filter is one extra predicate on the same indexed lookup, and it is
// tried FIRST rather than instead: a caller standing in a checkout the ledger
// has never been run in gets the answer they got before this existed, not an
// empty one. That fallback is not a rare corner. The digest identifies a tree by
// its CONTENT, so a caller with one uncommitted edit is standing in a tree no
// stored generation matches; the root is what survives the edit, and it is what
// this filters on.
func (s *Store) latestGenerationRow(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, frame domain2.BuildFrame) (generationRow, bool, error) {
	if root, ok := s.preferredRoot(coord); ok {
		row, found, err := s.newestRow(ctx, coord, pipelineVersion, root, frame)
		if err != nil || found {
			return row, found, err
		}
	}
	return s.newestRow(ctx, coord, pipelineVersion, "", frame)
}

// generationRow is one stored generation as the COLUMNS describe it: the blob
// and its seal, plus the two facts that say which tree state it belongs to.
//
// It exists so the choice between generations can be made without decoding any
// of them. A decode reconstructs the record's entire edge set, so deciding among
// three generations by decoding three of them costs two full reconstructions
// that are then discarded.
type generationRow struct {
	blob       []byte
	hash       string
	root       string
	scanDigest string
	// analyser is the row's analyser column, verbatim. It is carried alongside
	// the blob because the fact is not IN the blob: it is metadata about the
	// producer, projected onto the record on the way out. See
	// domain.CallGraphRecord.Analyser.
	analyser string
	// rank is what the ladder orders on, read from columns. It carries no
	// completeness the record does not state — it IS the record's own columns.
	rank domain2.GenerationRank
}

// newestRow returns the newest generation for a coordinate, optionally
// restricted to one analysis root. An empty root imposes no restriction, which
// is what a read that names no tree means.
//
// "Newest" falls to insertion order when the timestamps tie, which they do
// whenever two runs land inside the resolution extracted_at was written at: a
// fast-fail analysis takes well under a second, and the column held whole
// seconds before it was widened. The ledger is append-only, so the later append
// is the later run.
func (s *Store) newestRow(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion, root string, frame domain2.BuildFrame) (generationRow, bool, error) {
	q := `SELECT serialised, content_hash, analysis_root, worktree_scan_digest,
                 overall_status, completeness, failure_cause, extracted_at, analyser, rowid
          FROM callgraph_records
          WHERE module_path = ? AND module_version = ? AND pipeline_version = ?`
	args := []any{coord.Path(), coord.Version(), pipelineVersion}
	if root != "" {
		q += " AND analysis_root = ?"
		args = append(args, root)
	}
	pred, fargs := frameFilter(frame)
	q += pred
	args = append(args, fargs...)
	// Ordered on the PARSED time: the column holds a whole second on generations
	// written before it was widened and a fixed-width fraction after, and TEXT
	// order puts "…09.5Z" before "…09Z" because '.' precedes 'Z'.
	q += `
ORDER BY julianday(extracted_at) DESC, rowid DESC
LIMIT 1`

	var row generationRow
	var overallStatus int
	var completeness, failureCause, extractedAt string
	var rowID int64
	serr := s.db.DB().QueryRowContext(ctx, q, args...).Scan(
		&row.blob, &row.hash, &row.root, &row.scanDigest,
		&overallStatus, &completeness, &failureCause, &extractedAt, &row.analyser, &rowID)
	switch {
	case errors.Is(serr, sql.ErrNoRows):
		return generationRow{}, false, nil
	case serr != nil:
		return generationRow{}, false, fmt.Errorf("querying latest generation for %s: %w", coord, serr)
	}
	rank, perr := rankOfColumns(overallStatus, completeness, failureCause, extractedAt, rowID)
	if perr != nil {
		return generationRow{}, false, perr
	}
	rank.ContentHash = row.hash
	row.rank = rank
	return row, true, nil
}

// bestGenerationOfTreeState returns the generation that serves for the tree
// state newest belongs to.
//
// Generations carrying the same scan digest at the same root were handed the
// same tree, so they are competing measurements of one thing and the completeness
// ladder orders them. Generations carrying a different digest observed a
// different state of a changing tree, and the sequence has already chosen among
// those by taking the newest.
//
// A row stating no scan digest is returned untouched: every generation written
// before the field existed carries none, an absent digest cannot show that two
// runs were handed the same tree, and one extra query per read to discover that
// is a cost paid on every query for nothing.
func (s *Store) bestGenerationOfTreeState(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, newest generationRow, frame domain2.BuildFrame) (generationRow, error) {
	if newest.scanDigest == "" {
		return newest, nil
	}
	pred, fargs := frameFilter(frame)
	q := `SELECT serialised, content_hash, overall_status, completeness, failure_cause, extracted_at, analyser, rowid
FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?
  AND analysis_root = ? AND worktree_scan_digest = ?` + pred
	rows, err := s.db.DB().QueryContext(ctx, q, append([]any{
		coord.Path(), coord.Version(), pipelineVersion, newest.root, newest.scanDigest}, fargs...)...)
	if err != nil {
		return generationRow{}, fmt.Errorf("querying generations of %s at %s: %w", coord, newest.root, err)
	}
	best := newest
	for rows.Next() {
		candidate := generationRow{root: newest.root, scanDigest: newest.scanDigest}
		var overallStatus int
		var completeness, failureCause, extractedAt string
		var rowID int64
		if serr := rows.Scan(&candidate.blob, &candidate.hash, &overallStatus, &completeness,
			&failureCause, &extractedAt, &candidate.analyser, &rowID); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return generationRow{}, fmt.Errorf("scanning generation of %s: %w", coord, serr)
		}
		rank, perr := rankOfColumns(overallStatus, completeness, failureCause, extractedAt, rowID)
		if perr != nil {
			_ = rows.Close() //nolint:errcheck // returning the parse error
			return generationRow{}, perr
		}
		rank.ContentHash = candidate.hash
		candidate.rank = rank
		if candidate.rank.ServesBefore(best.rank) {
			best = candidate
		}
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return generationRow{}, fmt.Errorf("iterating generations of %s: %w", coord, cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return generationRow{}, fmt.Errorf("closing generation rows: %w", cerr)
	}
	return best, nil
}

// rankOfColumns builds a generation's ordering key from the columns that carry
// it. An unparsable timestamp stops the read: a generation whose time
// cannot be read cannot be ordered, and defaulting it to the zero time would
// silently sort it last.
func rankOfColumns(overallStatus int, completeness, failureCause, extractedAt string, rowID int64) (domain2.GenerationRank, error) {
	t, err := recordstamp.Parse(extractedAt)
	if err != nil {
		return domain2.GenerationRank{}, fmt.Errorf("parsing extracted_at: %w", err)
	}
	return domain2.GenerationRank{
		Completeness: domain2.CompletenessLevel(completeness),
		// Read through the domain's own predicate rather than compared to literals
		// here: the ladder is one rule and this is a second reader of it, not a
		// second statement of it.
		EnvironmentLimited: domain2.EnvironmentLimitedGraph(
			domain2.CallGraphStatus(overallStatus), domain2.FailureCause(failureCause)),
		ExtractedAt: t,
		// The row id is the ledger's append order, which is what decides recency
		// when two generations share a timestamp.
		AppendOrder: rowID,
	}, nil
}

// WorktreeGeneration returns the record the ledger holds of one STATE of the
// working tree at root. See ports.WorktreeGenerationReader for why both the root
// and the state are arguments rather than things the caller checks afterwards.
//
// It is restricted to worktree records: a local coordinate can also hold a
// zip-sourced record (a walk over a local-path replace target fetches and
// analyses one), and that describes different bytes.
func (s *Store) WorktreeGeneration(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion, root, scanDigest string, frame domain2.BuildFrame) (domain2.CallGraphRecord, bool, error) {
	if coord.IsZero() {
		return domain2.CallGraphRecord{}, false, coordinate.ErrZeroCoordinate
	}
	if root == "" || scanDigest == "" {
		return domain2.CallGraphRecord{}, false, nil
	}
	pred, fargs := frameFilter(frame)
	// The release is selected here, not in frameFilter: reuse claims the same
	// build, and a read selects on the frame alone (domain.SameTinyGoRelease).
	if !frame.IsZero() {
		pred += " AND tinygo_version = ?"
		fargs = append(fargs, frame.TinyGoVersion)
	}
	q := `SELECT serialised, content_hash, overall_status, completeness, failure_cause, extracted_at, analyser, rowid
FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?
  AND analysis_root = ? AND worktree_scan_digest = ? AND analysis_source = ?` + pred
	rows, err := s.db.DB().QueryContext(ctx, q, append([]any{
		coord.Path(), coord.Version(), pipelineVersion, root, scanDigest,
		string(domain2.AnalysisSourceWorktree)}, fargs...)...)
	if err != nil {
		return domain2.CallGraphRecord{}, false, fmt.Errorf("querying worktree generation of %s at %s: %w", coord, root, err)
	}
	best, found, err := bestWorktreeGeneration(rows, coord, root, scanDigest)
	if err != nil {
		return domain2.CallGraphRecord{}, false, err
	}
	if !found {
		return domain2.CallGraphRecord{}, false, nil
	}
	sel := selection{coord: coord, pipeline: pipelineVersion, frame: frame, root: root, scanDigest: scanDigest}
	rec, ok, aside, derr := s.decodeRecord(ctx, best.blob, best.hash, best.analyser, newIdentifierPool(), sel)
	if derr != nil {
		return domain2.CallGraphRecord{}, false, derr
	}
	if !ok {
		// Written at an older schema or in a shape this build cannot reproduce, so
		// it is not served. Re-deriving is the right outcome: the run that asked
		// holds the tree and can measure it again.
		if aside != nil {
			s.setAside.Report([]recordseal.SetAsideRow{*aside})
		}
		return domain2.CallGraphRecord{}, false, nil
	}
	return rec, true, nil
}

// bestWorktreeGeneration ranks the generations rows holds and returns the one
// that serves first, closing rows.
func bestWorktreeGeneration(rows *sql.Rows, coord coordinate.ModuleCoordinate, root, scanDigest string) (generationRow, bool, error) {
	var best generationRow
	found := false
	for rows.Next() {
		candidate := generationRow{root: root, scanDigest: scanDigest}
		var overallStatus int
		var completeness, failureCause, extractedAt string
		var rowID int64
		if serr := rows.Scan(&candidate.blob, &candidate.hash, &overallStatus, &completeness,
			&failureCause, &extractedAt, &candidate.analyser, &rowID); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return generationRow{}, false, fmt.Errorf("scanning generation of %s: %w", coord, serr)
		}
		rank, perr := rankOfColumns(overallStatus, completeness, failureCause, extractedAt, rowID)
		if perr != nil {
			_ = rows.Close() //nolint:errcheck // returning the parse error
			return generationRow{}, false, perr
		}
		rank.ContentHash = candidate.hash
		candidate.rank = rank
		if !found || candidate.rank.ServesBefore(best.rank) {
			best, found = candidate, true
		}
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return generationRow{}, false, fmt.Errorf("iterating generations of %s: %w", coord, cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return generationRow{}, false, fmt.Errorf("closing generation rows: %w", cerr)
	}
	return best, found, nil
}

// IdenticalGeneration returns the generation the ledger already holds that
// states the same measurement as rec. See ports.IdenticalGenerationReader for
// why a run asks this after measuring rather than before.
//
// The SQL is a PREFILTER and nothing else. It matches every column the table
// records except the clock, the seal and the blob — all of which a generation
// restating one analysis must agree on — and the decision is
// domain.RestatesAnalysis over the decoded records, so the nodes, the edges and
// the artefact that was read are still compared. Narrowing in SQL is what keeps
// the decode affordable: decoding a candidate reconstructs its whole edge set.
//
// Newest first, stopping at the first match, because the generation a re-run of
// an unchanged input matches is the one it wrote last time; the content hash
// breaks a tie so two rows sharing a second cannot order differently between
// runs.
func (s *Store) IdenticalGeneration(ctx context.Context, rec domain2.CallGraphRecord) (domain2.CallGraphRecord, bool, error) {
	if rec.Coordinate.IsZero() {
		return domain2.CallGraphRecord{}, false, coordinate.ErrZeroCoordinate
	}
	// A record that does not say WHICH content it analysed cannot be shown to have
	// read the same bytes as any other, including another that says nothing. The
	// rule lives in the domain so the empty tree digest and the empty artefact
	// identity are refused by one statement of it.
	if !domain2.NamesAnalysedContent(rec) {
		return domain2.CallGraphRecord{}, false, nil
	}

	const q = `SELECT serialised, content_hash, analyser
FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?
  AND algorithm = ? AND overall_status = ? AND completeness = ?
  AND analysis_source = ? AND worktree_digest = ? AND analysis_root = ?
  AND worktree_scan_digest = ? AND failure_cause = ? AND analyser = ?
  AND goos = ? AND goarch = ? AND goarm = ? AND tinygo_target = ?
  AND node_count = ? AND edge_count = ?
ORDER BY julianday(extracted_at) DESC, content_hash DESC`
	rows, err := s.db.DB().QueryContext(ctx, q,
		rec.Coordinate.Path(), rec.Coordinate.Version(), rec.PipelineVersion,
		string(rec.Algorithm), int(rec.OverallStatus), string(rec.Completeness),
		string(rec.AnalysisSource), rec.WorktreeDigest, rec.AnalysisRoot,
		rec.WorktreeScanDigest, string(rec.FailureCause), rec.Analyser.Column(),
		rec.Frame.GOOS, rec.Frame.GOARCH, rec.Frame.GOARM, rec.Frame.TinyGoTarget,
		rec.NodeCount, rec.EdgeCount,
	)
	if err != nil {
		return domain2.CallGraphRecord{}, false, fmt.Errorf("querying generations of %s: %w", rec.Coordinate, err)
	}
	candidates, err := scanIdenticalCandidates(rows, rec.Coordinate)
	if err != nil {
		return domain2.CallGraphRecord{}, false, err
	}

	if len(candidates) == 0 {
		return domain2.CallGraphRecord{}, false, nil
	}
	// Sealed once, here, rather than once per candidate. The fresh record is the
	// same record for every candidate, and the pairwise form canonicalised it
	// again on each of them: a coordinate holding nineteen plausible generations
	// encoded this record's whole edge set nineteen times to ask nineteen
	// questions about it.
	//
	// Sealed after the prefilter rather than before it, so a coordinate with no
	// candidate still pays nothing.
	sealed, named, serr := domain2.SealAnalysis(rec)
	if serr != nil {
		return domain2.CallGraphRecord{}, false, fmt.Errorf("comparing generations of %s: %w", rec.Coordinate, serr)
	}
	if !named {
		return domain2.CallGraphRecord{}, false, nil
	}

	pool := newIdentifierPool()
	var asides []recordseal.SetAsideRow
	defer func() { s.setAside.Report(asides) }()
	for _, c := range candidates {
		held, ok, aside, derr := s.decodeRecord(ctx, c.blob, c.hash, c.analyser, pool, selection{
			coord: rec.Coordinate, pipeline: rec.PipelineVersion, frame: rec.Frame, frameSelected: true,
			root: rec.AnalysisRoot, rootSelected: true, scanDigest: rec.WorktreeScanDigest, scanDigestSelected: true,
		})
		if derr != nil {
			return domain2.CallGraphRecord{}, false, derr
		}
		if !ok {
			// Written at an older schema or in a shape this build cannot reproduce,
			// so it cannot be shown to restate this analysis.
			if aside != nil {
				asides = append(asides, *aside)
			}
			continue
		}
		same, rerr := sealed.RestatedBy(held)
		if rerr != nil {
			return domain2.CallGraphRecord{}, false, fmt.Errorf("comparing generations of %s: %w", rec.Coordinate, rerr)
		}
		if same {
			return held, true, nil
		}
	}
	return domain2.CallGraphRecord{}, false, nil
}

// scanIdenticalCandidates drains the prefilter's rows before any of them is
// decoded. Decoding reads callgraph_edges on the same connection, so holding
// this cursor open across it would nest two reads of one store.
func scanIdenticalCandidates(rows *sql.Rows, coord coordinate.ModuleCoordinate) ([]generationRow, error) {
	defer func() { _ = rows.Close() }()
	var out []generationRow
	for rows.Next() {
		var c generationRow
		if serr := rows.Scan(&c.blob, &c.hash, &c.analyser); serr != nil {
			return nil, fmt.Errorf("scanning generation of %s: %w", coord, serr)
		}
		out = append(out, c)
	}
	if cerr := rows.Err(); cerr != nil {
		return nil, fmt.Errorf("iterating generations of %s: %w", coord, cerr)
	}
	return out, nil
}

// WorktreeRouting reports which tree answered for a local coordinate, and how
// many the ledger holds.
//
// It is a separate read rather than a value returned alongside the record
// because the notice it feeds is printed once per answer, while the record is
// fetched several times over the course of one — by the answer helpers, the
// completeness caveat and the edge resolution — and a routing fact attached to
// each of them would be reported as many times as the read happened.
func (s *Store) WorktreeRouting(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) (ports.WorktreeRouting, bool, error) {
	if !coord.IsLocal() {
		return ports.WorktreeRouting{}, false, nil
	}
	const qTrees = `SELECT
    COUNT(DISTINCT CASE WHEN analysis_root <> '' THEN analysis_root END),
    COUNT(CASE WHEN analysis_root = '' THEN 1 END)
FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ? AND analysis_source = ?`
	var located, unlocated int
	if serr := s.db.DB().QueryRowContext(ctx, qTrees,
		coord.Path(), coord.Version(), pipelineVersion,
		string(domain2.AnalysisSourceWorktree)).Scan(&located, &unlocated); serr != nil {
		return ports.WorktreeRouting{}, false, fmt.Errorf("counting worktrees for %s: %w", coord, serr)
	}
	if located+unlocated == 0 {
		return ports.WorktreeRouting{}, false, nil
	}

	out := ports.WorktreeRouting{LocatedTrees: located, UnlocatedGenerations: unlocated}
	root, standing := s.preferredRoot(coord)
	out.CallerRoot = root

	// Both halves of WorthReporting are already decided: one located tree means
	// the read chose between nothing, and a reader outside every recorded tree
	// has made no claim a miss could contradict. There is no routing decision to
	// show, so the served generation is not read — and reading it costs a blob
	// decode plus a reconstruction of the whole module's edge set, on every
	// text-mode edge query, to fill three fields nothing then renders.
	//
	// The served fields are left at their zero values rather than guessed. A
	// caller can tell: WorthReporting is false on exactly the struct this returns,
	// and it is what gates every use of them.
	if located < 2 && !standing {
		return out, true, nil
	}

	rec, found, err := s.composeFor(ctx, coord, pipelineVersion, domain2.ComposeRequest{})
	if errors.As(err, new(*recordseal.NothingServable)) {
		// Every generation was set aside and named; there is no routing to show.
		return ports.WorktreeRouting{}, false, nil
	}
	if err != nil || !found {
		return ports.WorktreeRouting{}, false, err
	}
	out.ServedRoot = rec.AnalysisRoot
	out.ServedDigest = rec.WorktreeDigest
	out.ServedSource = rec.AnalysisSource
	if standing {
		// An unlocated generation never matches. It may well BE this tree; nothing
		// records that it was, and asserting it would be the silent wrong answer
		// with an extra step.
		out.Matched = rec.AnalysisRoot != "" && rec.AnalysisRoot == root
	}
	return out, true, nil
}

// ListCallGraphRecordsFor returns every generation the ledger holds for one
// coordinate and pipeline version, in the order they were appended, each with
// its own edges reconstructed and its content hash verified.
//
// This is what makes the ledger observable, and for this domain it is also what
// makes a reported non-determination examinable: the two records that disagree
// are both still here, each naming the artefact or the working tree it was
// computed from.
//
// The secondary sort is the row id, not the content hash. Two extractions can
// share a timestamp — at whole seconds on every generation written before the
// column was widened, and at any precision when two runs land inside one tick —
// and a timestamp sort cannot order those. The ledger is append-only, so
// insertion order is the sequence it actually has, and composition relies on it
// both for a mutating working tree and for the ladder's own recency tiebreak.
func (s *Store) ListCallGraphRecordsFor(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) ([]domain2.CallGraphRecord, error) {
	return s.listRecordsFor(ctx, coord, pipelineVersion, domain2.BuildFrame{})
}

// listRecordsFor is ListCallGraphRecordsFor restricted to one build frame, the
// zero frame restricting nothing. The history read lists every frame; the
// composing read lists only its own.
func (s *Store) listRecordsFor(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, frame domain2.BuildFrame) ([]domain2.CallGraphRecord, error) {
	// The zero coordinate names no module, so this is a question about nothing.
	// Answering it with absence would report "no record here" for a module that
	// was never asked about — see coordinate.ErrZeroCoordinate.
	if coord.IsZero() {
		return nil, coordinate.ErrZeroCoordinate
	}
	pred, fargs := frameFilter(frame)
	q := `SELECT serialised, content_hash, analyser FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?` + pred + `
ORDER BY julianday(extracted_at) ASC, rowid ASC`

	rows, err := s.db.DB().QueryContext(ctx, q, append([]any{coord.Path(), coord.Version(), pipelineVersion}, fargs...)...)
	if err != nil {
		return nil, fmt.Errorf("querying callgraph records: %w", err)
	}
	type stored struct {
		blob     []byte
		hash     string
		analyser string
	}
	var raw []stored
	for rows.Next() {
		var st stored
		if serr := rows.Scan(&st.blob, &st.hash, &st.analyser); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, fmt.Errorf("scanning callgraph record: %w", serr)
		}
		raw = append(raw, st)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, fmt.Errorf("iterating callgraph records: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return nil, fmt.Errorf("closing callgraph record rows: %w", cerr)
	}

	// The edge fetch runs after the record rows are drained, not inside the loop:
	// the store is opened on a single connection, so a second query issued while
	// the first result set is still open deadlocks.
	out := make([]domain2.CallGraphRecord, 0, len(raw))
	// One pool for the whole history: see identifierPool. The generations at a
	// coordinate are repeated analyses of the same code, so each one's
	// identifiers are very nearly the previous one's.
	pool := newIdentifierPool()
	var asides []recordseal.SetAsideRow
	for _, st := range raw {
		rec, ok, aside, derr := s.decodeRecord(ctx, st.blob, st.hash, st.analyser, pool,
			selection{coord: coord, pipeline: pipelineVersion, frame: frame})
		if derr != nil {
			return nil, derr
		}
		if aside != nil {
			asides = append(asides, *aside)
			continue
		}
		if !ok {
			// Written at an older record schema. Skipped for composition rather
			// than reported: see decodeRecord.
			continue
		}
		out = append(out, rec)
	}
	s.setAside.Report(asides)
	// Generations held but every reproducible one set aside: the answer is that
	// nothing here can be served by this build, not that nothing is held.
	if len(out) == 0 && len(asides) > 0 {
		return nil, &recordseal.NothingServable{Kind: recordKind, ID: coord.String(), Aside: &recordseal.SetAside{Rows: asides}}
	}
	return out, nil
}

// LatestCallGraphOutcome returns what the newest generation at the coordinate
// STATES, without reconstructing the graph it states it about.
//
// It reads one row and decodes one blob. The blob omits edges at the current
// schema, so nothing here touches callgraph_edges and nothing re-marshals a
// reconstructed record — which is the whole difference between this and
// GetCallGraphRecord, and the difference is measured in tens of gigabytes on a
// coordinate with a large graph or a long history.
//
// Newest in APPEND ORDER, so this is what was written here last, not what
// composition would serve. The two differ whenever an older generation outranks
// the newest, and a caller reporting an analysis it has just finished wants the
// one it wrote — see ports.CallGraphOutcomeReader.
//
// A generation written at an older record schema reports (zero, false, nil), the
// same absence ListCallGraphRecordsFor renders by skipping it: a stale shape
// decodes with every later field at its zero value, and reporting those zeros as
// a measurement is the failure the schema gate exists to prevent.
func (s *Store) LatestCallGraphOutcome(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) (ports.CallGraphOutcome, bool, error) {
	// The zero coordinate names no module, so this is a question about nothing.
	if coord.IsZero() {
		return ports.CallGraphOutcome{}, false, coordinate.ErrZeroCoordinate
	}
	row, found, err := s.newestRow(ctx, coord, pipelineVersion, "", domain2.BuildFrame{})
	if err != nil || !found {
		return ports.CallGraphOutcome{}, false, err
	}

	raw, decErr := blobcodec.Decode(row.blob)
	if decErr != nil {
		return ports.CallGraphOutcome{}, false, fmt.Errorf("decompressing callgraph record: %w", decErr)
	}
	var h domain2.CallGraphRecordHasher
	rec, uerr := h.Unmarshal(raw)
	if uerr != nil {
		return ports.CallGraphOutcome{}, false, fmt.Errorf("unmarshalling callgraph record: %w", uerr)
	}
	if rec.SchemaVersion != domain2.CallGraphSchemaVersion {
		return ports.CallGraphOutcome{}, false, nil
	}
	// The seal cannot be recomputed without the edges, so this checks the half
	// that does not need them: that the blob's own hash is the one the ledger
	// filed it under. A row whose blob disagrees with its key is a tampered or
	// mis-written row whatever its edges say, and reading a status off it would
	// attribute one generation's outcome to another's seal.
	if rec.ContentHash != row.hash {
		return ports.CallGraphOutcome{}, false, fmt.Errorf("%w: embedded hash %q does not match stored %q",
			ports.ErrCallGraphIntegrity, rec.ContentHash, row.hash)
	}
	if merr := (selection{coord: coord, pipeline: pipelineVersion}).check(rec); merr != nil {
		return ports.CallGraphOutcome{}, false, merr
	}
	return ports.CallGraphOutcome{
		ContentHash:   rec.ContentHash,
		OverallStatus: rec.OverallStatus,
		FailureCause:  rec.FailureCause,
		FailureDetail: rec.FailureDetail,
		NodeCount:     rec.NodeCount,
		EdgeCount:     rec.EdgeCount,
		ExtractedAt:   rec.ExtractedAt.UTC(),
	}, true, nil
}

// decodeRecord turns one stored row into a verified record, reconstructing its
// edges from the satellite. The bool is false when the row was written at an
// older record schema, or when it comes back as a set-aside row: bytes that hash
// to their own seal in a canonical shape this build cannot reproduce.
//
// The schema version is part of a record's identity, not just a hint about how
// to verify it. A record written at an older schema decodes with every later
// field at its zero value, and the caller cannot tell "absent because the
// analysed code has none" from "absent because this record predates the field".
// Skipping it routes the caller down the path it already has for a missing
// record — re-extraction — which is what makes a schema bump self-enforcing
// rather than a claim in a comment.
//
// This gate is also why the ledger does not need a purge on every analyser shape
// change: the stale generation stays in the table, readable as history, and
// answers nothing.
//
// sel is what the read selected the row by; a verified record sealed otherwise is
// refused, because its seal proves the bytes and not where they were filed.
func (s *Store) decodeRecord(ctx context.Context, blob []byte, storedHash, analyser string, pool *identifierPool, sel selection) (domain2.CallGraphRecord, bool, *recordseal.SetAsideRow, error) {
	raw, decErr := blobcodec.Decode(blob)
	if decErr != nil {
		return domain2.CallGraphRecord{}, false, nil, fmt.Errorf("decompressing callgraph record: %w", decErr)
	}

	var h domain2.CallGraphRecordHasher
	rec, err := h.Unmarshal(raw)
	if err != nil {
		return domain2.CallGraphRecord{}, false, nil, fmt.Errorf("unmarshalling callgraph record: %w", err)
	}
	if rec.SchemaVersion != domain2.CallGraphSchemaVersion {
		return domain2.CallGraphRecord{}, false, nil, nil
	}

	// Current-schema blobs omit edges; reconstruct them from callgraph_edges and
	// verify the hash over the full reconstructed record.
	if rec.ContentHash != storedHash {
		return domain2.CallGraphRecord{}, false, nil, fmt.Errorf("%w: embedded hash %q does not match stored %q",
			ports.ErrCallGraphIntegrity, rec.ContentHash, storedHash)
	}
	edges, fetchErr := s.fetchEdges(ctx, storedHash, rec.EdgeCount, pool)
	if fetchErr != nil {
		return domain2.CallGraphRecord{}, false, nil, fetchErr
	}
	rec.Edges = edges
	if verr := h.VerifyContentHash(rec); verr != nil {
		// The edges are fetched even for a row that is then set aside: the seal
		// covers them, so only with them can intact bytes be told from altered ones.
		if !storedBytesHashToSeal(raw, edges, storedHash) {
			return domain2.CallGraphRecord{}, false, nil, fmt.Errorf("%w: %w", ports.ErrCallGraphIntegrity, verr)
		}
		return domain2.CallGraphRecord{}, false, &recordseal.SetAsideRow{
			Kind:        recordKind,
			ID:          rec.Coordinate.String(),
			Generation:  recordseal.Generation{PipelineVersion: rec.PipelineVersion},
			ContentHash: storedHash,
			Reason:      recordseal.Drift(verr),
		}, nil
	}
	if merr := sel.check(rec); merr != nil {
		return domain2.CallGraphRecord{}, false, nil, merr
	}
	// Projected AFTER verification, and it changes nothing about it: the analyser
	// is outside the seal, so the hash is computed over bytes that never carried
	// it. The order is deliberate all the same — a field the seal does not cover
	// must never be in the record while the seal is being checked, or the next
	// reader has to work out which fields count.
	//
	// A column value that names no known provenance stops the read. Only the write
	// leg and the back-fill write here, and both write a provenance; a third value
	// is a hand-edited row, and reading one as "not recorded" would silently drop
	// a claim the store is carrying.
	id, aerr := domain2.ParseAnalyserColumn(analyser)
	if aerr != nil {
		return domain2.CallGraphRecord{}, false, nil, fmt.Errorf("reading the analyser of record %s: %w", storedHash, aerr)
	}
	rec.Analyser = id
	return rec, true, nil, nil
}

// selection is what a read selected a call graph row by: its key and pipeline
// always, and the frame, analysis root and scan digest when the query filtered
// on them. A zero frame or an empty root or digest selected nothing, unless the
// matching flag says the query bound it as a value.
type selection struct {
	coord                                           coordinate.ModuleCoordinate
	pipeline                                        string
	frame                                           domain2.BuildFrame
	root, scanDigest                                string
	frameSelected, rootSelected, scanDigestSelected bool
}

// misfiledRemedy is what clears a misfiled call graph row. The ledger is
// append-only, so a re-analysis appends beside the row and every read of its key
// meets it again.
const misfiledRemedy = "no kanonarion command clears it: the ledger is append-only, so a re-analysis appends beside the row " +
	"and every read of this coordinate still meets it; restore the store from a copy taken before the row was moved"

// check compares the selection with the values sealed in r.
func (sel selection) check(r domain2.CallGraphRecord) error {
	filed := []recordseal.Filed{
		recordseal.Key(sel.coord.String(), r.Coordinate.String()),
		recordseal.Column("pipeline_version", "pipeline_version", sel.pipeline, r.PipelineVersion),
	}
	if sel.frameSelected || !sel.frame.IsZero() {
		filed = append(filed,
			recordseal.Column("goos", "frame.goos", sel.frame.GOOS, r.Frame.GOOS),
			recordseal.Column("goarch", "frame.goarch", sel.frame.GOARCH, r.Frame.GOARCH),
			recordseal.Column("goarm", "frame.goarm", sel.frame.GOARM, r.Frame.GOARM),
			recordseal.Column("tinygo_target", "frame.tinygo_target", sel.frame.TinyGoTarget, r.Frame.TinyGoTarget))
	}
	if sel.rootSelected || sel.root != "" {
		filed = append(filed, recordseal.Column("analysis_root", "analysis_root", sel.root, r.AnalysisRoot))
	}
	if sel.scanDigestSelected || sel.scanDigest != "" {
		filed = append(filed, recordseal.Column("worktree_scan_digest", "worktree_scan_digest", sel.scanDigest, r.WorktreeScanDigest))
	}
	if err := recordseal.CheckFiled(recordKind, "callgraph_records", misfiledRemedy, filed...); err != nil {
		return fmt.Errorf("%w: %w", ports.ErrCallGraphIntegrity, err)
	}
	return nil
}

// storedBytesHashToSeal reports whether the stored blob, with the edges kept
// beside it, hashes to the seal it carries: recordseal's self-consistency check
// for a record whose blob is not the whole sealed record. The analyser is not in
// the blob, so nothing else is left out of the seal.
func storedBytesHashToSeal(raw []byte, edges []domain2.CallEdge, storedHash string) bool {
	blanked, _, err := recordseal.ReplaceTopLevelContentHash(raw, "")
	if err != nil {
		return false
	}
	digest, err := domain2.CallGraphRecordHasher{}.StoredDigest(blanked, edges)
	return err == nil && digest == storedHash
}

// fetchEdgesQuery is the edge read of one record, in canonical sort order.
const fetchEdgesQuery = `SELECT from_id, to_id, confidence, call_site_file, call_site_line, reflect_dispatch, kind, lookup_name
	    FROM callgraph_edges
	    WHERE record_content_hash = ?
	    ORDER BY from_id, to_id, call_site_file, call_site_line`

// fetchEdges queries callgraph_edges for the edges belonging to ONE record,
// addressed by that record's content hash, in canonical sort order (from_id,
// to_id, call_site_file, call_site_line).
//
// Addressed by the parent record rather than by the coordinate: under an
// append-only parent a coordinate names every generation at once, so a
// coordinate-keyed fetch would hand a record the union of its own edges and
// every other generation's — and the hash verification over the reconstructed
// record would then fail on a record nothing had tampered with.
func (s *Store) fetchEdges(ctx context.Context, recordContentHash string, expected int, pool *identifierPool) ([]domain2.CallEdge, error) {
	rows, err := s.db.DB().QueryContext(ctx, fetchEdgesQuery, recordContentHash)
	if err != nil {
		return nil, fmt.Errorf("fetching callgraph edges: %w", err)
	}
	defer func() {
		_ = rows.Close() //nolint:errcheck
	}()

	edges := make([]domain2.CallEdge, 0, edgeCapacity(expected))
	// The scan targets are declared once rather than per row: Scan takes their
	// addresses, so a fresh set each iteration is an allocation per edge for
	// values that are overwritten immediately.
	var (
		fromID, toID, file, conf, kind, name sql.RawBytes
		line                                 int
		reflectDispatch                      bool
	)
	for rows.Next() {
		// RawBytes rather than string: the driver's own buffer is handed over
		// without a copy, and the copy that IS kept is the interned one. Every
		// value must be interned before the next Next, which is the only point at
		// which the bytes are still valid.
		if serr := rows.Scan(&fromID, &toID, &conf, &file, &line, &reflectDispatch, &kind, &name); serr != nil {
			return nil, fmt.Errorf("scanning callgraph edge: %w", serr)
		}
		e := domain2.CallEdge{
			FromID:     pool.intern(fromID),
			ToID:       pool.intern(toID),
			CallSite:   domain2.SourcePosition{File: pool.intern(file), Line: line},
			Kind:       domain2.EdgeKind(pool.intern(kind)),
			LookupName: pool.intern(name),
		}
		// Normalise any legacy vocabulary lingering in the table; a stored
		// Reflection string also implies the reflect origin.
		e.Confidence, e.ReflectDispatch = domain2.MigrateConfidence(pool.intern(conf))
		e.ReflectDispatch = e.ReflectDispatch || reflectDispatch
		edges = append(edges, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating callgraph edges: %w", err)
	}
	return edges, nil
}

// maxEdgeCapacityHint bounds what a record's own edge_count may reserve. The
// count is sealed and is trusted for what it is — a hint that saves the
// regrowth — but a tampered count would otherwise ask for an allocation the host
// cannot serve, before the seal check that catches it runs. Beyond the bound the
// slice grows as it did before.
const maxEdgeCapacityHint = 1 << 24

func edgeCapacity(expected int) int {
	if expected < 0 || expected > maxEdgeCapacityHint {
		return 0
	}
	return expected
}

// identifierPool collapses the identifier strings a read materialises onto one
// copy each.
//
// A record's node identifiers are a small set repeated across its edges — tens
// of endpoints per distinct identifier — and the file paths repeat harder still.
// Scanning each row into its own string keeps every one of those copies alive
// for as long as the record is; interning keeps one.
//
// It is shared across the generations of ONE read rather than one record,
// because a coordinate's generations are repeated analyses of the same code and
// each restates almost exactly the previous one's identifiers.
//
// It holds no lock and must not be shared between goroutines; a read is
// sequential and each read makes its own.
type identifierPool struct {
	seen map[string]string
}

func newIdentifierPool() *identifierPool {
	return &identifierPool{seen: make(map[string]string)}
}

// intern returns the pool's single copy of b's contents. The bytes are not
// retained: a miss copies them, and a hit copies nothing at all, because a map
// lookup keyed on string(b) is compiled without an allocation.
func (p *identifierPool) intern(b []byte) string {
	if s, ok := p.seen[string(b)]; ok {
		return s
	}
	s := string(b)
	p.seen[s] = s
	return s
}

// ListCallGraphRecords returns one summary per module, pipeline version pair —
// the generation composition serves — ordered by extracted_at descending.
//
// One summary per module, not one per row. The ledger holds a row per
// extraction, so listing rows would show a re-analysed module once per
// generation, and an operator reading the list has no way to tell a second
// generation from a second module.
//
// Limit and offset are applied AFTER the collapse, so they count modules rather
// than rows. Applying them in SQL would let a module with three generations
// consume three places of a --limit 50, and the page an operator sees would
// depend on how many times each module happened to be re-analysed.
func (s *Store) ListCallGraphRecords(ctx context.Context, filter ports.CallGraphFilter) ([]ports.CallGraphSummary, error) {
	// No LIMIT or OFFSET here: paging happens after the collapse, on modules
	// rather than rows.
	q := `SELECT module_path, module_version, pipeline_version,
	             algorithm, overall_status, completeness, analysis_source,
	             node_count, edge_count,
	             extracted_at, content_hash
	      FROM callgraph_records`
	q, args := appendCallGraphFilter(q, filter)
	q += " ORDER BY julianday(extracted_at) DESC, rowid DESC"

	rows, err := s.db.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("listing callgraph records: %w", err)
	}

	type generationKey struct{ path, version, pipeline string }
	var order []generationKey
	counts := map[generationKey]int{}
	first := map[generationKey]ports.CallGraphSummary{}

	for rows.Next() {
		var sum ports.CallGraphSummary
		var extractedAt string
		var status int
		var algo, completeness, source string
		if serr := rows.Scan(
			&sum.ModulePath, &sum.ModuleVersion, &sum.PipelineVersion,
			&algo, &status, &completeness, &source, &sum.NodeCount, &sum.EdgeCount,
			&extractedAt, &sum.ContentHash,
		); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, fmt.Errorf("scanning callgraph summary: %w", serr)
		}
		t, perr := time.Parse(time.RFC3339, extractedAt)
		if perr != nil {
			_ = rows.Close() //nolint:errcheck // returning the parse error
			return nil, fmt.Errorf("parsing extracted_at %q: %w", extractedAt, perr)
		}
		sum.ExtractedAt = t.UTC()
		sum.OverallStatus = domain2.CallGraphStatus(status)
		sum.Algorithm = domain2.CallGraphAlgorithm(algo)
		sum.Completeness = domain2.CompletenessLevel(completeness)
		sum.AnalysisSource = domain2.AnalysisSource(source)

		k := generationKey{sum.ModulePath, sum.ModuleVersion, sum.PipelineVersion}
		if counts[k] == 0 {
			order = append(order, k)
			first[k] = sum
		}
		counts[k]++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, fmt.Errorf("iterating callgraph summaries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("closing callgraph summary rows: %w", err)
	}

	out := make([]ports.CallGraphSummary, 0, len(order))
	for _, k := range order {
		// The overwhelming majority have one generation, so the columns already
		// describe the served record and no blob is decoded to learn it.
		sum, listed, lerr := s.listedCallGraphSummary(ctx, k.path, k.version, k.pipeline, first[k], counts[k] == 1)
		if lerr != nil {
			return nil, lerr
		}
		if listed {
			out = append(out, sum)
		}
	}

	return pageSummaries(out, filter.Limit, filter.Offset), nil
}

// listedCallGraphSummary is the listing row for one key: the stored row when it
// alone describes the served record, the composed read otherwise. A key holding
// superseded generations is always composed, so they are left out.
func (s *Store) listedCallGraphSummary(ctx context.Context, path, version, pipeline string, row ports.CallGraphSummary, rowServes bool) (ports.CallGraphSummary, bool, error) {
	if rowServes {
		held, err := fetchports.HoldsSuperseded(ctx, s.superseded, path, version)
		if err != nil {
			return ports.CallGraphSummary{}, false, err //nolint:wrapcheck // HoldsSuperseded names the coordinate
		}
		if !held {
			return row, true, nil
		}
	}
	coord, cerr := coordinate.NewModuleCoordinate(path, version)
	if cerr != nil {
		return ports.CallGraphSummary{}, false, fmt.Errorf("callgraph record %s@%s names no module: %w", path, version, cerr)
	}
	served, found, gerr := s.GetCallGraphRecord(ctx, coord, pipeline)
	if errors.As(gerr, new(*recordseal.NothingServable)) {
		// Every generation was set aside and named by the read; the listing
		// keeps its other rows.
		return ports.CallGraphSummary{}, false, nil
	}
	if errors.Is(gerr, ports.ErrCallGraphConflict) {
		// Reported on the row, not raised as the list's error: see the comment
		// on CallGraphSummary.Conflict.
		return ports.CallGraphSummary{ModulePath: path, ModuleVersion: version, PipelineVersion: pipeline, Conflict: gerr}, true, nil
	}
	if gerr != nil || !found {
		return ports.CallGraphSummary{}, false, gerr
	}
	return ports.CallGraphSummary{
		ModulePath:      path,
		ModuleVersion:   version,
		PipelineVersion: pipeline,
		Algorithm:       served.Algorithm,
		OverallStatus:   served.OverallStatus,
		Completeness:    served.Completeness,
		AnalysisSource:  served.AnalysisSource,
		NodeCount:       served.NodeCount,
		EdgeCount:       served.EdgeCount,
		ExtractedAt:     served.ExtractedAt.UTC(),
		ContentHash:     served.ContentHash,
	}, true, nil
}

// ListCallGraphCoordinates returns one entry per analysed (module, version,
// pipeline version), read entirely from columns.
//
// It composes nothing, and that is its whole point. ListCallGraphRecords answers
// "what does the served generation say", so for every coordinate holding more
// than one generation it composes — which decodes each generation's blob and
// reconstructs its entire edge set from callgraph_edges to read eight scalar
// fields off the winner. On a ledger of 40M edge rows that is a minute of work
// per listing, and a caller/callee query performs the listing two to four times
// before it looks at a single edge.
//
// AnyPartial and AnyBelowFull are the only content facts the columns can prove
// ABOUT THE SERVED GENERATION. They are deliberately one-way: see
// ports.CallGraphCoordinate. Every generation's own counts and status are
// carried alongside them, per row, unattributed to any winner —
// GenerationsDiffer says whether those rows agree with one another, which is a
// fact about the coordinate's history and about no single generation.
func (s *Store) ListCallGraphCoordinates(ctx context.Context, filter ports.CallGraphFilter) ([]ports.CallGraphCoordinate, error) {
	q := `SELECT module_path, module_version, pipeline_version, overall_status, completeness,
	             algorithm, analysis_source, node_count, edge_count, extracted_at, content_hash,
	             analyser
	      FROM callgraph_records`
	q, args := appendCallGraphFilter(q, filter)
	// The same order ListCallGraphRecords uses, so a caller that swaps one listing
	// for the other sees the coordinates in the same sequence.
	q += " ORDER BY julianday(extracted_at) DESC, rowid DESC"

	rows, err := s.db.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("listing callgraph coordinates: %w", err)
	}

	type generationKey struct{ path, version, pipeline string }
	seen := map[generationKey]int{}
	out := make([]ports.CallGraphCoordinate, 0)

	for rows.Next() {
		var k generationKey
		var status int
		var completeness, algo, source, extractedAt, analyser string
		var gen ports.CallGraphGeneration
		if serr := rows.Scan(&k.path, &k.version, &k.pipeline, &status, &completeness,
			&algo, &source, &gen.NodeCount, &gen.EdgeCount, &extractedAt, &gen.ContentHash,
			&analyser); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, fmt.Errorf("scanning callgraph coordinate: %w", serr)
		}
		t, perr := time.Parse(time.RFC3339, extractedAt)
		if perr != nil {
			_ = rows.Close() //nolint:errcheck // returning the parse error
			return nil, fmt.Errorf("parsing extracted_at %q: %w", extractedAt, perr)
		}
		// A column value naming no known provenance stops the listing, exactly as it
		// stops decodeRecord. Only the write leg and the back-fill write here, and
		// both write a provenance; reading a third value as "not recorded" would
		// silently drop a claim the store is carrying.
		id, aerr := domain2.ParseAnalyserColumn(analyser)
		if aerr != nil {
			_ = rows.Close() //nolint:errcheck // returning the parse error
			return nil, fmt.Errorf("reading the analyser of record %s: %w", gen.ContentHash, aerr)
		}
		gen.Analyser = id
		gen.ExtractedAt = t.UTC()
		gen.Algorithm = domain2.CallGraphAlgorithm(algo)
		gen.OverallStatus = domain2.CallGraphStatus(status)
		gen.Completeness = domain2.CompletenessLevel(completeness)
		gen.AnalysisSource = domain2.AnalysisSource(source)

		idx, known := seen[k]
		if !known {
			idx = len(out)
			seen[k] = idx
			out = append(out, ports.CallGraphCoordinate{
				ModulePath: k.path, ModuleVersion: k.version, PipelineVersion: k.pipeline,
			})
		}
		out[idx].Generations = append(out[idx].Generations, gen)
		// Compared against the coordinate's first-seen generation, so one pass over
		// the rows settles it: a generation that agrees with the first agrees with
		// every generation the first agreed with.
		if !gen.StatesTheSame(out[idx].Generations[0]) {
			out[idx].GenerationsDiffer = true
		}
		if gen.OverallStatus == domain2.CallGraphStatusPartial {
			out[idx].AnyPartial = true
		}
		// Read through the domain's own predicate rather than compared to a literal
		// in SQL: the ladder is one rule, and a second statement of it in the query
		// text would drift from it.
		if gen.Completeness != domain2.CompletenessUnknown && !gen.Completeness.IsBuiltWithBodies() {
			out[idx].AnyBelowFull = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, fmt.Errorf("iterating callgraph coordinates: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("closing callgraph coordinate rows: %w", err)
	}

	return pageCoordinates(out, filter.Limit, filter.Offset), nil
}

// appendCallGraphFilter appends the WHERE clause filter asks for to q,
// returning the query and its arguments.
func appendCallGraphFilter(q string, filter ports.CallGraphFilter) (string, []any) {
	var args []any
	var where []string
	if filter.ModulePath != "" {
		where = append(where, "module_path = ?")
		args = append(args, filter.ModulePath)
	}
	if filter.PipelineVersion != "" {
		where = append(where, "pipeline_version = ?")
		args = append(args, filter.PipelineVersion)
	}
	if filter.AnalysisSource != domain2.AnalysisSourceUnrecorded {
		where = append(where, "analysis_source = ?")
		args = append(args, string(filter.AnalysisSource))
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	return q, args
}

// pageCoordinates applies the caller's limit and offset to the collapsed list,
// on the same terms pageSummaries does: they count coordinates, not rows.
func pageCoordinates(coords []ports.CallGraphCoordinate, limit, offset int) []ports.CallGraphCoordinate {
	if offset > 0 {
		if offset >= len(coords) {
			return nil
		}
		coords = coords[offset:]
	}
	if limit > 0 && limit < len(coords) {
		coords = coords[:limit]
	}
	return coords
}

// pageSummaries applies the caller's limit and offset to the collapsed list.
func pageSummaries(sums []ports.CallGraphSummary, limit, offset int) []ports.CallGraphSummary {
	if offset > 0 {
		if offset >= len(sums) {
			return nil
		}
		sums = sums[offset:]
	}
	if limit > 0 && limit < len(sums) {
		sums = sums[:limit]
	}
	return sums
}

// servedContentHash returns the content hash of the record composition serves for
// one coordinate and pipeline version, and whether the ledger holds any.
//
// It is how the satellite is resolved. Edge rows are keyed on the parent
// record's content hash, so "who calls X" is answered by first deciding which
// record answers "what is this module's graph", then taking that record's edges.
// Taking the newest rows for the coordinate instead would be wrong in exactly
// the case the ladder exists for: composition can serve an OLDER record than the
// newest, and then a METADATA_ONLY analysis's edges would be read as though they
// were the complete answer's.
//
// The single-generation case — every module in the store today — is answered
// from the column without decoding a blob, which matters at millions of edge
// rows.
//
// Under a read frame a coordinate held only in other frames reports found with
// an empty hash: its rows exist and none of them answers this read.
func (s *Store) servedContentHash(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, toolchain gotoolchain.Version) (string, bool, error) {
	pred, fargs := frameFilter(s.readFrame)
	q := `SELECT content_hash FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?` + pred + `
LIMIT 2`
	rows, err := s.db.DB().QueryContext(ctx, q, append([]any{coord.Path(), coord.Version(), pipelineVersion}, fargs...)...)
	if err != nil {
		return "", false, fmt.Errorf("querying callgraph generations for %s: %w", coord, err)
	}
	var hashes []string
	for rows.Next() {
		var h string
		if serr := rows.Scan(&h); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return "", false, fmt.Errorf("scanning callgraph generation hash: %w", serr)
		}
		hashes = append(hashes, h)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return "", false, fmt.Errorf("iterating callgraph generations: %w", cerr)
	}
	if cerr := rows.Close(); cerr != nil {
		return "", false, fmt.Errorf("closing callgraph generation rows: %w", cerr)
	}

	switch len(hashes) {
	case 0:
		if s.readFrame.IsZero() {
			return "", false, nil
		}
		held, herr := s.pipelinesHeld(ctx, coord)
		return "", herr == nil && slices.Contains(held, pipelineVersion), herr
	case 1:
		return hashes[0], true, nil
	default:
		served, found, gerr := s.composeFor(ctx, coord, pipelineVersion, domain2.ComposeRequest{ToolchainPreference: toolchain})
		if gerr != nil {
			return "", false, gerr
		}
		return served.ContentHash, found, nil
	}
}

// ForeignModulesBuilt returns the modules OTHER than this one whose packages the
// SERVED record for this coordinate built with bodies, read from the
// denormalised column rather than from the record.
//
// It is the read the answer qualification exists for, and reading the column is
// the whole point of the column. An edge query is answered out of callgraph_edges
// alone; composing the record to learn one small set would pay a decompress, a
// full unmarshal, an edge reconstruction and a seal check for a value that is
// empty on almost every record in the store. Measured before the column: 483 ms
// added to a one-row answer over a 213,828-edge record.
//
// It is keyed on the SERVED generation, through the same resolution the edge
// query itself uses, because the rows being qualified are that generation's rows.
// The single-generation case — every module in the store today — costs two
// indexed column reads and decodes nothing.
//
// A coordinate the ledger does not hold reports no modules and found=false. That
// is not the same statement as an empty set, and the caller must not read it as
// one: nothing was consulted.
func (s *Store) ForeignModulesBuilt(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string, toolchain gotoolchain.Version) ([]domain2.ForeignModule, bool, error) {
	// The DISTINCT values across every generation, capped at two, before any
	// generation is chosen. It is the one-way gate AnyPartial and AnyBelowFull are
	// built on, applied to a column instead of a flag: when every generation
	// states the SAME set, whichever one composition serves states that set, so
	// the answer is known without deciding which one that is.
	//
	// Without it a coordinate with many generations pays a composition here, and
	// those are exactly the coordinates where it hurts. Measured on the
	// maintainer's store: the local working-tree coordinate holds 80 generations,
	// one per ingest, and composing them cost 2,073 ms against 1,710 ms for the
	// same answer before the axis existed.
	pred, fargs := frameFilter(s.readFrame)
	qDistinct := `SELECT DISTINCT foreign_modules_built FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ?` + pred + `
LIMIT 2`
	rows, err := s.db.DB().QueryContext(ctx, qDistinct, append([]any{coord.Path(), coord.Version(), pipelineVersion}, fargs...)...)
	if err != nil {
		return nil, false, fmt.Errorf("querying foreign modules for %s: %w", coord, err)
	}
	var columns []string
	for rows.Next() {
		var c string
		if serr := rows.Scan(&c); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, false, fmt.Errorf("scanning foreign modules for %s: %w", coord, serr)
		}
		columns = append(columns, c)
	}
	if cerr := rows.Err(); cerr != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, false, fmt.Errorf("iterating foreign modules for %s: %w", coord, cerr)
	}
	// Drained and closed before resolving the served generation: the store runs on
	// a single connection, so issuing that query while this result set is still
	// open deadlocks.
	if cerr := rows.Close(); cerr != nil {
		return nil, false, fmt.Errorf("closing foreign module rows: %w", cerr)
	}

	switch len(columns) {
	case 0:
		// Nothing is held for the coordinate. Not an empty set: nothing was
		// consulted, so nothing is claimed.
		return nil, false, nil
	case 1:
		mods, perr := domain2.ParseForeignModulesColumn(columns[0])
		if perr != nil {
			return nil, false, fmt.Errorf("reading the foreign modules of %s: %w", coord, perr)
		}
		return mods, true, nil
	}

	// The generations disagree, so which one answers decides the set, and that is
	// the composition's question. This is the only path that decodes anything, and
	// it is reached only by a coordinate whose generations were built over
	// genuinely different foreign modules.
	hash, found, err := s.servedContentHash(ctx, coord, pipelineVersion, toolchain)
	if errors.As(err, new(*recordseal.NothingServable)) {
		// No generation this build can serve, so none qualifies the answer; the
		// read named what it set aside.
		return nil, false, nil
	}
	if err != nil || !found {
		return nil, false, err
	}
	var column string
	err = s.db.DB().QueryRowContext(ctx,
		`SELECT foreign_modules_built FROM callgraph_records WHERE content_hash = ? LIMIT 1`,
		hash).Scan(&column)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("querying foreign modules for %s: %w", coord, err)
	}
	mods, perr := domain2.ParseForeignModulesColumn(column)
	if perr != nil {
		return nil, false, fmt.Errorf("reading the foreign modules of record %s: %w", hash, perr)
	}
	return mods, true, nil
}

// FindCallers returns all edges where the callee matches symbolID, restricted
// to edges owned by a module in scope (see ports.CallGraphStore).
func (s *Store) FindCallers(ctx context.Context, symbolID string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]ports.CallEdgeRef, error) {
	q := edgesQuery("to_id", "= ?", "from_id", opts.ExcludeTests)
	return s.queryEdges(ctx, q, symbolID, pipelineVersion, scope, opts.Toolchain)
}

// FindCallees returns all edges where the caller matches symbolID, restricted
// to edges owned by a module in scope (see ports.CallGraphStore).
func (s *Store) FindCallees(ctx context.Context, symbolID string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]ports.CallEdgeRef, error) {
	q := edgesQuery("from_id", "= ?", "to_id", opts.ExcludeTests)
	return s.queryEdges(ctx, q, symbolID, pipelineVersion, scope, opts.Toolchain)
}

// edgesQuery is the edge read FindCallers, FindCallees and frontierEdges run:
// matchCol is compared by match (`= ?` or an IN list), and orderCol sorts last.
// Both columns are literals from those callers, never query input.
func edgesQuery(matchCol, match, orderCol string, excludeTests bool) string {
	q := `SELECT DISTINCT record_content_hash, from_module, from_version, pipeline_version,
	                   from_id, to_id, confidence, is_test, kind
	            FROM callgraph_edges
	            WHERE ` + matchCol + ` ` + match + ` AND pipeline_version = ?`
	if excludeTests {
		q += ` AND is_test = 0`
	}
	return q + ` ORDER BY from_module, from_version, ` + orderCol
}

// FindCallersOfEach returns every edge whose callee is any of symbolIDs
// (see ports.CallGraphFrontierFinder).
func (s *Store) FindCallersOfEach(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]ports.CallEdgeRef, error) {
	return s.frontierEdges(ctx, "to_id", "from_id", symbolIDs, pipelineVersion, scope, opts)
}

// FindCalleesOfEach returns every edge whose caller is any of symbolIDs
// (see ports.CallGraphFrontierFinder).
func (s *Store) FindCalleesOfEach(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]ports.CallEdgeRef, error) {
	return s.frontierEdges(ctx, "from_id", "to_id", symbolIDs, pipelineVersion, scope, opts)
}

// frontierEdges is FindCallers/FindCallees with the equality on the matched
// endpoint widened to a set: `to_id = ?` becomes `to_id IN (?, ?, …)`, against
// the same index, with everything after it unchanged.
//
// The larger saving is not the statement count but servedEdges running once over
// every row: it memoises which generation serves a module per call, so resolving
// per symbol re-composed the same coordinate's generations for every symbol in
// the level, and that composition dominates on a coordinate with many
// generations.
//
// matchCol and orderCol are literals from the two callers above, never query
// input; the symbol ids are bound parameters.
func (s *Store) frontierEdges(ctx context.Context, matchCol, orderCol string, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]ports.CallEdgeRef, error) {
	// Distinct, because the per-symbol fallback would answer a repeated id twice
	// and this answers it once; the two routes have to agree.
	seen := make(map[string]bool, len(symbolIDs))
	ids := make([]string, 0, len(symbolIDs))
	for _, id := range symbolIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		// No symbols has an answer — no edges — and returning here also keeps
		// `IN ()`, a syntax error, from ever being built.
		return nil, nil
	}

	// SQLite caps a statement's bound parameters (999 by default), so a wide
	// frontier is chunked, as the walk store chunks for the same reason. Well
	// under the cap, with room for the pipeline-version parameter beside it.
	const chunk = 400
	var candidates []edgeCandidate
	for start := 0; start < len(ids); start += chunk {
		end := min(start+chunk, len(ids))
		batch := ids[start:end]
		args := make([]any, 0, len(batch)+1)
		placeholders := make([]string, len(batch))
		for i, id := range batch {
			args = append(args, id)
			placeholders[i] = "?"
		}
		args = append(args, pipelineVersion)

		q := edgesQuery(matchCol, `IN (`+strings.Join(placeholders, ",")+`)`, orderCol, opts.ExcludeTests)

		batchCandidates, err := s.edgeCandidates(ctx, q, args, scope)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, batchCandidates...)
	}

	// Over every chunk together, not once per chunk: the modules repeat across
	// chunks, and resolving per chunk would put back a smaller copy of the cost
	// this method exists to remove.
	return s.servedEdges(ctx, candidates, pipelineVersion, opts.Toolchain)
}

// DependencyDispatchOf reads the dependency dispatch rows of symbolIDs, keeping
// those of each module's served record (see ports.CallGraphDispatchReader). A
// module whose generations conflict contributes nothing here; the edge query
// beside it is what reports the conflict.
func (s *Store) DependencyDispatchOf(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, toolchain gotoolchain.Version) (map[string]string, error) {
	rows, err := s.dispatchRows(ctx, symbolIDs, pipelineVersion, scope)
	if err != nil {
		return nil, err
	}
	served := map[string]string{}
	out := map[string]string{}
	for _, r := range rows {
		key := r.path + "@" + r.version
		hash, resolved := served[key]
		if !resolved {
			if hash, err = s.dispatchServedHash(ctx, r.path, r.version, pipelineVersion, toolchain); err != nil {
				return nil, err
			}
			served[key] = hash
		}
		if hash != "" && r.hash == hash {
			out[r.node] = r.detail
		}
	}
	return out, nil
}

// dispatchRow is one row of callgraph_dependency_dispatch.
type dispatchRow struct{ hash, path, version, node, detail string }

// dispatchServedHash is the served generation's hash, and "" for a module
// whose generations conflict or none of which this build can serve.
func (s *Store) dispatchServedHash(ctx context.Context, path, version, pipelineVersion string, toolchain gotoolchain.Version) (string, error) {
	coord, err := coordinate.NewModuleCoordinate(path, version)
	if err != nil {
		return "", fmt.Errorf("dependency dispatch row %s@%s names no module: %w", path, version, err)
	}
	h, _, err := s.servedContentHash(ctx, coord, pipelineVersion, toolchain)
	if errors.Is(err, ports.ErrCallGraphConflict) || errors.As(err, new(*recordseal.NothingServable)) {
		return "", nil
	}
	return h, err
}

// dispatchQuery reads the dispatch rows of n node ids at one pipeline version.
func dispatchQuery(n int) string {
	return `SELECT record_content_hash, module_path, module_version, node_id, detail
FROM callgraph_dependency_dispatch
WHERE node_id IN (` + strings.TrimSuffix(strings.Repeat("?,", n), ",") + `) AND pipeline_version = ?`
}

// dispatchRows reads the in-scope rows of symbolIDs at pipelineVersion.
func (s *Store) dispatchRows(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet) ([]dispatchRow, error) {
	var rows []dispatchRow
	ids := slices.Compact(slices.Sorted(slices.Values(symbolIDs)))
	const chunk = 400
	for start := 0; start < len(ids); start += chunk {
		batch := ids[start:min(start+chunk, len(ids))]
		args := make([]any, 0, len(batch)+1)
		for _, id := range batch {
			args = append(args, id)
		}
		args = append(args, pipelineVersion)
		rs, err := s.db.DB().QueryContext(ctx, dispatchQuery(len(batch)), args...)
		if err != nil {
			return nil, fmt.Errorf("querying dependency dispatch: %w", err)
		}
		for rs.Next() {
			var r dispatchRow
			if serr := rs.Scan(&r.hash, &r.path, &r.version, &r.node, &r.detail); serr != nil {
				_ = rs.Close() //nolint:errcheck // returning the scan error
				return nil, fmt.Errorf("scanning dependency dispatch: %w", serr)
			}
			if scope.ContainsPathVersion(r.path, r.version) {
				rows = append(rows, r)
			}
		}
		if err := rs.Err(); err != nil {
			_ = rs.Close() //nolint:errcheck // returning the iteration error
			return nil, fmt.Errorf("iterating dependency dispatch: %w", err)
		}
		// Closed before resolving the served generation: one connection.
		if err := rs.Close(); err != nil {
			return nil, fmt.Errorf("closing dependency dispatch rows: %w", err)
		}
	}
	return rows, nil
}

// SupersededCallerHolders names the coordinates holding an edge into any of
// symbolIDs at another pipeline (see ports.CallGraphUnservedReader).
func (s *Store) SupersededCallerHolders(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]coordinate.ModuleCoordinate, error) {
	return s.supersededHolders(ctx, "to_id", symbolIDs, pipelineVersion, scope, opts)
}

// SupersededCalleeHolders names the coordinates holding an edge out of any of
// symbolIDs at another pipeline (see ports.CallGraphUnservedReader).
func (s *Store) SupersededCalleeHolders(ctx context.Context, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]coordinate.ModuleCoordinate, error) {
	return s.supersededHolders(ctx, "from_id", symbolIDs, pipelineVersion, scope, opts)
}

// supersededHolders reads the same index as frontierEdges, chunked the same
// way. matchCol is a literal from the two callers above, never query input.
func (s *Store) supersededHolders(ctx context.Context, matchCol string, symbolIDs []string, pipelineVersion string, scope coordinate.ModuleSet, opts ports.EdgeQueryOptions) ([]coordinate.ModuleCoordinate, error) {
	const chunk = 400
	seen := map[coordinate.ModuleCoordinate]bool{}
	var out []coordinate.ModuleCoordinate
	for start := 0; start < len(symbolIDs); start += chunk {
		batch := symbolIDs[start:min(start+chunk, len(symbolIDs))]
		args := make([]any, 0, len(batch)+1)
		for _, id := range batch {
			args = append(args, id)
		}
		args = append(args, pipelineVersion)
		q := `SELECT DISTINCT from_module, from_version FROM callgraph_edges
WHERE ` + matchCol + ` IN (` + strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",") + `) AND pipeline_version <> ?`
		if opts.ExcludeTests {
			q += ` AND is_test = 0`
		}
		coords, err := s.holderRows(ctx, q, args, scope)
		if err != nil {
			return nil, err
		}
		for _, c := range coords {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	sortCoordinates(out)
	return out, nil
}

// holderRows runs one holder statement and returns its in-scope coordinates.
func (s *Store) holderRows(ctx context.Context, q string, args []any, scope coordinate.ModuleSet) ([]coordinate.ModuleCoordinate, error) {
	rows, err := s.db.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("querying superseded callgraph edges: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only; Err is checked below
	var out []coordinate.ModuleCoordinate
	for rows.Next() {
		var path, version string
		if serr := rows.Scan(&path, &version); serr != nil {
			return nil, fmt.Errorf("scanning superseded callgraph edge: %w", serr)
		}
		if !scope.ContainsPathVersion(path, version) {
			continue
		}
		c, cerr := coordinate.NewModuleCoordinate(path, version)
		if cerr != nil {
			return nil, fmt.Errorf("callgraph edge row %s@%s names no module: %w", path, version, cerr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating superseded callgraph edges: %w", err)
	}
	return out, nil
}

// UnservedCoordinates returns those of coords with no generation at
// pipelineVersion (see ports.CallGraphUnservedReader). Each coordinate is two
// reads on callgraph_records_generation_idx at most; no blob is decoded.
func (s *Store) UnservedCoordinates(ctx context.Context, coords []coordinate.ModuleCoordinate, pipelineVersion string) ([]ports.UnservedCoordinate, error) {
	sorted := append([]coordinate.ModuleCoordinate(nil), coords...)
	sortCoordinates(sorted)
	var out []ports.UnservedCoordinate
	for i, c := range sorted {
		if i > 0 && sorted[i-1] == c {
			continue
		}
		pipelines, err := s.pipelinesHeld(ctx, c)
		if err != nil {
			return nil, err
		}
		u := ports.UnservedCoordinate{Coordinate: c, Pipelines: pipelines}
		if slices.Contains(pipelines, pipelineVersion) {
			// Held at this pipeline: unserved only when no generation is the read's
			// frame, which the frame columns say without decoding a blob.
			if u.Frames, err = s.otherFramesHeld(ctx, c, pipelineVersion); err != nil {
				return nil, err
			}
			if len(u.Frames) == 0 {
				continue
			}
		}
		if c.IsLocal() && len(pipelines) > 0 {
			if u.AnalysisRoot, err = s.newestAnalysisRoot(ctx, c); err != nil {
				return nil, err
			}
		}
		out = append(out, u)
	}
	return out, nil
}

// otherFramesHeld lists the frames c's generations at pipelineVersion were
// extracted under when none is the read frame, nil when one is or no read frame
// is set.
func (s *Store) otherFramesHeld(ctx context.Context, c coordinate.ModuleCoordinate, pipelineVersion string) ([]domain2.BuildFrame, error) {
	if s.readFrame.IsZero() {
		return nil, nil
	}
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT DISTINCT goos, goarch, goarm, tinygo_target FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND pipeline_version = ? ORDER BY goos, goarch, goarm, tinygo_target`,
		c.Path(), c.Version(), pipelineVersion)
	if err != nil {
		return nil, fmt.Errorf("querying the frames held for %s: %w", c, err)
	}
	defer rows.Close() //nolint:errcheck // read-only; Err is checked below
	var out []domain2.BuildFrame
	for rows.Next() {
		var f domain2.BuildFrame
		if serr := rows.Scan(&f.GOOS, &f.GOARCH, &f.GOARM, &f.TinyGoTarget); serr != nil {
			return nil, fmt.Errorf("scanning the frames held for %s: %w", c, serr)
		}
		if domain2.SameFrame(f, s.readFrame) {
			return nil, nil
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating the frames held for %s: %w", c, err)
	}
	return out, nil
}

// pipelinesHeld lists the pipeline versions c holds call graphs at, oldest
// first.
func (s *Store) pipelinesHeld(ctx context.Context, c coordinate.ModuleCoordinate) ([]string, error) {
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT DISTINCT pipeline_version FROM callgraph_records WHERE module_path = ? AND module_version = ?`,
		c.Path(), c.Version())
	if err != nil {
		return nil, fmt.Errorf("querying the pipelines held for %s: %w", c, err)
	}
	defer rows.Close() //nolint:errcheck // read-only; Err is checked below
	var out []string
	for rows.Next() {
		var p string
		if serr := rows.Scan(&p); serr != nil {
			return nil, fmt.Errorf("scanning the pipelines held for %s: %w", c, serr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating the pipelines held for %s: %w", c, err)
	}
	slices.SortFunc(out, versionorder.ComparePipelineVersions)
	return out, nil
}

// newestAnalysisRoot is the working tree the newest generation of c naming one
// records, empty when none does.
func (s *Store) newestAnalysisRoot(ctx context.Context, c coordinate.ModuleCoordinate) (string, error) {
	var root string
	err := s.db.DB().QueryRowContext(ctx,
		`SELECT analysis_root FROM callgraph_records
WHERE module_path = ? AND module_version = ? AND analysis_root <> ''
ORDER BY julianday(extracted_at) DESC, rowid DESC LIMIT 1`,
		c.Path(), c.Version()).Scan(&root)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("querying the working tree of %s: %w", c, err)
	}
	return root, nil
}

// sortCoordinates orders coordinates by path, then version text.
func sortCoordinates(cs []coordinate.ModuleCoordinate) {
	slices.SortFunc(cs, func(a, b coordinate.ModuleCoordinate) int {
		if c := strings.Compare(a.Path(), b.Path()); c != 0 {
			return c
		}
		return strings.Compare(a.Version(), b.Version())
	})
}

// queryEdges is the single-symbol edge query: the rows for one symbol, narrowed
// to the generation that serves each.
//
// Scope is filtered in Go rather than in SQL because a build's version set is a
// list of pairs, not a range: as a WHERE clause it is one bound parameter per
// module, and a full-depth walk can hold thousands. The queries are driven by an
// index on the symbol ID, so the rows to filter are few.
func (s *Store) queryEdges(ctx context.Context, q, symbolID, pipelineVersion string, scope coordinate.ModuleSet, toolchain gotoolchain.Version) ([]ports.CallEdgeRef, error) {
	candidates, err := s.edgeCandidates(ctx, q, []any{symbolID, pipelineVersion}, scope)
	if err != nil {
		return nil, err
	}
	return s.servedEdges(ctx, candidates, pipelineVersion, toolchain)
}

// edgeCandidates runs one edge statement and returns the in-scope rows, still
// paired with the record each belongs to. Resolving WHICH generation serves them
// is left to servedEdges: a frontier query issues several statements and must
// resolve them together, or it pays that resolution once per chunk for the same
// modules. args binds q's placeholders in order.
func (s *Store) edgeCandidates(ctx context.Context, q string, args []any, scope coordinate.ModuleSet) ([]edgeCandidate, error) {
	rows, err := s.db.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("querying callgraph edges: %w", err)
	}

	var candidates []edgeCandidate
	for rows.Next() {
		var c edgeCandidate
		var conf, kind string
		if serr := rows.Scan(
			&c.recordHash,
			&c.ref.ModulePath, &c.ref.ModuleVersion, &c.ref.PipelineVersion,
			&c.ref.FromID, &c.ref.ToID, &conf, &c.ref.IsTest, &kind,
		); serr != nil {
			_ = rows.Close() //nolint:errcheck // returning the scan error
			return nil, fmt.Errorf("scanning callgraph edge ref: %w", serr)
		}
		if !scope.ContainsPathVersion(c.ref.ModulePath, c.ref.ModuleVersion) {
			continue
		}
		// Normalise any legacy vocabulary lingering in the table so query
		// consumers only ever see the current confidence tags.
		c.ref.Confidence, _ = domain2.MigrateConfidence(conf)
		c.ref.Kind = domain2.EdgeKind(kind)
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close() //nolint:errcheck // returning the iteration error
		return nil, fmt.Errorf("iterating callgraph edge refs: %w", err)
	}
	// Closed before the caller resolves the served generation: the store runs on
	// one connection, and querying while this result set is open deadlocks.
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("closing callgraph edge rows: %w", err)
	}

	return candidates, nil
}

// edgeCandidate is one edge row together with the record it belongs to.
type edgeCandidate struct {
	recordHash string
	ref        ports.CallEdgeRef
}

// servedEdges keeps the candidate rows belonging to the record composition
// serves for their module, and drops the rest.
//
// This is the read half of the satellite rekey. Without it a module holding two
// generations returns each edge once per generation, and — worse — a
// METADATA_ONLY analysis's edges would be indistinguishable from a
// BUILT_WITH_BODIES one's, which is the distinction the whole composition ladder
// is built on.
//
// A module whose records are in conflict is omitted from the result and reported
// alongside it, rather than failing the whole query: a caller/callee lookup spans
// every module in the store, so one disputed module must not delete every correct
// answer. Callers get the refs AND a non-nil error, so nothing is dropped
// silently.
func (s *Store) servedEdges(ctx context.Context, candidates []edgeCandidate, pipelineVersion string, toolchain gotoolchain.Version) ([]ports.CallEdgeRef, error) {
	type moduleKey struct{ path, version string }
	served := map[moduleKey]string{}
	var conflicts []error

	out := make([]ports.CallEdgeRef, 0, len(candidates))
	for _, c := range candidates {
		k := moduleKey{c.ref.ModulePath, c.ref.ModuleVersion}
		hash, resolved := served[k]
		if !resolved {
			coord, cerr := coordinate.NewModuleCoordinate(k.path, k.version)
			if cerr != nil {
				return nil, fmt.Errorf("callgraph edge row %s@%s names no module: %w", k.path, k.version, cerr)
			}
			h, found, herr := s.servedContentHash(ctx, coord, pipelineVersion, toolchain)
			switch {
			case errors.Is(herr, ports.ErrCallGraphConflict):
				conflicts = append(conflicts, herr)
				h = ""
			case errors.As(herr, new(*recordseal.NothingServable)):
				// Omitted as a disputed module is; the read named what it set aside.
				h = ""
			case herr != nil:
				return nil, herr
			case !found:
				// An edge row whose parent record is not in the ledger. The write path
				// inserts both in one transaction and neither is ever deleted, so this
				// cannot arise from a completed write; reporting it is the only way it
				// does not become a silently short answer.
				return nil, fmt.Errorf("callgraph edge row for %s@%s at pipeline %s has no record in the ledger",
					k.path, k.version, pipelineVersion)
			}
			hash = h
			served[k] = h
		}
		if hash == "" || c.recordHash != hash {
			continue
		}
		out = append(out, c.ref)
	}
	if len(conflicts) > 0 {
		// The summary counts what was withheld and the conflicts name it; the
		// sentinel rides along without adding its own sentence. See markConflict.
		return out, markConflict(fmt.Errorf("%d module(s) omitted: %w",
			len(conflicts), errors.Join(conflicts...)))
	}
	return out, nil
}

// Ensure Store implements ports.CallGraphStore and the optional ledger reads at
// compile time.
var (
	_ ports.CallGraphStore            = (*Store)(nil)
	_ ports.CallGraphRecordLister     = (*Store)(nil)
	_ ports.CallGraphCoordinateLister = (*Store)(nil)
	_ ports.CallGraphSourceReader     = (*Store)(nil)
	_ ports.CallGraphWorktreeRouter   = (*Store)(nil)
	_ ports.CallGraphFrontierFinder   = (*Store)(nil)
	_ ports.CallGraphUnservedReader   = (*Store)(nil)
	_ ports.CallGraphDispatchReader   = (*Store)(nil)
	_ ports.CallGraphWriteReporter    = (*Store)(nil)
)
