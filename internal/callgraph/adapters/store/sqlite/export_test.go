package sqlite

import (
	"context"
	"fmt"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/blobcodec"
	domain2 "code.eitanity.com/kanonarion/internal/callgraph/domain"
)

// BackfillCompletenessForTest runs migration 9's Go step against an already-open
// store, so the back-fill can be exercised directly rather than only through a
// migration that has already been applied by the time a test store opens.
func (s *Store) BackfillCompletenessForTest(ctx context.Context) error {
	tx, err := s.db.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck
	if err := backfillCompleteness(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// RetireSyntheticLocalRecordsForTest runs migration 10's Go step against an
// already-open store, so the retirement can be exercised directly rather than
// only through a migration that has already been applied by the time a test store
// opens.
func (s *Store) RetireSyntheticLocalRecordsForTest(ctx context.Context) error {
	tx, err := s.db.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck
	if err := retireSyntheticLocalRecords(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// SeedPreFieldRowForTest inserts a record the way a build that predates the
// write-leg guards would have, so a migration test can meet a row exactly as it
// exists in an upgraded store. It bypasses PutCallGraphRecord's refusals on
// purpose: those guards are what the stranded rows predate.
func (s *Store) SeedPreFieldRowForTest(ctx context.Context, r domain2.CallGraphRecord) error {
	var h domain2.CallGraphRecordHasher
	rBlob := r
	rBlob.Edges = nil
	raw, err := h.Marshal(rBlob)
	if err != nil {
		return fmt.Errorf("marshalling: %w", err)
	}
	if _, err := s.db.DB().ExecContext(ctx, `
INSERT INTO callgraph_records (module_path, module_version, pipeline_version, algorithm,
    overall_status, completeness, analysis_source, worktree_digest, node_count, edge_count,
    extracted_at, content_hash, serialised)
VALUES (?,?,?,?,?,?,'','',?,?,?,?,?)`,
		r.Coordinate.Path(), r.Coordinate.Version(), r.PipelineVersion, string(r.Algorithm),
		int(r.OverallStatus), string(r.Completeness), r.NodeCount, r.EdgeCount,
		r.ExtractedAt.UTC().Format(time.RFC3339), r.ContentHash, blobcodec.Encode(raw),
	); err != nil {
		return fmt.Errorf("seeding record: %w", err)
	}
	for _, e := range r.Edges {
		if _, err := s.db.DB().ExecContext(ctx, `
INSERT OR IGNORE INTO callgraph_edges (record_content_hash, from_module, from_version,
    pipeline_version, from_id, to_id, confidence, call_site_file, call_site_line,
    reflect_dispatch, is_test)
VALUES (?,?,?,?,?,?,?,?,?,0,0)`,
			r.ContentHash, r.Coordinate.Path(), r.Coordinate.Version(), r.PipelineVersion,
			e.FromID, e.ToID, string(e.Confidence), e.CallSite.File, e.CallSite.Line,
		); err != nil {
			return fmt.Errorf("seeding edge: %w", err)
		}
	}
	return nil
}

// CorruptSerialisedBlobsForTest replaces every record's serialised blob with
// bytes no decoder accepts.
//
// It is a fault seam, not a fixture: a read that decodes the blob fails loudly
// afterwards, so "this listing decodes nothing" becomes something a test can
// establish rather than time. Timing cannot settle it — on a small store the
// decode is free, and on a fast machine the defect passes.
func (s *Store) CorruptSerialisedBlobsForTest(ctx context.Context) error {
	if _, err := s.db.DB().ExecContext(ctx,
		`UPDATE callgraph_records SET serialised = ?`, []byte("not a record")); err != nil {
		return fmt.Errorf("corrupting serialised blobs: %w", err)
	}
	return nil
}

// HideEdgeTableForTest renames callgraph_edges out of the way, so any read that
// touches an edge row fails with "no such table" instead of quietly costing the
// reconstruction this store exists to avoid paying for a listing.
func (s *Store) HideEdgeTableForTest(ctx context.Context) error {
	if _, err := s.db.DB().ExecContext(ctx,
		`ALTER TABLE callgraph_edges RENAME TO callgraph_edges_hidden`); err != nil {
		return fmt.Errorf("hiding the edge table: %w", err)
	}
	return nil
}

// BackfillAnalyserForTest runs migration 15's Go step against an already-open
// store, so the back-fill can be exercised directly rather than only through a
// migration that has already been applied by the time a test store opens.
func (s *Store) BackfillAnalyserForTest(ctx context.Context) error {
	tx, err := s.db.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck
	if err := backfillAnalyser(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// SetAnalyserColumnForTest writes the analyser column of the row addressed by a
// content hash, bypassing the write leg. It is how a test seeds the population a
// migration or a composed read meets: two generations of one coordinate built by
// different analysers, or a row whose column no reader can parse.
func (s *Store) SetAnalyserColumnForTest(ctx context.Context, contentHash, value string) error {
	res, err := s.db.DB().ExecContext(ctx,
		`UPDATE callgraph_records SET analyser = ? WHERE content_hash = ?`, value, contentHash)
	if err != nil {
		return fmt.Errorf("setting the analyser column: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("counting rows set: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no record at content hash %s", contentHash)
	}
	return nil
}

// AnalyserColumnsForTest returns every row's content hash and analyser column,
// so a test can assert what the store HOLDS rather than what a read projects.
func (s *Store) AnalyserColumnsForTest(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.DB().QueryContext(ctx, `SELECT content_hash, analyser FROM callgraph_records`)
	if err != nil {
		return nil, fmt.Errorf("reading analyser columns: %w", err)
	}
	defer func() { _ = rows.Close() }() //nolint:errcheck
	out := map[string]string{}
	for rows.Next() {
		var hash, analyser string
		if serr := rows.Scan(&hash, &analyser); serr != nil {
			return nil, fmt.Errorf("scanning analyser column: %w", serr)
		}
		out[hash] = analyser
	}
	if cerr := rows.Err(); cerr != nil {
		return nil, fmt.Errorf("iterating analyser columns: %w", cerr)
	}
	return out, nil
}

// SeedDatedRowForTest inserts a minimal record row at a chosen extraction date
// with an empty analyser column, the way every row written before migration 15
// exists. It is how the back-fill is measured against a population rather than
// against one row.
func (s *Store) SeedDatedRowForTest(ctx context.Context, r domain2.CallGraphRecord) error {
	var h domain2.CallGraphRecordHasher
	rBlob := r
	rBlob.Edges = nil
	raw, err := h.Marshal(rBlob)
	if err != nil {
		return fmt.Errorf("marshalling: %w", err)
	}
	if _, err := s.db.DB().ExecContext(ctx, `
INSERT INTO callgraph_records (module_path, module_version, pipeline_version, algorithm,
    overall_status, completeness, analysis_source, worktree_digest, node_count, edge_count,
    extracted_at, content_hash, serialised)
VALUES (?,?,?,?,?,?,'','',?,?,?,?,?)`,
		r.Coordinate.Path(), r.Coordinate.Version(), r.PipelineVersion, string(r.Algorithm),
		int(r.OverallStatus), string(r.Completeness), r.NodeCount, r.EdgeCount,
		r.ExtractedAt.UTC().Format(time.RFC3339), r.ContentHash, blobcodec.Encode(raw),
	); err != nil {
		return fmt.Errorf("seeding dated record: %w", err)
	}
	return nil
}

// BackfillForeignModulesBuiltForTest runs migration 16's Go step against an
// already-open store, so the back-fill can be exercised directly rather than only
// through a migration that has already been applied by the time a test store
// opens.
func (s *Store) BackfillForeignModulesBuiltForTest(ctx context.Context) error {
	tx, err := s.db.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck
	if err := backfillForeignModulesBuilt(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// ForeignModulesColumnsForTest returns every row's content hash and
// foreign_modules_built column, so a test can assert what the store HOLDS rather
// than what a read projects.
func (s *Store) ForeignModulesColumnsForTest(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT content_hash, foreign_modules_built FROM callgraph_records`)
	if err != nil {
		return nil, fmt.Errorf("reading foreign module columns: %w", err)
	}
	defer func() { _ = rows.Close() }() //nolint:errcheck
	out := map[string]string{}
	for rows.Next() {
		var hash, column string
		if serr := rows.Scan(&hash, &column); serr != nil {
			return nil, fmt.Errorf("scanning foreign module column: %w", serr)
		}
		out[hash] = column
	}
	if cerr := rows.Err(); cerr != nil {
		return nil, fmt.Errorf("iterating foreign module columns: %w", cerr)
	}
	return out, nil
}

// ClearForeignModulesColumnForTest blanks every row's foreign_modules_built
// column, reproducing the state migration 16 meets: the ALTER TABLE has run and
// the DEFAULT is in place, but nothing has read a blob yet.
func (s *Store) ClearForeignModulesColumnForTest(ctx context.Context) error {
	if _, err := s.db.DB().ExecContext(ctx,
		`UPDATE callgraph_records SET foreign_modules_built = ''`); err != nil {
		return fmt.Errorf("clearing foreign module columns: %w", err)
	}
	return nil
}

// SetForeignModulesColumnForTest writes the foreign_modules_built column of the
// row addressed by a content hash, bypassing the write leg. It is how a test
// seeds a row whose column no reader can parse.
func (s *Store) SetForeignModulesColumnForTest(ctx context.Context, contentHash, value string) error {
	res, err := s.db.DB().ExecContext(ctx,
		`UPDATE callgraph_records SET foreign_modules_built = ? WHERE content_hash = ?`, value, contentHash)
	if err != nil {
		return fmt.Errorf("setting the foreign modules column: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("counting rows set: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no record at content hash %s", contentHash)
	}
	return nil
}

// SetProgressEveryForTest sets how many edges a record write inserts between
// two progress reports, so a test record need not hold half a million.
func (s *Store) SetProgressEveryForTest(n int) { s.progressEvery = n }

// ProgressEveryForTest reports the interval a store was constructed with.
func (s *Store) ProgressEveryForTest() int { return s.progressEvery }
