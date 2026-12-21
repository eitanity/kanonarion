package application

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"code.eitanity.com/kanonarion/internal/adapters/interrupt"
	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	"code.eitanity.com/kanonarion/internal/coordinate"
	domain2 "code.eitanity.com/kanonarion/internal/example/domain"
	"code.eitanity.com/kanonarion/internal/example/ports"
	"code.eitanity.com/kanonarion/internal/fetch/domain"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
)

// PipelineVersion identifies this release of the example extraction pipeline.
// Bump this constant whenever extraction logic changes to ensure old records
// are not confused with new ones.
const PipelineVersion = "0.3.0"

// oldestWriterGo is the oldest Go a build writing PipelineVersion records could
// be compiled with: the release that introduced it declared go 1.26.4. A stored
// parse failure can be a refusal of newer syntax only above it.
const oldestWriterGo = "go1.26.4"

// ExtractExampleUseCase harvests Example* functions from a module's _test.go
// files and persists an ExampleRecord.
type ExtractExampleUseCase struct {
	facts           fetchports.FactStore
	blobs           fetchports.BlobStore
	examples        ports.ExampleStore
	parser          ports.ExampleParser
	clock           fetchports.Clock
	stopwatch       fetchports.Stopwatch
	pipelineVersion string
	logger          *slog.Logger
	hasher          domain2.ExampleRecordHasher
	audit           ports.AuditSink // optional; nil disables audit emission
	isPrivate       func(path string) bool
}

// Config holds all construction parameters for ExtractExampleUseCase.
type Config struct {
	Facts           fetchports.FactStore
	Blobs           fetchports.BlobStore
	Examples        ports.ExampleStore
	Parser          ports.ExampleParser
	Clock           fetchports.Clock
	Stopwatch       fetchports.Stopwatch
	PipelineVersion string // defaults to PipelineVersion constant
	Logger          *slog.Logger
	// IsPrivate names the module paths GOPRIVATE/GONOPROXY makes private, for
	// the remedy a missing fetch record names. Nil: none is.
	IsPrivate func(path string) bool
}

// NewExtractExampleUseCase constructs an ExtractExampleUseCase from a Config.
func NewExtractExampleUseCase(cfg Config) *ExtractExampleUseCase {
	if cfg.PipelineVersion == "" {
		cfg.PipelineVersion = PipelineVersion
	}
	return &ExtractExampleUseCase{
		facts:           cfg.Facts,
		blobs:           cfg.Blobs,
		examples:        cfg.Examples,
		parser:          cfg.Parser,
		clock:           cfg.Clock,
		stopwatch:       cfg.Stopwatch,
		pipelineVersion: cfg.PipelineVersion,
		logger:          cfg.Logger,
		isPrivate:       cfg.IsPrivate,
	}
}

// WithAudit wires an audit sink so extraction appends one examples_extracted
// event per persisted generation. It is optional — a nil sink (the default)
// disables emission — and returns the receiver for chaining, mirroring the
// other stages' optional-dependency builders.
func (uc *ExtractExampleUseCase) WithAudit(sink ports.AuditSink) *ExtractExampleUseCase {
	uc.audit = sink
	return uc
}

// ExtractRequest is the input to Execute.
type ExtractRequest struct {
	Coordinate coordinate.ModuleCoordinate
	// Force re-extracts even if a record for this pipeline version exists.
	Force bool
}

// ExtractResult is the output of Execute.
type ExtractResult struct {
	Record    domain2.ExampleRecord
	FromCache bool
	// Reused says the extraction ran and came back identical to a generation the
	// ledger already holds, so nothing was appended and Record is that held
	// generation.
	//
	// It is deliberately not FromCache. A cache hit means no extraction happened;
	// this means one did, and its result was already recorded. Reporting them as
	// one fact would tell a reader chasing a stale answer that the tree was never
	// read, when it was.
	Reused bool
}

// Execute runs the example extraction pipeline for the given module.
//
// The module must have been fetched first. If not, ErrModuleNotFetched is
// returned.
//
// Extraction failures (unreadable zip, zip parse errors) are recorded in the
// ExampleRecord with status ExtractionFailed — they do not make Execute return
// an error. Only infrastructure errors (store access, blob I/O) return errors.
func (uc *ExtractExampleUseCase) Execute(ctx context.Context, req ExtractRequest) (_ ExtractResult, retErr error) {
	log := uc.logger.With(
		slog.String("extraction.module.path", req.Coordinate.Path()),
		slog.String("extraction.module.version", req.Coordinate.Version()),
		slog.String("extraction.stage", "example"),
		slog.String("pipeline_version", uc.pipelineVersion),
	)
	lap := uc.stopwatch.Start()
	log.InfoContext(ctx, "example_extract_start")

	defer func() {
		log.InfoContext(ctx, "example_extract_end",
			slog.Int64("extraction.duration_ms", lap.Elapsed().Milliseconds()),
		)
	}()

	factRecord, artefact, err := uc.requireArtefact(ctx, req)
	if err != nil {
		return ExtractResult{}, err
	}

	// A local coordinate (the project-walk root) is never served from cache:
	// the working tree mutates between runs, so its records are recomputed
	// fresh every time.
	if !req.Force && !req.Coordinate.IsLocal() {
		if res, hit, cerr := uc.cachedRecord(ctx, log, req, factRecord); cerr != nil || hit {
			return res, cerr
		}
	}

	zipReader, err := uc.openZip(ctx, req, factRecord)
	if err != nil {
		return ExtractResult{}, err
	}
	defer func() {
		if cerr := zipReader.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("closing blob reader: %w", cerr)
		}
	}()

	record, err := uc.measureExamples(ctx, log, req, zipReader)
	if err != nil {
		return ExtractResult{}, err
	}

	// Stamped on every branch: a failed extraction is still a claim about a
	// specific artefact, and one that cannot say which is unfalsifiable.
	record.ArtefactIdentity = artefact.String()
	record.SourceContentHash = factRecord.ContentHash

	record, err = uc.hasher.SetContentHash(record)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("computing content hash: %w", err)
	}

	// A local coordinate never reached the cache lookup above, so nothing is held
	// to compare against yet. Whether a stored generation may be SERVED and
	// whether one already states this measurement are different questions: the
	// first is answered before the extraction and is always no for a working tree,
	// the second only after it, and asking it is what stops a re-read of an
	// unchanged tree appending its whole example set again.
	if !req.Force {
		if held, ok := uc.identicalGeneration(ctx, log, record); ok {
			log.InfoContext(ctx, "example_remeasured_equal",
				slog.String("overall_status", record.OverallStatus.String()),
				slog.Int("example_count", len(record.Examples)),
				slog.String("content_hash", held.ContentHash),
			)
			return ExtractResult{Record: held, Reused: true}, nil
		}
	}

	if err := uc.examples.PutExampleRecord(ctx, record); err != nil {
		return ExtractResult{}, fmt.Errorf("persisting example record: %w", err)
	}
	log.InfoContext(ctx, "example_record_persisted",
		slog.String("overall_status", record.OverallStatus.String()),
		slog.Int("example_count", len(record.Examples)),
		slog.String("content_hash", record.ContentHash),
	)

	// Assurance log: one examples_extracted event per persisted generation
	// anchors the examples a later adoption or migration answer quotes in the
	// append-only log, not only in the mutable example ledger. The record is
	// written first, so a failed append reports that the write is unlogged — it
	// never undoes it.
	if err := emitExamplesExtracted(uc.audit, record); err != nil {
		return ExtractResult{}, err
	}

	return ExtractResult{Record: record, FromCache: false}, nil
}

// requireArtefact reads the fetch record for req's coordinate and the artefact
// it names, refusing one that names none.
func (uc *ExtractExampleUseCase) requireArtefact(ctx context.Context, req ExtractRequest) (domain.FactRecord, domain.ArtefactIdentity, error) {
	factRecord, err := uc.requireFetchRecord(ctx, req.Coordinate)
	if err != nil {
		return domain.FactRecord{}, domain.ArtefactIdentity{}, err
	}

	// Which bytes this extraction is about, resolved before any work is done so a
	// fetch record that names no artefact fails here rather than after a full
	// parse. This stage always holds a fetch record, so a record it cannot name
	// an artefact for is a fault in the measurement, not a legacy row.
	artefact, err := domain.ArtefactIdentityOf(factRecord)
	if err != nil {
		return domain.FactRecord{}, domain.ArtefactIdentity{}, fmt.Errorf("deriving artefact identity for %s: %w", req.Coordinate, err)
	}
	if artefact.IsZero() {
		return domain.FactRecord{}, domain.ArtefactIdentity{}, fmt.Errorf("fetch record for %s names no artefact: %w", req.Coordinate, domain.ErrZeroIdentity)
	}
	return factRecord, artefact, nil
}

// cachedRecord serves the stored generation when one is eligible to answer;
// hit reports that it did.
func (uc *ExtractExampleUseCase) cachedRecord(ctx context.Context, log *slog.Logger, req ExtractRequest, factRecord domain.FactRecord) (ExtractResult, bool, error) {
	existing, found, cerr := uc.examples.GetExampleRecord(ctx, req.Coordinate, uc.pipelineVersion)
	// A composition refusal says no single stored generation answers this
	// coordinate. Refusing to SERVE that is right; refusing to MEASURE a new
	// answer is not, so it is a cache miss here. Extraction appends, and the
	// ladder decides which generation answers afterwards.
	switch {
	case errors.Is(cerr, ports.ErrExampleConflict):
		log.InfoContext(ctx, "example_cache_conflict_remeasuring",
			slog.String("conflict", cerr.Error()),
		)
	case errors.As(cerr, new(*recordseal.NothingServable)):
		// Every held generation was set aside, and the store named each; this
		// build measures one it can serve.
		log.InfoContext(ctx, "example_cache_set_aside_remeasuring",
			slog.String("reason", cerr.Error()),
		)
	case cerr != nil && !errors.Is(cerr, ports.ErrExampleIntegrity):
		return ExtractResult{}, false, fmt.Errorf("checking example store: %w", cerr)
	}
	switch {
	case found && !domain2.RecordIsCacheable(existing, uc.goDirectiveFor(ctx, existing, factRecord), oldestWriterGo):
		// It may hold files a binary too old for the source could not read;
		// this one measures them rather than serve that record back.
		log.InfoContext(ctx, "example_cache_not_servable_remeasuring")
	case found:
		log.InfoContext(ctx, "example_cache_hit")
		return ExtractResult{Record: existing, FromCache: true}, true, nil
	}
	return ExtractResult{}, false, nil
}

// openZip opens the module zip the fetch record names. The caller closes it.
func (uc *ExtractExampleUseCase) openZip(ctx context.Context, req ExtractRequest, factRecord domain.FactRecord) (io.ReadCloser, error) {
	// The zip is addressed by what it is, not by where some earlier measurement
	// put it, so any store holding the artefact answers.
	zipIdentity, hasZip, err := fetchports.ZipIdentity(factRecord)
	if err != nil {
		return nil, fmt.Errorf("deriving zip address for %s: %w", req.Coordinate, err)
	}
	if !hasZip {
		return nil, fmt.Errorf("%w: %s carries no module zip: %s", ports.ErrModuleNotFetched, req.Coordinate, domain.NotFetchedRemedy(req.Coordinate, uc.isPrivate))
	}
	zipReader, err := uc.blobs.Get(ctx, zipIdentity)
	if err != nil {
		return nil, fmt.Errorf("opening blob %s: %w", factRecord.ContentLocation, fetchports.AttributeBlobTamper(err, req.Coordinate))
	}
	return zipReader, nil
}

// measureExamples reads the module zip and extracts its examples. A failed
// extraction is a record of the failure, not an error.
func (uc *ExtractExampleUseCase) measureExamples(ctx context.Context, log *slog.Logger, req ExtractRequest, zipReader io.Reader) (domain2.ExampleRecord, error) {
	zipData, err := io.ReadAll(zipReader)
	if err != nil {
		return domain2.ExampleRecord{}, fmt.Errorf("reading blob: %w", err)
	}
	log.InfoContext(ctx, "blob_read", slog.Int("zip_bytes", len(zipData)))

	record, extractErr := uc.extractFromZip(ctx, log, req.Coordinate, zipData)
	if interrupt.Cancelled(ctx, extractErr) {
		// Stopped by the run's cancellation: no failed-extraction record is made of it.
		return domain2.ExampleRecord{}, fmt.Errorf("extracting the examples of %s: %w", req.Coordinate, extractErr)
	}
	if extractErr != nil {
		record = domain2.ExampleRecord{
			SchemaVersion:   domain2.ExampleSchemaVersion,
			Ecosystem:       domain.EcosystemGo,
			Coordinate:      req.Coordinate,
			OverallStatus:   domain2.ExampleStatusExtractionFailed,
			FailureDetail:   extractErr.Error(),
			ExtractedAt:     uc.clock.Now().UTC(),
			PipelineVersion: uc.pipelineVersion,
		}
		log.InfoContext(ctx, "example_extraction_failed", slog.String("error", extractErr.Error()))
	}
	return record, nil
}

// identicalGeneration asks the ledger whether it already holds the measurement
// this run has just taken, and reports nothing held when it cannot say.
//
// It never returns an error, and that is the difference between this lookup and
// the cache lookup before the extraction. That one runs before any work and a
// store it cannot read must stop the run. This one runs after: the run holds a
// measurement, appending it is always correct, and refusing to record what was
// measured because an optimisation could not be checked would lose the answer.
// The fault is stated rather than swallowed, so a store that stops answering is
// visible as the extra generations it causes plus the line that says why.
func (uc *ExtractExampleUseCase) identicalGeneration(
	ctx context.Context,
	log *slog.Logger,
	record domain2.ExampleRecord,
) (domain2.ExampleRecord, bool) {
	reader, ok := uc.examples.(ports.IdenticalGenerationReader)
	if !ok {
		return domain2.ExampleRecord{}, false
	}
	held, found, err := reader.IdenticalGeneration(ctx, record)
	if interrupt.Cancelled(ctx, err) {
		// The run was stopped; the write that follows fails on the same
		// cancellation and says so.
		return domain2.ExampleRecord{}, false
	}
	if err != nil {
		log.WarnContext(ctx, "example_held_generation_unreadable_appending",
			slog.String("reason", err.Error()),
		)
		return domain2.ExampleRecord{}, false
	}
	return held, found
}

// goDirectiveFor reads the module's go directive from its fetched go.mod, and
// only for a record with parse failures, the one case the cache rule asks it.
// "" when the go.mod is not held, which the rule reads as no directive.
func (uc *ExtractExampleUseCase) goDirectiveFor(ctx context.Context, r domain2.ExampleRecord, fact domain.FactRecord) (directive string) {
	if len(r.ParseFailures) == 0 {
		return ""
	}
	id, ok, err := fetchports.GoModIdentity(fact)
	if err != nil {
		return uc.goModUnreadable(ctx, fact, "deriving the go.mod address", err)
	}
	if !ok {
		return ""
	}
	rc, err := uc.blobs.Get(ctx, id)
	if err != nil {
		return uc.goModUnreadable(ctx, fact, "opening the go.mod blob", err)
	}
	defer func() { _ = rc.Close() }() //nolint:errcheck // read-only blob
	data, err := io.ReadAll(rc)
	if err != nil {
		return uc.goModUnreadable(ctx, fact, "reading the go.mod blob", err)
	}
	return gotoolchain.GoDirective(data)
}

// goModUnreadable logs why a recorded go.mod could not be produced, so the
// "no directive" answer it returns never reads as a go.mod that was never
// recorded. A cancelled run is not logged: the run reports its own stop.
func (uc *ExtractExampleUseCase) goModUnreadable(ctx context.Context, fact domain.FactRecord, step string, err error) string {
	if !interrupt.Cancelled(ctx, err) {
		uc.logger.WarnContext(ctx, "examples: the module's stored go.mod could not be read, treating it as having no go directive",
			slog.String("coordinate", fact.Coordinate().String()),
			slog.String("step", step),
			slog.String("error", err.Error()),
		)
	}
	return ""
}

// requireFetchRecord asks the ledger what it has measured about coord and
// returns the record composition serves. Returns ErrModuleNotFetched when
// nothing has been measured.
//
// It names no fetch pipeline version. It used to try three — the fetch one, the
// local-ingest one, and this stage's own extraction version, which is a category
// error: an extraction version is not a fetch version, and the two namespaces
// only share a type. The list also returned on its first hit, so a module
// measured at two versions was extracted from whichever version was listed first
// rather than from the stronger measurement. Composition decides both questions.
func (uc *ExtractExampleUseCase) requireFetchRecord(
	ctx context.Context,
	coord coordinate.ModuleCoordinate,
) (domain.FactRecord, error) {
	r, ok, err := fetchports.ComposedFetchRecord(ctx, uc.facts, coord)
	if err != nil {
		return domain.FactRecord{}, fmt.Errorf("checking fetch record: %w", err)
	}
	if !ok {
		return domain.FactRecord{}, fmt.Errorf("%w: %s: %s", ports.ErrModuleNotFetched, coord, domain.NotFetchedRemedy(coord, uc.isPrivate))
	}
	return r.FactRecord, nil
}

func (uc *ExtractExampleUseCase) extractFromZip(
	ctx context.Context,
	log *slog.Logger,
	coord coordinate.ModuleCoordinate,
	zipData []byte,
) (domain2.ExampleRecord, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return domain2.ExampleRecord{}, fmt.Errorf("example extraction cancelled: %w", ctxErr)
	}

	modulePrefix := coord.Path() + "@" + coord.Version() + "/"
	parsed, err := uc.parser.Parse(zipData, modulePrefix)
	if err != nil {
		return domain2.ExampleRecord{}, fmt.Errorf("parsing module zip: %w", err)
	}
	examples, failures := parsed.Examples, parsed.Failures

	for _, pf := range failures {
		log.InfoContext(ctx, "example_parse_failure",
			slog.String("file", pf.File),
			slog.String("error", pf.Error),
		)
	}

	// Sort for determinism.
	r := domain2.ExampleRecord{
		SchemaVersion:   domain2.ExampleSchemaVersion,
		Ecosystem:       domain.EcosystemGo,
		Coordinate:      coord,
		Examples:        examples,
		ParseFailures:   failures,
		ExtractedAt:     uc.clock.Now().UTC(),
		PipelineVersion: uc.pipelineVersion,
		AnalyserLimit:   parsed.Unread,
	}
	r.SortExamples()

	if len(examples) > 0 {
		r.OverallStatus = domain2.ExampleStatusFound
	} else {
		r.OverallStatus = domain2.ExampleStatusNone
	}

	log.InfoContext(ctx, "example_parse_complete",
		slog.Int("example_count", len(examples)),
		slog.Int("parse_failure_count", len(failures)),
	)

	return r, nil
}
