package application

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"

	"code.eitanity.com/kanonarion/internal/adapters/interrupt"
	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	"code.eitanity.com/kanonarion/internal/adapters/ziparchive"
	"code.eitanity.com/kanonarion/internal/audit"
	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/fetch/domain"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
	domain2 "code.eitanity.com/kanonarion/internal/license/domain"
	"code.eitanity.com/kanonarion/internal/license/ports"
)

// PipelineVersion identifies this release of the license extraction pipeline.
// Bump this constant whenever extraction logic changes to ensure old records
// are not confused with new ones.
//
// 1.4.0 emits the file-name election only where each named file names the
// licence the detector matched in it, where 1.3.0 took any stem-prefixed name
// as naming one. A suffix naming the component a file covers — LICENSE-THIRD-
// PARTY, LICENSE-SQLITE_VEC — offered an election nobody granted, so the bump
// is owed: Expression is sealed inside canonicalLicenseRecord.
//
// 1.3.0 reads the licence file's prose to decide how several grants in one file
// relate, where 1.2.0 inferred it from the confidence delta between two text
// matches. The bump is owed because it changes what a re-derived record
// CONTAINS: Expression and PrimarySPDX are both inside canonicalLicenseRecord
// and therefore sealed, and 21 of the store's expressions change — a per-file
// split reads as a conjunction rather than an election, and a third party's
// grant bundled into the file leaves the expression entirely. Two modules'
// PrimarySPDX changes with it, because the bundled text was the larger one and
// the detector's most-covered match was naming the wrong licence.
//
// The cost is a full re-extraction: the prose lives only in the module zip, so
// no stored record can be re-read into the new answer. Records are keyed
// (module, version, pipeline_version), so the 1.2.0 rows stay readable as what
// the earlier generation concluded rather than being replaced.
const PipelineVersion = "1.4.0"

// ExtractLicenseUseCase extracts and persists license information for a
// single Go module at a pinned version.
type ExtractLicenseUseCase struct {
	facts           fetchports.FactStore
	blobs           fetchports.BlobStore
	licenses        ports.LicenseStore
	detector        ports.LicenseDetector
	clock           fetchports.Clock
	stopwatch       fetchports.Stopwatch
	pipelineVersion string
	logger          *slog.Logger
	hasher          domain2.LicenseRecordHasher
	audit           ports.AuditSink // optional; nil disables audit emission
	isPrivate       func(path string) bool
}

// Config holds all construction parameters for ExtractLicenseUseCase.
type Config struct {
	Facts           fetchports.FactStore
	Blobs           fetchports.BlobStore
	Licenses        ports.LicenseStore
	Detector        ports.LicenseDetector
	Clock           fetchports.Clock
	Stopwatch       fetchports.Stopwatch
	PipelineVersion string // defaults to PipelineVersion constant
	Logger          *slog.Logger
	// IsPrivate names the module paths GOPRIVATE/GONOPROXY makes private, for
	// the remedy a missing fetch record names. Nil: none is.
	IsPrivate func(path string) bool
}

// NewExtractLicenseUseCase constructs an ExtractLicenseUseCase from a Config.
func NewExtractLicenseUseCase(cfg Config) *ExtractLicenseUseCase {
	if cfg.PipelineVersion == "" {
		cfg.PipelineVersion = PipelineVersion
	}
	return &ExtractLicenseUseCase{
		facts:           cfg.Facts,
		blobs:           cfg.Blobs,
		licenses:        cfg.Licenses,
		detector:        cfg.Detector,
		clock:           cfg.Clock,
		stopwatch:       cfg.Stopwatch,
		pipelineVersion: cfg.PipelineVersion,
		logger:          cfg.Logger,
		isPrivate:       cfg.IsPrivate,
	}
}

// WithAudit wires an audit sink so each fresh extraction appends one
// license_extracted assurance-log event carrying the resolved SPDX and status.
// It is optional — a nil sink (the default) disables emission — and returns the
// receiver for chaining, mirroring the other optional-dependency builders. A
// cache hit re-serves an existing record without re-extracting, so it emits
// nothing; the event marks the moment the facts were computed and persisted.
func (uc *ExtractLicenseUseCase) WithAudit(sink ports.AuditSink) *ExtractLicenseUseCase {
	uc.audit = sink
	return uc
}

// sampling limits for the per-file source scan (Pass 2).
const (
	perFileMaxFiles      = 20       // maximum root-level .go files to inspect
	perFileMaxTotalBytes = 1 << 20  // 1 MB across all sampled files
	perFileMaxFileBytes  = 64 << 10 // 64 KB per file fed to the full detector
	perFileSPDXScanBytes = 4 << 10  // 4 KB prefix scan for SPDX-License-Identifier
	perFileConfThreshold = 0.85     // minimum detector confidence to record a match
)

// copyrightMaxFiles bounds the copyright header backfill, which walks the whole
// module tree rather than just its root. It is deliberately separate from
// perFileMaxFiles: that limit governs the full-detector scan, which is orders of
// magnitude more expensive per file than reading a 4 KB prefix and running a
// handful of regexes.
const copyrightMaxFiles = 200

// ExtractRequest is the input to Execute.
type ExtractRequest struct {
	Coordinate coordinate.ModuleCoordinate
	// Force re-extracts even if a record for this pipeline version exists.
	Force bool
	// LocalDependency marks a coordinate at the local version that is a
	// dependency read from disk (a local replacement or a go.work member)
	// rather than the project root, so its licence is not the root's declaration.
	LocalDependency bool
	// PerFile enables a second-pass scan of root-level.go source files when
	// no dedicated license file is found (Pass 1). It detects SPDX-License-Identifier
	// headers and high-confidence copyright blocks embedded in source.
	PerFile bool
}

// ExtractResult is the output of Execute.
type ExtractResult struct {
	Record    domain2.LicenseRecord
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

func (uc *ExtractLicenseUseCase) GetLicenseStore() ports.LicenseStore {
	return uc.licenses
}

// Execute runs the license extraction pipeline for the given module.
//
// The module must have been fetched first (a FactRecord must exist). If not,
// ErrModuleNotFetched is returned.
//
// Extraction failures (unreadable zip, zip parse errors) are recorded in the
// LicenceRecord with status ExtractionFailed — they do not make Execute return
// an error. Only infrastructure errors (store access, blob I/O) return errors.
func (uc *ExtractLicenseUseCase) Execute(ctx context.Context, req ExtractRequest) (_ ExtractResult, retErr error) {
	log := uc.logger.With(
		slog.String("extraction.module.path", req.Coordinate.Path()),
		slog.String("extraction.module.version", req.Coordinate.Version()),
		slog.String("extraction.stage", "license"),
		slog.String("pipeline_version", uc.pipelineVersion),
	)
	lap := uc.stopwatch.Start()
	log.InfoContext(ctx, "licence_extract_start")

	defer func() {
		log.InfoContext(ctx, "licence_extract_end",
			slog.Int64("extraction.duration_ms", lap.Elapsed().Milliseconds()),
		)
	}()

	// Step 1: verify the module has been fetched.
	factRecord, artefact, err := uc.requireArtefact(ctx, req)
	if err != nil {
		return ExtractResult{}, err
	}

	// Step 2: check for an existing extraction record. A local coordinate
	// (the project-walk root) is never served from cache: the working tree
	// mutates between runs, so its records are recomputed fresh every time.
	if !req.Force && !req.Coordinate.IsLocal() {
		if res, hit, cerr := uc.cachedRecord(ctx, log, req); cerr != nil || hit {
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

	record, err := uc.measureLicence(ctx, log, req, zipReader)
	if err != nil {
		return ExtractResult{}, err
	}

	// Stamped on every branch: a failed extraction is still a claim about a
	// specific artefact, and one that cannot say which is unfalsifiable.
	record.ArtefactIdentity = artefact.String()
	record.SourceContentHash = factRecord.ContentHash

	// Step 8: compute content hash.
	record, err = uc.hasher.SetContentHash(record)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("computing content hash: %w", err)
	}

	// Step 8.5: a local coordinate never reached the cache lookup above, so
	// nothing is held to compare against yet. Whether a stored generation may be
	// SERVED and whether one already states this measurement are different
	// questions: the first is answered before the extraction and is always no for
	// a working tree, the second only after it, and asking it is what stops a
	// re-read of an unchanged tree appending its whole licence record again.
	if !req.Force {
		if held, ok := uc.identicalGeneration(ctx, log, record); ok {
			log.InfoContext(ctx, "licence_remeasured_equal",
				slog.String("overall_status", record.OverallStatus.String()),
				slog.String("primary_spdx", record.PrimarySPDX),
				slog.String("content_hash", held.ContentHash),
			)
			return ExtractResult{Record: held, Reused: true}, nil
		}
	}

	// Step 9: persist.
	if err := uc.licenses.PutLicenseRecord(ctx, record); err != nil {
		return ExtractResult{}, fmt.Errorf("persisting license record: %w", err)
	}
	log.InfoContext(ctx, "license_record_persisted",
		slog.String("overall_status", record.OverallStatus.String()),
		slog.String("primary_spdx", record.PrimarySPDX),
		slog.String("content_hash", record.ContentHash),
	)

	// Step 10: assurance log. One license_extracted event per extracted record
	// anchors the resolved SPDX and status in the tamper-resistant append-only
	// log, so a licence that later drives a compliance decision is visible there
	// and not only in the mutable licence record.
	if err := uc.emitLicenseExtracted(record); err != nil {
		return ExtractResult{}, err
	}

	return ExtractResult{Record: record, FromCache: false}, nil
}

// requireArtefact reads the fetch record for req's coordinate and the artefact
// it names, refusing one that names none.
func (uc *ExtractLicenseUseCase) requireArtefact(ctx context.Context, req ExtractRequest) (domain.FactRecord, domain.ArtefactIdentity, error) {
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

// cachedRecord serves the stored generation when there is one; hit reports
// that it did.
func (uc *ExtractLicenseUseCase) cachedRecord(ctx context.Context, log *slog.Logger, req ExtractRequest) (ExtractResult, bool, error) {
	existing, found, cerr := uc.licenses.GetLicenseRecord(ctx, req.Coordinate, uc.pipelineVersion)
	// A composition refusal says no single stored generation answers this
	// coordinate. Refusing to SERVE that is right; refusing to MEASURE a new
	// answer is not, so it is a cache miss here. Extraction appends, and the
	// ladder decides which generation answers afterwards.
	switch {
	case errors.Is(cerr, ports.ErrLicenceConflict):
		log.InfoContext(ctx, "licence_cache_conflict_remeasuring",
			slog.String("conflict", cerr.Error()),
		)
	case errors.As(cerr, new(*recordseal.NothingServable)):
		// Every held generation was set aside, and the store named each; this
		// build measures one it can serve.
		log.InfoContext(ctx, "licence_cache_set_aside_remeasuring",
			slog.String("reason", cerr.Error()),
		)
	case cerr != nil && !errors.Is(cerr, ports.ErrLicenceIntegrity):
		return ExtractResult{}, false, fmt.Errorf("checking license store: %w", cerr)
	}
	if found {
		log.InfoContext(ctx, "licence_cache_hit")
		return ExtractResult{Record: existing, FromCache: true}, true, nil
	}
	return ExtractResult{}, false, nil
}

// openZip opens the module zip the fetch record names. The caller closes it.
func (uc *ExtractLicenseUseCase) openZip(ctx context.Context, req ExtractRequest, factRecord domain.FactRecord) (io.ReadCloser, error) {
	// Step 3: open the module zip.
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

// measureLicence reads the module zip and extracts its licence. A failed
// extraction is a record of the failure, not an error.
func (uc *ExtractLicenseUseCase) measureLicence(ctx context.Context, log *slog.Logger, req ExtractRequest, zipReader io.Reader) (domain2.LicenseRecord, error) {
	zipData, err := io.ReadAll(zipReader)
	if err != nil {
		return domain2.LicenseRecord{}, fmt.Errorf("reading blob: %w", err)
	}
	log.InfoContext(ctx, "blob_read", slog.Int("zip_bytes", len(zipData)))

	// Steps 4–7: extract license files, run detection, derive status.
	record, extractErr := uc.extractFromZip(ctx, log, req.Coordinate, zipData, req.PerFile)
	if interrupt.Cancelled(ctx, extractErr) {
		// Stopped by the run's cancellation: no failed-extraction record is made of it.
		return domain2.LicenseRecord{}, fmt.Errorf("extracting the licence of %s: %w", req.Coordinate, extractErr)
	}
	if extractErr != nil {
		record = domain2.LicenseRecord{
			SchemaVersion:   domain2.LicenseSchemaVersion,
			Ecosystem:       domain.EcosystemGo,
			Coordinate:      req.Coordinate,
			OverallStatus:   domain2.LicenseStatusExtractionFailed,
			CopyrightStatus: domain2.CopyrightStatusExtractionFailed,
			FailureDetail:   extractErr.Error(),
			ExtractedAt:     uc.clock.Now().UTC(),
			PipelineVersion: uc.pipelineVersion,
		}
		log.InfoContext(ctx, "license_extraction_failed", slog.String("error", extractErr.Error()))
	}

	// Step 7.5: a local coordinate other than a local dependency is the
	// project-walk root, so the extracted facts are the project's own outbound
	// declaration (the licence it grants, the copyright it asserts), not an
	// inbound dependency obligation. Mark the role so consumers (license-compat,
	// sbom, notice) treat the record as the target rather than a constraint.
	if req.Coordinate.IsLocal() && !req.LocalDependency {
		record.Role = domain2.LicenseRoleRootDeclaration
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
func (uc *ExtractLicenseUseCase) identicalGeneration(
	ctx context.Context,
	log *slog.Logger,
	record domain2.LicenseRecord,
) (domain2.LicenseRecord, bool) {
	reader, ok := uc.licenses.(ports.IdenticalGenerationReader)
	if !ok {
		return domain2.LicenseRecord{}, false
	}
	held, found, err := reader.IdenticalGeneration(ctx, record)
	if interrupt.Cancelled(ctx, err) {
		// The run was stopped; the write that follows fails on the same
		// cancellation and says so.
		return domain2.LicenseRecord{}, false
	}
	if err != nil {
		log.WarnContext(ctx, "licence_held_generation_unreadable_appending",
			slog.String("reason", err.Error()),
		)
		return domain2.LicenseRecord{}, false
	}
	return held, found
}

// emitLicenseExtracted appends one license_extracted event for a freshly
// extracted record. A nil audit sink disables emission. The source is always
// the scanner: this use case extracts licence facts from module content;
// operator overrides resolve later, at query/compat time, never here.
func (uc *ExtractLicenseUseCase) emitLicenseExtracted(record domain2.LicenseRecord) error {
	if uc.audit == nil {
		return nil
	}
	if err := uc.audit.RecordEvent(licenseExtractedEvent(record)); err != nil {
		return fmt.Errorf("recording license extraction audit event: %w", err)
	}
	return nil
}

// licenseExtractedEvent builds the assurance-log envelope for one extracted
// licence record.
func licenseExtractedEvent(record domain2.LicenseRecord) audit.Event {
	return audit.Event{
		Type: audit.EventLicenseExtracted,
		Payload: map[string]any{
			"module":         record.Coordinate.Path(),
			"version":        record.Coordinate.Version(),
			"primary_spdx":   record.PrimarySPDX,
			"overall_status": record.OverallStatus.String(),
			"source":         "scanner",
		},
	}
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
func (uc *ExtractLicenseUseCase) requireFetchRecord(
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

// extractFromZip parses the module zip and runs license detection on every
// license-named file (Pass 1). When perFile is true and Pass 1 finds nothing,
// a second pass scans root-level.go files for SPDX headers and embedded
// copyright blocks.
func (uc *ExtractLicenseUseCase) extractFromZip(
	ctx context.Context,
	log *slog.Logger,
	coord coordinate.ModuleCoordinate,
	zipData []byte,
	perFile bool,
) (domain2.LicenseRecord, error) {
	archive, err := ziparchive.New(zipData)
	if err != nil {
		return domain2.LicenseRecord{}, fmt.Errorf("parsing zip: %w", err)
	}

	modulePrefix := coord.Path() + "@" + coord.Version() + "/"
	entries, texts, err := uc.collectLicenceFiles(ctx, log, archive, modulePrefix)
	if err != nil {
		return domain2.LicenseRecord{}, err
	}

	// Pass 2: if no license files were found and per-file mode is enabled,
	// sample root-level.go files for embedded SPDX headers / copyright blocks.
	if len(entries) == 0 && perFile {
		entries = uc.scanSourceFiles(ctx, log, coord, archive)
	}

	// Pass 3: if license files were found but yielded no copyright (common
	// when a project puts only the Apache/MIT boilerplate in LICENSE and keeps
	// copyright headers in source files — e.g. cobra), scan root-level.go
	// files for copyright-only statements and attach them to entries.
	if len(entries) > 0 && deriveCopyrightStatus(entries) == domain2.CopyrightStatusNoneFound {
		uc.backfillCopyrightFromSource(ctx, coord, archive, entries)
	}

	// Sort for determinism.
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	for i := range entries {
		sort.Slice(entries[i].AltMatches, func(a, b int) bool {
			return entries[i].AltMatches[a].Confidence > entries[i].AltMatches[b].Confidence
		})
		sort.Slice(entries[i].CopyrightStatements, func(a, b int) bool {
			return entries[i].CopyrightStatements[a].Verbatim < entries[i].CopyrightStatements[b].Verbatim
		})
	}

	primarySPDX, primaryConf, status := deriveStatus(entries)
	expr := domain2.DeriveExpressionResult(entries, texts)
	// A licence file can carry a third party's grant that covers more of the
	// file than the module's own grant does, in which case the most-covered
	// match is not the module's licence. Where the reading of the file
	// establishes which grant the module itself makes, that is the primary.
	if expr.PrimarySPDX != "" {
		primarySPDX = expr.PrimarySPDX
	}
	copyrightStatus := deriveCopyrightStatus(entries)

	provenance := domain2.ExtractProvenance(modulePrefix, archive.Names(), func(name string) ([]byte, bool, error) {
		return archive.ReadFile(name)
	})
	provenance.Confidence = domain2.DeriveProvenanceConfidence(provenance, copyrightStatus)

	rec := domain2.LicenseRecord{
		SchemaVersion:     domain2.LicenseSchemaVersion,
		Ecosystem:         domain.EcosystemGo,
		Coordinate:        coord,
		PrimarySPDX:       primarySPDX,
		Expression:        expr.Expression,
		ExpressionBasis:   expr.Basis,
		BundledSPDXs:      expr.BundledSPDXs,
		PrimaryConfidence: primaryConf,
		LicenseFiles:      entries,
		EffectiveSet:      domain2.DeriveEffectiveLicenseSet(entries),
		PackageLicenses:   domain2.DerivePackageLicenses(entries),
		OverallStatus:     status,
		CopyrightStatus:   copyrightStatus,
		Provenance:        provenance,
		ExtractedAt:       uc.clock.Now().UTC(),
		PipelineVersion:   uc.pipelineVersion,
	}
	// What each identified licence covers. Derived here so a freshly extracted
	// record already states it, and derived again on every load so records
	// written before it do too — it is a function of the licence files and the
	// expression either way, which is why it costs no pipeline bump.
	domain2.SetLicenseCoverage(&rec)
	// A conjunction is a claim that every arm governs the module's code. Where
	// coverage says one of them governs documentation or an embedded component
	// instead, the arm is set aside here so the stored expression states the
	// module's own licensing rather than the union of everything the archive
	// carries. The same reading runs on every record the surfaces publish, so
	// applying it to a record it has already corrected finds nothing to do.
	coverage := domain2.ReadCoverage(rec)
	rec.Expression = coverage.Expression
	rec.ExpressionBasis = coverage.Basis
	rec.PrimarySPDX = coverage.PrimarySPDX
	if len(coverage.SetAside) > 0 {
		// Coverage restated the expression, so the per-file answers derived
		// from the old one are recomputed against the new.
		domain2.SetLicenseCoverage(&rec)
	}
	return rec, nil
}

// collectLicenceFiles reads each licence file under modulePrefix, keeping the
// verbatim text of the root-level ones.
func (uc *ExtractLicenseUseCase) collectLicenceFiles(ctx context.Context, log *slog.Logger, archive *ziparchive.Archive, modulePrefix string) ([]domain2.LicenseFileEntry, map[string]string, error) {
	var entries []domain2.LicenseFileEntry
	var texts map[string]string

	for _, name := range archive.Names() {
		if !strings.HasPrefix(name, modulePrefix) {
			continue
		}
		relPath := strings.TrimPrefix(name, modulePrefix)
		if !isLicenceFilename(relPath) {
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, fmt.Errorf("license extraction cancelled: %w", ctxErr)
		}

		entry, content, entryErr := uc.processFile(ctx, archive, name, relPath)
		if entryErr != nil {
			log.InfoContext(ctx, "licence_file_skipped",
				slog.String("path", relPath),
				slog.String("error", entryErr.Error()),
			)
			entries = append(entries, domain2.LicenseFileEntry{
				Path:       relPath,
				IsVendored: isVendored(relPath),
			})
			continue
		}
		entries = append(entries, entry)
		// Keep the verbatim text of root-level licence files. A compound file
		// says in its own prose how the grants it carries relate to each
		// other, and that prose is the only thing that does; without it the
		// expression would be inferred from a confidence delta, which measures
		// something else entirely.
		if !entry.IsVendored && isRootLevel(relPath) {
			if texts == nil {
				texts = make(map[string]string, 4)
			}
			texts[relPath] = string(content)
		}
	}
	return entries, texts, nil
}

// processFile reads one zip entry, hashes its content, and runs the detector.
func (uc *ExtractLicenseUseCase) processFile(
	ctx context.Context,
	archive *ziparchive.Archive,
	name, relPath string,
) (domain2.LicenseFileEntry, []byte, error) {
	content, found, err := archive.ReadFile(name)
	if err != nil {
		return domain2.LicenseFileEntry{}, nil, fmt.Errorf("reading zip entry: %w", err)
	}
	if !found {
		return domain2.LicenseFileEntry{}, nil, fmt.Errorf("zip entry %q not found", name)
	}

	sum := sha256.Sum256(content)
	fileHash := "sha256:" + hex.EncodeToString(sum[:])

	match, err := uc.detector.Detect(ctx, content)
	if err != nil {
		return domain2.LicenseFileEntry{}, nil, fmt.Errorf("detecting license: %w", err)
	}

	var alts []domain2.AltMatch
	for _, a := range match.AltMatches {
		if a.SPDX != "" {
			alts = append(alts, domain2.AltMatch{SPDX: a.SPDX, Confidence: a.Confidence})
		}
	}

	// Phase 1: extract copyright from root-level non-vendored files only.
	var stmts []domain2.CopyrightStatement
	if !isVendored(relPath) && isRootLevel(relPath) {
		stmts = domain2.ExtractCopyright(relPath, content)
	}

	return domain2.LicenseFileEntry{
		Path:                  relPath,
		SPDX:                  match.SPDX,
		Confidence:            match.Confidence,
		FileHash:              fileHash,
		FileSize:              int64(len(content)),
		IsVendored:            isVendored(relPath),
		AltMatches:            alts,
		CopyrightStatements:   stmts,
		LowConfidenceSPDX:     match.LowConfidenceSPDX,
		LowConfidenceCoverage: match.LowConfidenceCoverage,
	}, content, nil
}

// compoundConfDelta is the maximum confidence difference that identifies a
// compound LICENSE file (one file intentionally containing multiple full
// license texts). When the best alternative is within this tiny margin the
// licensecheck library has found multiple complete license texts in the same
// file — e.g. yaml.v3's "MIT and Apache" LICENSE or klauspost/compress's
// combined BSD-3-Clause + Apache-2.0 file. Treat as Multiple so the verbatim
// text (which contains all licences) satisfies attribution automatically.
const compoundConfDelta = 0.005

// ambiguousConfDelta is the maximum difference in confidence between the
// primary match and its best alternative before the result is called
// Ambiguous. A primary at 0.99 with an alt at 0.50 is clearly Detected;
// a primary at 0.85 with an alt at 0.82 is genuinely Ambiguous.
const ambiguousConfDelta = 0.10

// deriveStatus determines the primary SPDX, confidence, and overall status
// from the extracted license file entries.
func deriveStatus(entries []domain2.LicenseFileEntry) (primarySPDX string, primaryConf float64, status domain2.LicenseStatus) {
	// Only root-level, non-vendored, non-notice files determine the primary
	// license. NOTICE files are collected for reproduction (Apache §4(d)) but
	// do not define the module's SPDX identity.
	var roots []domain2.LicenseFileEntry
	for _, e := range entries {
		if !e.IsVendored && isRootLevel(e.Path) && !isNoticeName(e.Path) {
			roots = append(roots, e)
		}
	}

	if len(roots) == 0 {
		return "", 0, domain2.LicenseStatusNone
	}

	// Sort root files by Confidence descending for primary selection.
	sort.Slice(roots, func(i, j int) bool {
		return roots[i].Confidence > roots[j].Confidence
	})

	primary := roots[0]
	if primary.SPDX == "" {
		// Root-level license files exist but none matched a known SPDX identifier.
		// Common causes: custom commercial text, "All rights reserved" notices,
		// proprietary agreements. Distinct from None (no license files at all).
		return "", 0, domain2.LicenseStatusUnclassified
	}

	// When every root entry came from a source-file header rather than a
	// dedicated license file, reflect that in the status.
	allPerFile := true
	for _, r := range roots {
		if !r.IsPerFile {
			allPerFile = false
			break
		}
	}
	if allPerFile {
		return primary.SPDX, primary.Confidence, domain2.LicenseStatusPerFile
	}

	if len(roots) == 1 {
		return singleRootStatus(primary)
	}

	// Multiple root-level files: if all identified licences are the same
	// SPDX identifier, still report Detected (e.g., two copies of MIT).
	for _, r := range roots[1:] {
		if r.SPDX != "" && r.SPDX != primary.SPDX {
			return primary.SPDX, primary.Confidence, domain2.LicenseStatusMultiple
		}
	}
	return primary.SPDX, primary.Confidence, domain2.LicenseStatusDetected
}

// singleRootStatus is the status of a module with one root licence file,
// read from how close its nearest competing match is.
func singleRootStatus(primary domain2.LicenseFileEntry) (string, float64, domain2.LicenseStatus) {
	if len(primary.AltMatches) > 0 {
		delta := primary.Confidence - primary.AltMatches[0].Confidence
		// Compound file: multiple full license texts present at essentially
		// equal coverage (e.g. yaml.v3 "MIT and Apache", klauspost/compress
		// BSD-3-Clause + Apache-2.0). The verbatim text already satisfies
		// all license obligations, so surface as Multiple rather than Ambiguous.
		if delta <= compoundConfDelta {
			return primary.SPDX, primary.Confidence, domain2.LicenseStatusMultiple
		}
		// Ambiguous: one genuine candidate with a close competitor.
		if delta <= ambiguousConfDelta {
			return primary.SPDX, primary.Confidence, domain2.LicenceStatusAmbiguous
		}
	}
	return primary.SPDX, primary.Confidence, domain2.LicenseStatusDetected
}

// deriveCopyrightStatus determines the overall copyright status from the
// extracted entries. Returns Found if any root-level non-vendored file
// contains copyright statements, NoneFound otherwise.
func deriveCopyrightStatus(entries []domain2.LicenseFileEntry) domain2.CopyrightStatus {
	for _, e := range entries {
		if !e.IsVendored && isRootLevel(e.Path) && len(e.CopyrightStatements) > 0 {
			return domain2.CopyrightStatusFound
		}
	}
	return domain2.CopyrightStatusNoneFound
}

// scanSourceFiles samples root-level.go files from the archive, looking for
// SPDX-License-Identifier headers (fast path) and high-confidence license text
// detected by the full scanner (slow path). It returns at most perFileMaxFiles
// entries and stops once it has read perFileMaxTotalBytes of content.
func (uc *ExtractLicenseUseCase) scanSourceFiles(
	ctx context.Context,
	log *slog.Logger,
	coord coordinate.ModuleCoordinate,
	archive *ziparchive.Archive,
) []domain2.LicenseFileEntry {
	modulePrefix := coord.Path() + "@" + coord.Version() + "/"
	var entries []domain2.LicenseFileEntry
	totalBytes := 0
	fileCount := 0

	for _, name := range archive.Names() {
		if !strings.HasPrefix(name, modulePrefix) {
			continue
		}
		relPath := strings.TrimPrefix(name, modulePrefix)
		if !isRootLevel(relPath) || !strings.HasSuffix(relPath, ".go") {
			continue
		}
		if fileCount >= perFileMaxFiles || totalBytes >= perFileMaxTotalBytes {
			break
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			break
		}

		content, found, err := archive.ReadFile(name)
		if err != nil || !found {
			log.InfoContext(ctx, "per_file_read_skipped", slog.String("path", relPath))
			continue
		}
		if len(content) > perFileMaxFileBytes {
			content = content[:perFileMaxFileBytes]
		}
		totalBytes += len(content)
		fileCount++

		// Fast path: look for SPDX-License-Identifier in the first 4 KB.
		scanLen := min(len(content), perFileSPDXScanBytes)
		if spdx := parseSPDXHeader(content[:scanLen]); spdx != "" {
			sum := sha256.Sum256(content)
			entries = append(entries, domain2.LicenseFileEntry{
				Path:       relPath,
				SPDX:       spdx,
				Confidence: 1.0,
				FileHash:   "sha256:" + hex.EncodeToString(sum[:]),
				FileSize:   int64(len(content)),
				IsPerFile:  true,
			})
			continue
		}

		// Slow path: run the full detector and record confident matches.
		match, err := uc.detector.Detect(ctx, content)
		if err != nil || match.SPDX == "" || match.Confidence < perFileConfThreshold {
			continue
		}
		sum := sha256.Sum256(content)
		entries = append(entries, domain2.LicenseFileEntry{
			Path:       relPath,
			SPDX:       match.SPDX,
			Confidence: match.Confidence,
			FileHash:   "sha256:" + hex.EncodeToString(sum[:]),
			FileSize:   int64(len(content)),
			IsPerFile:  true,
		})
	}
	return entries
}

// backfillCopyrightFromSource scans .go files for copyright headers and appends
// found statements to the first non-vendored root license entry. This handles
// modules that carry copyright only in source file headers (e.g. cobra, which
// puts "Copyright 2013-2023 The Cobra Authors" in every .go file but not in
// LICENSE.txt).
//
// The whole module tree is walked, not just its root: nested layouts are the
// norm, and restricting to root-level files reported "none found" for any module
// whose packages all live under subdirectories. Vendored paths are excluded —
// their copyright belongs to the vendored dependency, not to this module.
//
// Statements are deduplicated across files; only unique Verbatim lines are kept.
// At most copyrightMaxFiles .go files are read to bound the cost. Names are
// walked in sorted order so that which files fall inside that bound is
// deterministic across runs rather than dependent on archive ordering.
func (uc *ExtractLicenseUseCase) backfillCopyrightFromSource(
	ctx context.Context,
	coord coordinate.ModuleCoordinate,
	archive *ziparchive.Archive,
	entries []domain2.LicenseFileEntry,
) {
	modulePrefix := coord.Path() + "@" + coord.Version() + "/"
	seen := make(map[string]bool)
	var collected []domain2.CopyrightStatement
	fileCount := 0

	names := append([]string(nil), archive.Names()...)
	sort.Strings(names)

	for _, name := range names {
		if fileCount >= copyrightMaxFiles {
			break
		}
		if !strings.HasPrefix(name, modulePrefix) {
			continue
		}
		relPath := strings.TrimPrefix(name, modulePrefix)
		if !strings.HasSuffix(relPath, ".go") || isVendored(relPath) {
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return
		}

		content, found, err := archive.ReadFile(name)
		if err != nil || !found {
			continue
		}
		// Only scan the first 4 KB — copyright headers appear at the top.
		scanLen := min(len(content), 4096)
		fileCount++

		for _, stmt := range domain2.ExtractCopyright(relPath, content[:scanLen]) {
			if !seen[stmt.Verbatim] {
				seen[stmt.Verbatim] = true
				// Source field: use a canonical marker so consumers know these
				// came from source headers, not a root license file.
				stmt.Source = "<source-headers>"
				collected = append(collected, stmt)
			}
		}
	}

	if len(collected) == 0 {
		return
	}

	// Attach to the first non-vendored root license entry so
	// deriveCopyrightStatus picks them up.
	for i := range entries {
		if !entries[i].IsVendored && isRootLevel(entries[i].Path) {
			entries[i].CopyrightStatements = append(entries[i].CopyrightStatements, collected...)
			sort.Slice(entries[i].CopyrightStatements, func(a, b int) bool {
				return entries[i].CopyrightStatements[a].Verbatim < entries[i].CopyrightStatements[b].Verbatim
			})
			return
		}
	}
}

// parseSPDXHeader scans content for an SPDX-License-Identifier comment line
// and returns the identifier, or an empty string if none is found.
// It handles //, #, and /* comment styles.
func parseSPDXHeader(content []byte) string {
	const marker = "SPDX-License-Identifier:"
	remaining := content
	for len(remaining) > 0 {
		var line []byte
		if idx := bytes.IndexByte(remaining, '\n'); idx >= 0 {
			line = remaining[:idx]
			remaining = remaining[idx+1:]
		} else {
			line = remaining
			remaining = nil
		}
		// Strip comment prefix characters and surrounding whitespace.
		s := strings.TrimSpace(string(line))
		s = strings.TrimLeft(s, "/*#")
		s = strings.TrimSpace(s)
		// Handle trailing */ for block comments.
		s = strings.TrimRight(s, "/ *")
		s = strings.TrimSpace(s)
		if after, ok := strings.CutPrefix(s, marker); ok {
			id := strings.TrimSpace(after)
			if id != "" {
				return id
			}
		}
	}
	return ""
}

// isLicenceFilename reports whether the base name of relPath is a recognised
// license filename. Comparison is case-insensitive.
//
// The common license stems (LICENSE, LICENCE, COPYING, UNLICENSE) are matched
// when they stand alone, carry a hyphenated variant suffix (LICENSE-MIT), or
// carry a dotted suffix of any form (LICENSE.txt, LICENSE.MIT, LICENSE.MPL-2.0,
// LICENSE.code, COPYING.md). The dotted form covers both file extensions and
// the per-license naming (LICENSE.<spdx>) used by dual-licensed modules such
// as go-errors/errors (LICENSE.MIT) and spdx/tools-golang (LICENSE.code,
// LICENSE.docs). The reversed naming <NAME>-LICENSE[.ext] (mrjones/oauth's
// MIT-LICENSE.txt, modernc.org/gc's GO-LICENSE) is accepted alongside the
// LICENSE-<NAME> form. COPYRIGHT, NOTICE, and the bare licence-name shorthands
// (GPLv2, GPLv3, APLv2, APACHE-LICENSE-2.0, MIT-LICENSE, GO-LICENSE) are
// matched verbatim only; the shorthand list carries the permissive names
// observed in the wild alongside the GPL ones, because listing only the GPL
// shorthands biased detection toward copyleft on dual-licensed modules
// (gorhill/cronexpr ships APLv2 and GPLv3 side by side).
//
// The dotted suffix is rejected when it is a known source-code extension
// (e.g. LICENSE.go): a Go source file is never the license grant for a
// module, even when its base name happens to start with a license stem
// (github.com/google/licensecheck's license.go is such a file).
func isLicenceFilename(relPath string) bool {
	base := relPath
	if idx := strings.LastIndex(relPath, "/"); idx >= 0 {
		base = relPath[idx+1:]
	}
	upper := strings.ToUpper(base)
	switch upper {
	case "COPYRIGHT", "NOTICE", "GPLV2", "GPLV3", "APLV2", "APACHE-LICENSE-2.0", "MIT-LICENSE", "GO-LICENSE":
		return true
	}
	for _, stem := range []string{"LICENSE", "LICENCE", "COPYING", "UNLICENSE"} {
		if upper == stem || strings.HasPrefix(upper, stem+"-") {
			return true
		}
		if strings.HasPrefix(upper, stem+".") {
			return upper[len(stem)+1:] != "GO"
		}
	}
	// Reversed form: <NAME>-LICENSE or <NAME>-LICENCE, optionally with a dotted
	// extension (MIT-LICENSE.txt). The same source-extension rejection applies.
	for _, stem := range []string{"LICENSE", "LICENCE"} {
		idx := strings.Index(upper, "-"+stem)
		if idx <= 0 {
			continue
		}
		rest := upper[idx+1+len(stem):]
		if rest == "" {
			return true
		}
		if strings.HasPrefix(rest, ".") {
			return rest[1:] != "GO"
		}
	}
	return false
}

// isNoticeName reports whether the base name of relPath is a NOTICE file.
// NOTICE files must be reproduced for Apache §4(d) compliance but do not
// define the module's SPDX license identity.
func isNoticeName(relPath string) bool {
	base := relPath
	if idx := strings.LastIndex(relPath, "/"); idx >= 0 {
		base = relPath[idx+1:]
	}
	return strings.EqualFold(base, "NOTICE") || strings.EqualFold(base, "NOTICE.txt") || strings.EqualFold(base, "NOTICE.md")
}

// isVendored reports whether a module-root-relative path lives under vendor/.
func isVendored(relPath string) bool {
	return strings.HasPrefix(relPath, "vendor/") || strings.Contains(relPath, "/vendor/")
}

// isRootLevel reports whether relPath has no directory separator (sits at the
// module root).
func isRootLevel(relPath string) bool {
	return !strings.Contains(relPath, "/")
}
