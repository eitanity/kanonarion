package application

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"code.eitanity.com/kanonarion/internal/adapters/recordseal"
	"code.eitanity.com/kanonarion/internal/adapters/ziparchive"
	"code.eitanity.com/kanonarion/internal/coordinate"
	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
	licensedomain "code.eitanity.com/kanonarion/internal/license/domain"
	licenseports "code.eitanity.com/kanonarion/internal/license/ports"
	walkdomain "code.eitanity.com/kanonarion/internal/walk/domain"
)

// GenerateNoticeUseCase assembles a THIRD-PARTY-LICENSES attribution document
// from stored license records and verbatim license file content.
type GenerateNoticeUseCase struct {
	licenses        licenseports.LicenseStore
	facts           fetchports.FactStore
	blobs           fetchports.BlobStore
	pipelineVersion string
	isPrivate       func(path string) bool
}

// NewGenerateNoticeUseCase constructs a GenerateNoticeUseCase.
//
// pipelineVersion is the LICENCE pipeline version, which keys the licence records
// this use case reads. It takes no fetch pipeline version: the licence texts come
// from whatever measurement the fetch ledger holds, and which generation of the
// fetch pipeline took it is not a property of the module. isPrivate names the
// module paths GOPRIVATE/GONOPROXY makes private; nil means none is.
func NewGenerateNoticeUseCase(
	licenses licenseports.LicenseStore,
	facts fetchports.FactStore,
	blobs fetchports.BlobStore,
	pipelineVersion string,
	isPrivate func(path string) bool,
) *GenerateNoticeUseCase {
	return &GenerateNoticeUseCase{
		licenses:        licenses,
		facts:           facts,
		blobs:           blobs,
		pipelineVersion: pipelineVersion,
		isPrivate:       isPrivate,
	}
}

// NoticeRequest is the input to Generate.
type NoticeRequest struct {
	Coordinates []coordinate.ModuleCoordinate
	// Declarations carries the operator's recorded copyrights. It is an input
	// rather than a use-case dependency because it is a property of the
	// invocation's configuration, not of the store the use case reads. The zero
	// value never matches, so a caller that has none passes nothing.
	Declarations licensedomain.CopyrightDeclarationSet
	// Overrides carries the operator's recorded licence determinations, an input
	// on the same terms as Declarations and for the same reason: it is a
	// property of the invocation's configuration, not of the store this use case
	// reads. The CLI loads it through the LicenseOverrideStore port license-compat
	// and audit read, so every surface resolves one set of decisions.
	Overrides licensedomain.LicenseOverrideSet
}

// NoticeResult is the output of Generate.
type NoticeResult struct {
	Entries     []licensedomain.NoticeEntry // sorted by module path
	ReviewItems []licensedomain.ReviewItem  // modules needing human review before inclusion
}

// Generate builds notice entries for each coordinate. Modules with
// Ambiguous/Multiple license status, missing copyright, or missing records are
// added to ReviewItems rather than Entries. Callers must treat a non-empty
// ReviewItems as requiring human intervention before the document is published.
func (uc *GenerateNoticeUseCase) Generate(ctx context.Context, req NoticeRequest) (NoticeResult, error) {
	var result NoticeResult
	for _, coord := range req.Coordinates {
		entry, review, err := uc.processModule(ctx, coord, req)
		if err != nil {
			return NoticeResult{}, fmt.Errorf("processing %s: %w", coord, err)
		}
		if review != nil {
			result.ReviewItems = append(result.ReviewItems, *review)
			continue
		}
		result.Entries = append(result.Entries, *entry)
	}
	licensedomain.SortNoticeEntries(result.Entries)
	return result, nil
}

// StdlibMissingRecordReason states why the standard library holds no licence
// record, and where its identity is read instead.
//
// It is one function because more than one surface meets the same absence —
// notice's review list, and the scoped listing that names the modules in a
// build holding no record — and a second wording would let them come to
// disagree about whether an extraction could ever fill it. It names no remedy
// for the absence itself: nothing fetches or extracts the toolchain, so there
// is no invocation that would produce the record.
func StdlibMissingRecordReason(coord coordinate.ModuleCoordinate) string {
	return "the standard library holds no licence record — it ships with the toolchain, " +
		"and its licence identity comes from the recorded chain of custody " +
		"(kanonarion license " + coord.String() + "); its attribution text is not extracted"
}

func (uc *GenerateNoticeUseCase) processModule(
	ctx context.Context,
	coord coordinate.ModuleCoordinate,
	req NoticeRequest,
) (*licensedomain.NoticeEntry, *licensedomain.ReviewItem, error) {
	declarations := req.Declarations
	rec, found, err := uc.licenses.GetLicenseRecord(ctx, coord, uc.pipelineVersion)
	// No generation this build can serve reads as no record: the store named each
	// one it set aside, and `kanonarion license` measures one this build can.
	if errors.As(err, new(*recordseal.NothingServable)) {
		err, found = nil, false
	}
	if err != nil {
		return nil, nil, fmt.Errorf("getting license record: %w", err)
	}
	if !found {
		// The standard library is never fetched or extracted, so no run of
		// `kanonarion license` will ever produce a record for it — its licence
		// identity comes off the chain of custody instead. The review item still
		// stands, because a NOTICE needs the licence TEXT and no stage extracts
		// the toolchain's, but it no longer names a remedy that cannot be
		// followed to an answer.
		if coord.Path() == walkdomain.StdlibModulePath {
			return nil, &licensedomain.ReviewItem{
				Coordinate: coord,
				Reason:     StdlibMissingRecordReason(coord),
			}, nil
		}
		reason := "no license record: run: kanonarion license " + coord.String()
		if coord.IsLocal() {
			// The working tree reaches the store only through a root-ingesting walk.
			reason = "no license record: from the project's tree, run: kanonarion walk --gomod ./go.mod --analyse-root && kanonarion license " + coord.String()
		}
		if n, serr := uc.supersededOnly(ctx, coord); serr != nil {
			return nil, nil, serr
		} else if n > 0 {
			reason = fetchdomain.SupersededOnlyStatement(n, coord) + "; measure the published module: kanonarion license " + coord.String()
		}
		return nil, &licensedomain.ReviewItem{Coordinate: coord, Reason: reason}, nil
	}

	// The operator's recorded determination, resolved before the gate: it is the
	// one thing that can settle an identity the detector could not, and where it
	// applies it is already the module's licence for license-compat, audit and
	// license-list. Publishing the detector's answer instead would put this
	// command alone in disagreement with the rest.
	override, overridden := req.Overrides.Resolve(coord)

	// Statuses that block automated NOTICE generation per.
	// LicenseStatusMultiple is not blocked: verbatim inclusion of all root-level
	// license texts satisfies attribution for both single-file compound licenses
	// (e.g. yaml.v3 "MIT and Apache") and multi-file distributions.
	//
	// Ambiguous and None are the two the operator can settle: extraction ran to
	// completion and produced an answer the operator is superseding — an
	// election between the arms it read, or an identity for files it could not
	// classify. ExtractionFailed is not such an answer. Nothing was measured
	// there, so there is nothing for a determination to supersede, and the
	// remedy remains to make the measurement.
	if item := statusReview(coord, rec, overridden); item != nil {
		return nil, item, nil
	}

	// Copyright must be present. Where extraction found none, an operator may
	// have read the upstream repository and recorded what they found; that
	// clears the gate, and the document says whose assertion it is. Where
	// extraction DID find one, the declaration is not consulted here at all —
	// it is attached below as corroboration and never displaces the measurement.
	declaration, declared := declarations.Resolve(coord)
	if rec.CopyrightStatus != licensedomain.CopyrightStatusFound && !declared {
		return nil, &licensedomain.ReviewItem{
			Coordinate:       coord,
			Reason:           "copyright not found (status: " + rec.CopyrightStatus.String() + ")",
			MissingCopyright: true,
		}, nil
	}

	// Read verbatim license text from the module blob.
	licenseTexts, embeddedComps, err := uc.readLicenseTexts(ctx, coord, rec)
	if err != nil {
		return nil, nil, fmt.Errorf("reading license texts for %s: %w", coord, err)
	}

	copyrights := rootCopyrights(rec)

	// The identity the document publishes is the licence covering the module's
	// code, read through what each of the record's licences covers. The TEXTS
	// are untouched by that reading and must be: readLicenseTexts selects them
	// by file from the module zip, not by identifier, so a grant set aside from
	// the identity is still reproduced verbatim. Attribution travels with the
	// artefact; naming a Go library after the font it embeds does not.
	coveredSPDX, coveredExpression := licensedomain.NoticeIdentity(rec)
	var determination *licensedomain.NoticeDetermination
	if overridden {
		// The identity published is the operator's. The expression is dropped
		// with it — an expression read off the record would describe the
		// detection the determination replaced, which is the one reading a
		// reader must not be given. The TEXTS are untouched: they are selected
		// by file above, so whatever the module ships is still reproduced, and
		// the block below says what the detector made of it.
		determination = &licensedomain.NoticeDetermination{
			Override:        override,
			DetectorFinding: detectorFinding(rec),
		}
		coveredSPDX, coveredExpression = override.SPDX, ""
	}
	entry := &licensedomain.NoticeEntry{
		Coordinate:         coord,
		SPDX:               coveredSPDX,
		Expression:         coveredExpression,
		Determination:      determination,
		LicenseTexts:       licenseTexts,
		Copyrights:         copyrights,
		EmbeddedComponents: embeddedComps,
	}
	if declared {
		entry.Declaration = &declaration
	}
	return entry, nil, nil
}

// statusReview is the review item a record's status blocks NOTICE generation
// with, or nil when it does not.
func statusReview(coord coordinate.ModuleCoordinate, rec licensedomain.LicenseRecord, overridden bool) *licensedomain.ReviewItem {
	switch rec.OverallStatus {
	case licensedomain.LicenceStatusAmbiguous:
		if !overridden {
			return &licensedomain.ReviewItem{Coordinate: coord, Reason: ambiguousReason(rec), UndeterminedLicence: true}
		}
	case licensedomain.LicenseStatusNone:
		if !overridden {
			return &licensedomain.ReviewItem{Coordinate: coord, Reason: "no license found", UndeterminedLicence: true}
		}
	case licensedomain.LicenseStatusExtractionFailed:
		detail := rec.FailureDetail
		if detail == "" {
			detail = "unknown failure"
		}
		return &licensedomain.ReviewItem{
			Coordinate: coord,
			Reason:     "license extraction failed: " + detail,
		}
	}
	return nil
}

// rootCopyrights is the deduplicated, sorted copyright statements of the
// record's root-level, non-vendored files.
func rootCopyrights(rec licensedomain.LicenseRecord) []string {
	// Collect deduped, sorted copyright statements from root-level non-vendored files.
	seen := make(map[string]struct{})
	var copyrights []string
	for _, f := range rec.LicenseFiles {
		if f.IsVendored || !isRootLevel(f.Path) {
			continue
		}
		for _, s := range f.CopyrightStatements {
			if _, dup := seen[s.Verbatim]; dup {
				continue
			}
			seen[s.Verbatim] = struct{}{}
			copyrights = append(copyrights, s.Verbatim)
		}
	}
	sort.Strings(copyrights)
	return copyrights
}

func (uc *GenerateNoticeUseCase) readLicenseTexts(
	ctx context.Context,
	coord coordinate.ModuleCoordinate,
	rec licensedomain.LicenseRecord,
) ([]licensedomain.NoticeLicenseFile, []licensedomain.NoticeEmbeddedComponent, error) {
	// A record naming no file has nothing in the archive to reproduce, so the
	// archive is not opened: requiring the module zip to produce an empty list
	// failed the document for a coordinate that has none.
	if len(rec.LicenseFiles) == 0 && len(rec.EffectiveSet.Components) == 0 {
		return nil, nil, nil
	}

	factRecord, err := uc.noticeRequireFetchRecord(ctx, coord)
	if err != nil {
		return nil, nil, err
	}

	zipIdentity, hasZip, err := fetchports.ZipIdentity(factRecord)
	if err != nil {
		return nil, nil, fmt.Errorf("deriving zip address for %s: %w", coord, err)
	}
	if !hasZip {
		return nil, nil, fmt.Errorf("%s carries no module zip to read licence texts from", coord)
	}
	r, err := uc.blobs.Get(ctx, zipIdentity)
	if err != nil {
		return nil, nil, fmt.Errorf("opening blob: %w", fetchports.AttributeBlobTamper(err, coord))
	}
	defer func() { _ = r.Close() }()

	zipData, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, fmt.Errorf("reading blob: %w", err)
	}

	archive, err := ziparchive.New(zipData)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing zip: %w", err)
	}

	zipPrefix := coord.Path() + "@" + coord.Version() + "/"

	// Root-level non-vendored license texts.
	var texts []licensedomain.NoticeLicenseFile
	for _, f := range rec.LicenseFiles {
		if f.IsVendored || !isRootLevel(f.Path) {
			continue
		}
		nf, ok, rerr := noticeFileFor(archive, zipPrefix, f)
		if rerr != nil {
			return nil, nil, rerr
		}
		if !ok {
			continue
		}
		texts = append(texts, nf)
	}

	// Embedded component texts grouped by prefix.
	embeddedComps := collectEmbeddedComponentTexts(archive, zipPrefix, rec)

	return texts, embeddedComps, nil
}

// collectEmbeddedComponentTexts reads vendored license file content from the
// archive and groups it by component prefix using the record's EffectiveSet.
func collectEmbeddedComponentTexts(
	archive *ziparchive.Archive,
	zipPrefix string,
	rec licensedomain.LicenseRecord,
) []licensedomain.NoticeEmbeddedComponent {
	if len(rec.EffectiveSet.Components) == 0 {
		return nil
	}

	// Build a map from path prefix to component for quick lookup.
	type compEntry struct {
		spdxs []string
		texts []licensedomain.NoticeLicenseFile
	}
	compMap := make(map[string]*compEntry, len(rec.EffectiveSet.Components))
	for _, c := range rec.EffectiveSet.Components {
		if licensedomain.IsUnbuiltPath(c.PathPrefix) {
			continue
		}
		cc := c // copy for map reference
		compMap[cc.PathPrefix] = &compEntry{spdxs: cc.SPDXs}
	}

	for _, f := range rec.LicenseFiles {
		if isRootLevel(f.Path) || f.SPDX == "" {
			continue
		}
		prefix := embeddedComponentPrefix(f.Path)
		comp, ok := compMap[prefix]
		if !ok {
			continue
		}
		content, found, err := archive.ReadFile(zipPrefix + f.Path)
		if err != nil || !found {
			continue
		}
		comp.texts = append(comp.texts, licensedomain.NoticeLicenseFile{
			Path:           f.Path,
			Content:        strings.TrimRight(string(content), "\n"),
			SPDX:           f.SPDX,
			Classification: licensedomain.ClassificationLicence,
			FileSize:       f.FileSize,
			FileHash:       f.FileHash,
		})
	}

	// Assemble in prefix order (Components is already sorted).
	var result []licensedomain.NoticeEmbeddedComponent
	for _, c := range rec.EffectiveSet.Components {
		comp, kept := compMap[c.PathPrefix]
		if !kept || len(comp.texts) == 0 {
			continue
		}
		sort.Slice(comp.texts, func(i, j int) bool {
			return comp.texts[i].Path < comp.texts[j].Path
		})
		result = append(result, licensedomain.NoticeEmbeddedComponent{
			PathPrefix:   c.PathPrefix,
			SPDXs:        c.SPDXs,
			LicenseTexts: comp.texts,
		})
	}
	return result
}

// noticeFileFor turns one root-level licence-named file into its attribution
// block, saying what the pipeline identified in it rather than borrowing the
// module's identifier.
//
// Three outcomes, and the difference between them is the point:
//
//   - the detector identified a licence: the file's OWN identifier labels the
//     block and the text is reproduced verbatim;
//   - the file is a NOTICE-style attribution document: reproduced verbatim,
//     labelled as a notice, never as a licence — it declares no grant, and
//     Apache-2.0 section 4(d) requires it to travel with the work;
//   - the detector identified nothing: the file is RECORDED — path, size,
//     hash, and any sub-threshold fragment — and its bytes are NOT reproduced.
//     Unidentified bytes are not a grant, and printing them under a licence
//     heading is what put scanner-fixture markup into the document.
//
// The second return is false when the file is absent from the archive.
func noticeFileFor(
	archive *ziparchive.Archive,
	zipPrefix string,
	f licensedomain.LicenseFileEntry,
) (licensedomain.NoticeLicenseFile, bool, error) {
	out := licensedomain.NoticeLicenseFile{
		Path:                  f.Path,
		SPDX:                  f.SPDX,
		FileSize:              f.FileSize,
		FileHash:              f.FileHash,
		LowConfidenceSPDX:     f.LowConfidenceSPDX,
		LowConfidenceCoverage: f.LowConfidenceCoverage,
	}

	switch {
	case f.SPDX != "":
		out.Classification = licensedomain.ClassificationLicence
	case licensedomain.IsNoticeFileName(f.Path):
		out.Classification = licensedomain.ClassificationNotice
	default:
		// Recorded, not reproduced. The archive is not read at all: there is
		// nothing this document is entitled to say about those bytes beyond
		// that they are there.
		out.Classification = licensedomain.ClassificationUnclassified
		return out, true, nil
	}

	content, found, err := archive.ReadFile(zipPrefix + f.Path)
	if err != nil {
		return licensedomain.NoticeLicenseFile{}, false, fmt.Errorf("reading %s from zip: %w", f.Path, err)
	}
	if !found {
		return licensedomain.NoticeLicenseFile{}, false, nil
	}
	out.Content = strings.TrimRight(string(content), "\n")
	return out, true, nil
}

// embeddedComponentPrefix returns the directory portion of a vendored file path.
func embeddedComponentPrefix(relPath string) string {
	if idx := strings.LastIndex(relPath, "/"); idx >= 0 {
		return relPath[:idx]
	}
	return relPath
}

// detectorFinding says what the licence detector made of the module, in the
// words the review list would have used, so the document reports the
// measurement a determination replaced rather than only the replacement.
func detectorFinding(rec licensedomain.LicenseRecord) string {
	switch rec.OverallStatus {
	case licensedomain.LicenceStatusAmbiguous:
		return ambiguousReason(rec)
	case licensedomain.LicenseStatusNone:
		return "no licence identified in any file it read"
	}
	covered := licensedomain.ReadCoverage(rec)
	switch {
	case covered.Expression != "" && covered.Expression != covered.PrimarySPDX:
		return covered.Expression
	case covered.PrimarySPDX != "":
		return covered.PrimarySPDX
	default:
		return "no identifier (status: " + rec.OverallStatus.String() + ")"
	}
}

// ambiguousReason builds a human-readable review reason listing the competing
// SPDX identifiers found in the root license file.
func ambiguousReason(rec licensedomain.LicenseRecord) string {
	// The primary named here is the one the document would publish, so it is
	// the coverage reading's rather than the record's stored shim.
	primarySPDX := licensedomain.ReadCoverage(rec).PrimarySPDX
	candidates := []string{primarySPDX}
	for _, f := range rec.LicenseFiles {
		if f.IsVendored || !isRootLevel(f.Path) {
			continue
		}
		for _, a := range f.AltMatches {
			if a.SPDX != "" && a.SPDX != primarySPDX {
				candidates = append(candidates, fmt.Sprintf("%s (%.0f%%)", a.SPDX, a.Confidence*100))
			}
		}
	}
	if len(candidates) == 1 {
		return "ambiguous license: " + candidates[0]
	}
	primary := fmt.Sprintf("%s (%.0f%%)", primarySPDX, rec.PrimaryConfidence*100)
	return "ambiguous license: primary=" + primary + ", alts=[" + strings.Join(candidates[1:], ", ") + "]"
}

// noticeRequireFetchRecord asks the ledger what it has measured about coord and
// returns the record composition serves, so the notice reads its licence text
// from the strongest measurement rather than from whichever fetch pipeline
// version a fallback list happened to name first.
func (uc *GenerateNoticeUseCase) noticeRequireFetchRecord(
	ctx context.Context,
	coord coordinate.ModuleCoordinate,
) (fetchdomain.FactRecord, error) {
	r, ok, err := fetchports.ComposedFetchRecord(ctx, uc.facts, coord)
	if err != nil {
		return fetchdomain.FactRecord{}, fmt.Errorf("checking fetch record: %w", err)
	}
	if !ok {
		return fetchdomain.FactRecord{}, fmt.Errorf("%w: %s: %s", licenseports.ErrModuleNotFetched, coord, fetchdomain.NotFetchedRemedy(coord, uc.isPrivate))
	}
	return r.FactRecord, nil
}

// licenceGenerations is the optional store capability that lists every
// generation held for a coordinate.
type licenceGenerations interface {
	ListLicenseRecordsFor(ctx context.Context, coord coordinate.ModuleCoordinate, pipelineVersion string) ([]licensedomain.LicenseRecord, error)
}

// supersededOnly counts the generations held for coord when every one derives
// from a superseded artefact, and answers 0 otherwise or when the stores cannot
// say.
func (uc *GenerateNoticeUseCase) supersededOnly(ctx context.Context, coord coordinate.ModuleCoordinate) (int, error) {
	lister, ok := uc.licenses.(licenceGenerations)
	if !ok || coord.IsLocal() {
		return 0, nil
	}
	recs, err := lister.ListLicenseRecordsFor(ctx, coord, uc.pipelineVersion)
	if err != nil || len(recs) == 0 {
		return 0, nil //nolint:nilerr // the plain absence is still true
	}
	ids, err := fetchports.SupersededArtefactsOf(ctx, uc.facts, coord)
	if err != nil {
		return 0, fmt.Errorf("reading superseded local generations of %s: %w", coord, err)
	}
	for _, r := range recs {
		if !ids[r.ArtefactIdentity] {
			return 0, nil
		}
	}
	return len(recs), nil
}
