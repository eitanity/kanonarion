package application

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/ports"
)

// ErrNoAdvisorySnapshot is the answer of a store that holds no advisory
// database snapshot to read.
var ErrNoAdvisorySnapshot = errors.New("the store holds no advisory database snapshot")

// SnapshotNotHeldError is a pinned snapshot the store does not hold. Held is
// every snapshot it does hold, newest first.
type SnapshotNotHeldError struct {
	Source, Version string
	Held            []domain.DatabaseSnapshot
}

func (e *SnapshotNotHeldError) Error() string {
	return fmt.Sprintf("the store holds no advisory database snapshot %s@%s", e.Source, e.Version)
}

// QueryAdvisoriesUseCase reads the advisories a stored snapshot holds. It
// reads the store only.
type QueryAdvisoriesUseCase struct {
	store  ports.VulnerabilityStore
	reader ports.AdvisoryReader
}

// NewQueryAdvisoriesUseCase constructs a QueryAdvisoriesUseCase.
func NewQueryAdvisoriesUseCase(store ports.VulnerabilityStore, reader ports.AdvisoryReader) *QueryAdvisoriesUseCase {
	return &QueryAdvisoriesUseCase{store: store, reader: reader}
}

// AdvisoryListRequest names the snapshot to read and narrows its advisories.
// SnapshotSource and SnapshotVersion are given together or not at all; neither
// reads the newest stored snapshot. Limit 0 lists every match.
type AdvisoryListRequest struct {
	SnapshotSource  string
	SnapshotVersion string
	Filter          domain.AdvisoryFilter
	Limit           int
	Offset          int
}

// AdvisoryListResult is one page of a snapshot's advisories, newest
// publication first, and the counts that place it.
type AdvisoryListResult struct {
	Snapshot   domain.DatabaseSnapshot
	Advisories []domain.Advisory
	// Total is every advisory the snapshot holds; Matched those the filter
	// kept, before paging.
	Total   int
	Matched int
	// Truncated reports a further match after this page.
	Truncated bool
	// SymbolConsidered is how many advisories every condition but the symbol
	// kept, and SymbolNamesNoFunction how many of those name no function. Both
	// are zero without a symbol filter.
	SymbolConsidered      int
	SymbolNamesNoFunction int
	// SinceCovered is false when the snapshot's own generation is earlier than
	// Filter.Since, so the snapshot cannot hold that window; nil without Since
	// or when the generation is not a time.
	SinceCovered *bool
}

// ListAdvisories reads one stored snapshot and returns the page the request
// names.
func (uc *QueryAdvisoriesUseCase) ListAdvisories(ctx context.Context, req AdvisoryListRequest) (AdvisoryListResult, error) {
	// An unknown state would match nothing and read as an answer.
	if st := req.Filter.State; st != "" && st != domain.AdvisoryLive && st != domain.AdvisoryWithdrawn {
		return AdvisoryListResult{}, fmt.Errorf("advisory state %q: want %q or %q", st, domain.AdvisoryLive, domain.AdvisoryWithdrawn)
	}
	snapshot, err := uc.resolve(ctx, req.SnapshotSource, req.SnapshotVersion)
	if err != nil {
		return AdvisoryListResult{}, err
	}
	all, err := uc.reader.SnapshotAdvisories(ctx, snapshot)
	if err != nil {
		return AdvisoryListResult{}, fmt.Errorf("reading the advisories of snapshot %s@%s: %w", snapshot.Source(), snapshot.Version(), err)
	}
	res := AdvisoryListResult{Snapshot: snapshot, Total: len(all)}
	var matched []domain.Advisory
	for _, a := range all {
		if !req.Filter.MatchesExceptSymbol(a) {
			continue
		}
		if req.Filter.Symbol != "" {
			res.SymbolConsidered++
			if a.NamesNoFunction() {
				res.SymbolNamesNoFunction++
			}
		}
		if req.Filter.Matches(a) {
			matched = append(matched, a)
		}
	}
	domain.SortAdvisories(matched)
	res.Matched = len(matched)
	res.SinceCovered = sinceCovered(snapshot, req.Filter.Since)
	res.Advisories, res.Truncated = pageAdvisories(matched, req.Offset, req.Limit)
	return res, nil
}

// sinceCovered reports whether the snapshot's generation is at or after since;
// nil without since or when the generation is not a time.
func sinceCovered(snapshot domain.DatabaseSnapshot, since *time.Time) *bool {
	if since == nil {
		return nil
	}
	gen, err := time.Parse(time.RFC3339, snapshot.Version())
	if err != nil {
		return nil
	}
	covered := !gen.Before(*since)
	return &covered
}

// pageAdvisories returns the rows from offset, at most limit of them (0 is no limit),
// and whether any row follows.
func pageAdvisories(rows []domain.Advisory, offset, limit int) ([]domain.Advisory, bool) {
	if offset > 0 {
		rows = rows[min(offset, len(rows)):]
	}
	if limit > 0 && len(rows) > limit {
		return rows[:limit], true
	}
	return rows, false
}

// AdvisoryShowResult is one advisory and the snapshot it was read from. Found
// is false when the snapshot holds no advisory of that id or alias; Total is
// then how many it holds.
type AdvisoryShowResult struct {
	Snapshot domain.DatabaseSnapshot
	Advisory domain.Advisory
	Found    bool
	Total    int
}

// ShowAdvisory finds the advisory whose id or alias is id in the named
// snapshot, or the newest when source and version are empty.
func (uc *QueryAdvisoriesUseCase) ShowAdvisory(ctx context.Context, id, source, version string) (AdvisoryShowResult, error) {
	snapshot, err := uc.resolve(ctx, source, version)
	if err != nil {
		return AdvisoryShowResult{}, err
	}
	all, err := uc.reader.SnapshotAdvisories(ctx, snapshot)
	if err != nil {
		return AdvisoryShowResult{}, fmt.Errorf("reading the advisories of snapshot %s@%s: %w", snapshot.Source(), snapshot.Version(), err)
	}
	res := AdvisoryShowResult{Snapshot: snapshot, Total: len(all)}
	for _, a := range all {
		if a.Names(id) {
			res.Advisory, res.Found = a, true
			break
		}
	}
	return res, nil
}

// resolve returns the pinned snapshot, or the newest stored one.
func (uc *QueryAdvisoriesUseCase) resolve(ctx context.Context, source, version string) (domain.DatabaseSnapshot, error) {
	if (source == "") != (version == "") {
		return domain.DatabaseSnapshot{}, errors.New("a snapshot is pinned by its source and its version together")
	}
	if source == "" {
		latest, ok, err := uc.store.GetLatestDatabaseSnapshot(ctx)
		if err != nil {
			return domain.DatabaseSnapshot{}, fmt.Errorf("reading the newest stored snapshot: %w", err)
		}
		if !ok {
			return domain.DatabaseSnapshot{}, ErrNoAdvisorySnapshot
		}
		return latest, nil
	}
	held, err := uc.store.ListDatabaseSnapshots(ctx)
	if err != nil {
		return domain.DatabaseSnapshot{}, fmt.Errorf("listing stored snapshots: %w", err)
	}
	for _, s := range held {
		if s.Source() == source && s.Version() == version {
			return s, nil
		}
	}
	return domain.DatabaseSnapshot{}, &SnapshotNotHeldError{Source: source, Version: version, Held: held}
}

// AdvisoryRefresh states what a refresh of the whole advisory database did.
type AdvisoryRefresh struct {
	// Outcome is RefreshUnchanged or RefreshDownloaded.
	Outcome RefreshOutcome
	// Snapshot is the newest stored snapshot after the refresh.
	Snapshot domain.DatabaseSnapshot
	// PriorVersion is the newest stored generation before it; empty when the
	// store held none.
	PriorVersion     string
	PublishedVersion string
}

// RefreshAdvisoriesUseCase brings the stored advisory database up to date
// with no walk to scope it: any advisory can matter to a full listing.
type RefreshAdvisoriesUseCase struct {
	store    ports.VulnerabilityStore
	database ports.VulnerabilityDatabase
	audit    ports.AuditSink
	logger   *slog.Logger
}

// NewRefreshAdvisoriesUseCase constructs a RefreshAdvisoriesUseCase. A nil
// sink appends nothing.
func NewRefreshAdvisoriesUseCase(store ports.VulnerabilityStore, database ports.VulnerabilityDatabase, sink ports.AuditSink, logger *slog.Logger) *RefreshAdvisoriesUseCase {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &RefreshAdvisoriesUseCase{store: store, database: database, audit: sink, logger: logger}
}

// Refresh reads the published generation and downloads the body only when it
// differs from the newest stored one. Every failure is returned: a refresh
// that could not be made must not read as a stored snapshot still current.
func (uc *RefreshAdvisoriesUseCase) Refresh(ctx context.Context) (AdvisoryRefresh, error) {
	stored, held, err := uc.store.GetLatestDatabaseSnapshot(ctx)
	if err != nil {
		return AdvisoryRefresh{}, fmt.Errorf("reading the newest stored snapshot: %w", err)
	}
	var out AdvisoryRefresh
	if held {
		out.PriorVersion = stored.Version()
	}
	published, err := uc.database.LatestVersion(ctx)
	if err != nil {
		return AdvisoryRefresh{}, fmt.Errorf("reading the published advisory generation: %w", err)
	}
	out.PublishedVersion = published
	if held && published == stored.Version() {
		uc.logger.Info("advisory database refresh: unchanged, keeping stored snapshot", "version", published)
		out.Outcome, out.Snapshot = RefreshUnchanged, stored
		return out, nil
	}
	s, body, err := uc.database.Snapshot(ctx)
	if err != nil {
		return AdvisoryRefresh{}, fmt.Errorf("downloading the advisory database: %w", err)
	}
	defer func() { _ = body.Close() }()
	if s, err = persistSnapshot(ctx, uc.store, uc.audit, s, body, snapshotRouteRefresh); err != nil {
		return AdvisoryRefresh{}, fmt.Errorf("persisting the advisory database: %w", err)
	}
	out.Outcome, out.Snapshot = RefreshDownloaded, s
	return out, nil
}
