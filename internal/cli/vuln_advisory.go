package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/adapters/interrupt"
	vulnapp "code.eitanity.com/kanonarion/internal/vuln/application"
	vuldomain "code.eitanity.com/kanonarion/internal/vuln/domain"

	"github.com/spf13/cobra"
)

// vulnAdvisoryListFlags holds every flag vuln-advisory-list registers.
type vulnAdvisoryListFlags struct {
	limit, offset   int
	module, symbol  string
	state, since    string
	snapshotSource  string
	snapshotVersion string
	fresh           bool
}

func newVulnAdvisoryListCmd(stdout, stderr io.Writer) *cobra.Command {
	var f vulnAdvisoryListFlags
	cmd := &cobra.Command{
		Use: "vuln-advisory-list",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentRead,
			// Only --fresh reaches the network, and only when asked.
			annotationNetworkUse: NetworkNever,
		},
		Short: "List the advisories a stored vulnerability database snapshot holds",
		Long: `vuln-advisory-list reads one stored advisory database snapshot, the newest
by default, and lists its advisories newest publication first: id, state,
CVEs, modules and how many functions each names.

Filters combine and match exactly. --symbol takes the advisory's own
spelling, bare (Framer.ReadFrame) or prefixed with its package path.
--since takes RFC3339 or a date (2026-12-04, read as midnight UTC) and keeps
advisories modified at or after it, each marked new, changed or withdrawn.

Without --fresh the command reads the store only. --fresh first checks the
published generation and downloads the database only when it differs from
the newest stored snapshot.`,
		Example: `  kanonarion vuln-advisory-list --module golang.org/x/net
  kanonarion vuln-advisory-list --since 2026-12-04 --json
  kanonarion vuln-advisory-list --fresh --state withdrawn`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := refuseNegativePaging(f.limit, f.offset); err != nil {
				return err
			}
			req, err := advisoryListRequest(f)
			if err != nil {
				return err
			}
			logger := buildLogger(logLevel, stderr)
			ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
			if err != nil {
				return fmt.Errorf("initialising store: %w", err)
			}
			defer releaseStore(cleanup)
			return runAdvisoryList(cmd.Context(), f.fresh, f.since, req, ctr.QueryAdvisories, ctr.RefreshAdvisories, stdout, stderr)
		},
	}
	cmd.Flags().IntVar(&f.limit, "limit", 20, "maximum number of results to return (0 = unlimited)")
	cmd.Flags().IntVar(&f.offset, "offset", 0, "skip this many results")
	cmd.Flags().StringVar(&f.module, "module", "", "only advisories naming this module path")
	cmd.Flags().StringVar(&f.symbol, "symbol", "", "only advisories naming this function, bare or package-qualified")
	cmd.Flags().StringVar(&f.state, "state", "", "only live or withdrawn advisories (live|withdrawn)")
	cmd.Flags().StringVar(&f.since, "since", "", "only advisories modified at or after this time (RFC3339, or YYYY-MM-DD as midnight UTC)")
	cmd.Flags().StringVar(&f.snapshotSource, "snapshot-source", "", "read this snapshot source (requires --snapshot-version)")
	cmd.Flags().StringVar(&f.snapshotVersion, "snapshot-version", "", "read this snapshot version (requires --snapshot-source)")
	cmd.Flags().BoolVar(&f.fresh, "fresh", false, "refresh the advisory database from the network before listing")
	return cmd
}

// advisoryListRequest validates the flags into a request, before any store is
// opened: every refusal here is an invocation the caller has to change.
func advisoryListRequest(f vulnAdvisoryListFlags) (vulnapp.AdvisoryListRequest, error) {
	if (f.snapshotSource == "") != (f.snapshotVersion == "") {
		return vulnapp.AdvisoryListRequest{}, &exitError{code: ExitConfig,
			msg: "--snapshot-source and --snapshot-version must be provided together"}
	}
	if f.fresh && f.snapshotSource != "" {
		return vulnapp.AdvisoryListRequest{}, &exitError{code: ExitConfig,
			msg: "--fresh lists the newest snapshot it brings in, so it cannot be combined with --snapshot-source/--snapshot-version"}
	}
	if f.fresh && runCaches.env.NetworkForbidden() {
		return vulnapp.AdvisoryListRequest{}, &exitError{code: ExitConfig,
			msg: "--fresh downloads the advisory database, and the environment declares no network (GOPROXY=off); drop --fresh to list the newest stored snapshot"}
	}
	req := vulnapp.AdvisoryListRequest{
		SnapshotSource: f.snapshotSource, SnapshotVersion: f.snapshotVersion,
		Limit: f.limit, Offset: f.offset,
		Filter: vuldomain.AdvisoryFilter{Module: f.module, Symbol: f.symbol},
	}
	switch f.state {
	case "":
	case string(vuldomain.AdvisoryLive), string(vuldomain.AdvisoryWithdrawn):
		req.Filter.State = vuldomain.AdvisoryState(f.state)
	default:
		return vulnapp.AdvisoryListRequest{}, &exitError{code: ExitConfig,
			msg: fmt.Sprintf("--state %q: want live or withdrawn", f.state)}
	}
	if f.since != "" {
		t, err := parseAdvisorySince(f.since)
		if err != nil {
			return vulnapp.AdvisoryListRequest{}, err
		}
		req.Filter.Since = &t
	}
	return req, nil
}

// parseAdvisorySince reads RFC3339 or a plain date. A date is midnight UTC
// because the advisory database stamps every time in UTC.
func parseAdvisorySince(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, value); err == nil {
		return t, nil
	}
	return time.Time{}, &exitError{code: ExitConfig, msg: fmt.Sprintf(
		"parsing --since %q: want RFC3339 (2026-12-04T00:00:00Z) or a date (2026-12-04, read as midnight UTC)", value)}
}

// advisoryListRefreshLine states what a --fresh refresh did.
func advisoryListRefreshLine(r vulnapp.AdvisoryRefresh) string {
	source, version := r.Snapshot.Source(), r.Snapshot.Version()
	if mirror := activeConfig.VulnDB.Mirror(); mirror != "" {
		source += " (mirror " + mirror + ")"
	}
	switch {
	case r.Outcome == vulnapp.RefreshUnchanged:
		return fmt.Sprintf("advisory database: checked %s and found it unchanged at %s; nothing was downloaded", source, version)
	case r.PriorVersion == "":
		return fmt.Sprintf("advisory database: no snapshot was stored; downloaded %s at %s", source, version)
	default:
		return fmt.Sprintf("advisory database: %s advanced %s -> %s; downloaded the new database", source, r.PriorVersion, version)
	}
}

// advisoryRefreshJSON is the refresh statement under --json, in the document
// rather than on stderr.
type advisoryRefreshJSON struct {
	Outcome          string `json:"outcome"`
	PriorVersion     string `json:"prior_version,omitempty"`
	PublishedVersion string `json:"published_version"`
	Statement        string `json:"statement"`
}

func runAdvisoryList(ctx context.Context, fresh bool, sinceArg string, req vulnapp.AdvisoryListRequest,
	uc *vulnapp.QueryAdvisoriesUseCase, refresh *vulnapp.RefreshAdvisoriesUseCase, stdout, stderr io.Writer,
) error {
	var refreshed *advisoryRefreshJSON
	if fresh {
		r, err := refresh.Refresh(ctx)
		if err != nil {
			if interrupt.Cancelled(ctx, err) {
				return stepError(ctx, "advisory database refresh", err)
			}
			return &exitError{code: ExitFailed, msg: fmt.Sprintf(
				"advisory database refresh failed: %v; nothing was listed (drop --fresh to list the newest stored snapshot)", err)}
		}
		line := advisoryListRefreshLine(r)
		if jsonOut {
			refreshed = &advisoryRefreshJSON{Outcome: string(r.Outcome), PriorVersion: r.PriorVersion,
				PublishedVersion: r.PublishedVersion, Statement: line}
		} else if _, werr := fmt.Fprintln(stderr, line); werr != nil {
			return fmt.Errorf("writing output: %w", werr)
		}
		req.SnapshotSource, req.SnapshotVersion = r.Snapshot.Source(), r.Snapshot.Version()
	}
	res, err := uc.ListAdvisories(ctx, req)
	var notHeld *vulnapp.SnapshotNotHeldError
	switch {
	case errors.As(err, &notHeld):
		return snapshotMiss(notHeld.Held, notHeld.Source, notHeld.Version, jsonOut, stderr)
	case errors.Is(err, vulnapp.ErrNoAdvisorySnapshot):
		return writeNoAdvisorySnapshot(stdout, req)
	case err != nil:
		return fmt.Errorf("listing advisories: %w", err)
	}
	doc := newAdvisoryListDoc(res, req, sinceArg, refreshed)
	if jsonOut {
		return writeAdvisoryListJSON(stdout, doc)
	}
	return writeAdvisoryListText(stdout, res, req, doc)
}

// advisoryListAll is the unfiltered listing a zero names.
const advisoryListAll = "kanonarion vuln-advisory-list"

// advisoryListFresh is the invocation that brings in a newer snapshot.
const advisoryListFresh = "kanonarion vuln-advisory-list --fresh"

// writeNoAdvisorySnapshot answers a store holding no snapshot at all.
func writeNoAdvisorySnapshot(stdout io.Writer, req vulnapp.AdvisoryListRequest) error {
	scope := listZeroScope{subject: "advisory database snapshot", produce: advisoryListFresh, listAll: advisoryListAll}
	trunc := listTruncation{limit: req.Limit, subject: "advisories", offset: req.Offset}
	if jsonOut {
		return writeAdvisoryListJSON(stdout, advisoryListDoc{
			Records: []advisoryJSON{}, trunc: trunc, zero: &scope,
		})
	}
	return writeListZeroNotice(stdout, scope)
}

// advisorySinceJSON states the --since window: the time it resolved to and
// whether the snapshot can hold it. Covered is null when the snapshot's
// generation is not a time this build can compare.
type advisorySinceJSON struct {
	Requested string `json:"requested"`
	Time      string `json:"time"`
	Covered   *bool  `json:"covered"`
	// Remedy names the invocation that brings in a snapshot covering the
	// window; present only when it is not covered.
	Remedy string `json:"remedy,omitempty"`
}

// advisorySymbolJSON states what a --symbol filter was compared with.
type advisorySymbolJSON struct {
	Name            string `json:"name"`
	Considered      int    `json:"considered"`
	NamesNoFunction int    `json:"names_no_function"`
}

// advisoryListDoc is the listing document's content before it is written.
type advisoryListDoc struct {
	Records []advisoryJSON
	trunc   listTruncation
	zero    *listZeroScope
	// The fields beside records, each nil when the request did not ask it.
	Snapshot *vulnScanSnapshotJSON
	Held     int
	Matched  int
	Since    *advisorySinceJSON
	Symbol   *advisorySymbolJSON
	Refresh  *advisoryRefreshJSON
}

func newAdvisoryListDoc(res vulnapp.AdvisoryListResult, req vulnapp.AdvisoryListRequest, sinceArg string, refreshed *advisoryRefreshJSON) advisoryListDoc {
	snap := vulnScanSnapshotOf(res.Snapshot)
	doc := advisoryListDoc{
		trunc:    listTruncation{limit: req.Limit, subject: "advisories", truncated: res.Truncated, offset: req.Offset},
		Snapshot: &snap,
		Held:     res.Total,
		Matched:  res.Matched,
		Refresh:  refreshed,
	}
	for _, a := range res.Advisories {
		doc.Records = append(doc.Records, advisoryRow(a, req.Filter.Since, false))
	}
	if since := req.Filter.Since; since != nil {
		doc.Since = &advisorySinceJSON{Requested: sinceArg, Time: ledgerStamp(*since), Covered: res.SinceCovered}
		if res.SinceCovered != nil && !*res.SinceCovered {
			doc.Since.Remedy = advisoryListFresh + " --since " + ledgerStamp(*since)
		}
	}
	if req.Filter.Symbol != "" {
		doc.Symbol = &advisorySymbolJSON{Name: req.Filter.Symbol, Considered: res.SymbolConsidered,
			NamesNoFunction: res.SymbolNamesNoFunction}
	}
	if len(res.Advisories) == 0 {
		scope := advisoryZeroScope(res, req)
		if doc.Since != nil && doc.Since.Remedy != "" {
			scope.produce, scope.keepProduce = doc.Since.Remedy, true
		}
		doc.zero = &scope
	}
	return doc
}

// advisoryZeroScope names what an empty page was compared against: the
// snapshot's advisories, every filter set, or the offset.
func advisoryZeroScope(res vulnapp.AdvisoryListResult, req vulnapp.AdvisoryListRequest) listZeroScope {
	scope := listZeroScope{
		subject: "advisory", subjectPlural: "advisories in snapshot " + snapshotLabel(res.Snapshot),
		considered: res.Total, produce: advisoryListFresh, listAll: advisoryListAll,
	}
	var names, values, fields, kinds []string
	add := func(name, value, field, kind string) {
		names, values, fields, kinds = append(names, name), append(values, value), append(fields, field), append(kinds, kind)
	}
	ff := req.Filter
	if ff.Module != "" {
		add("module", ff.Module, "affected module paths", matchExact)
	}
	if ff.Symbol != "" {
		add("symbol", ff.Symbol, "functions named", matchExact)
	}
	if ff.State != "" {
		add("state", string(ff.State), "state", matchExact)
	}
	if ff.Since != nil {
		add("modified since", ledgerStamp(*ff.Since), "modification time", matchLowerBound)
	}
	if len(names) > 0 {
		scope.filterName = strings.Join(names, " and ")
		scope.filterValue = strings.Join(values, " / ")
		scope.field = strings.Join(fields, ", then the ")
		scope.matchKind = kinds[0]
		for _, k := range kinds[1:] {
			if k != kinds[0] {
				scope.matchKind = strings.Join(kinds, " then ")
				break
			}
		}
	}
	if res.Matched > 0 && req.Offset >= res.Matched {
		scope.filterValue, scope.considered = "", res.Matched
		scope.subjectPlural = "matching advisories in snapshot " + snapshotLabel(res.Snapshot)
		scope.pagedPast = fmt.Sprintf("--offset %d starts past the last one", req.Offset)
	}
	return scope
}

// advisoryListJSON is the listing document: records and paging as every
// listing states them, then the snapshot read and what the filters did.
type advisoryListJSON struct {
	listDocumentJSON
	Snapshot *vulnScanSnapshotJSON `json:"snapshot"`
	Held     int                   `json:"advisories_in_snapshot"`
	Matched  int                   `json:"matched"`
	Since    *advisorySinceJSON    `json:"since"`
	Symbol   *advisorySymbolJSON   `json:"symbol"`
	Refresh  *advisoryRefreshJSON  `json:"refresh"`
}

func writeAdvisoryListJSON(stdout io.Writer, d advisoryListDoc) error {
	records := d.Records
	if records == nil {
		records = []advisoryJSON{}
	}
	out := advisoryListJSON{
		listDocumentJSON: listDocumentJSON{Records: records, listTruncationJSON: d.trunc.statement(),
			SetAside: storeSetAside.take().json()},
		Snapshot: d.Snapshot, Held: d.Held, Matched: d.Matched,
		Since: d.Since, Symbol: d.Symbol, Refresh: d.Refresh,
	}
	if d.zero != nil {
		z := listZeroStatementJSON(*d.zero)
		out.ZeroResult = &z
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encoding JSON: %w", err)
	}
	return nil
}

func writeAdvisoryListText(stdout io.Writer, res vulnapp.AdvisoryListResult, req vulnapp.AdvisoryListRequest, d advisoryListDoc) error {
	var b strings.Builder
	fmt.Fprintf(&b, "snapshot %s holds %d %s; %d match", snapshotLabel(res.Snapshot), res.Total,
		pluralise(res.Total, "advisory", "advisories"), res.Matched)
	if d.Since != nil {
		fmt.Fprintf(&b, " (modified at or after %s)", d.Since.Time)
	}
	b.WriteString("\n")
	if d.Symbol != nil {
		fmt.Fprintf(&b, "%d of the %d %s --symbol was compared with name no function, so no symbol can match them\n",
			d.Symbol.NamesNoFunction, d.Symbol.Considered, pluralise(d.Symbol.Considered, "advisory", "advisories"))
	}
	for _, a := range res.Advisories {
		b.WriteString(advisoryTextRow(a, req.Filter.Since) + "\n")
	}
	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	if d.Since != nil && d.Since.Remedy != "" {
		_, err := fmt.Fprintf(stdout, "snapshot %s was published before %s, so it does not cover the window\n  to bring in a newer snapshot: %s\n",
			snapshotLabel(res.Snapshot), d.Since.Time, d.Since.Remedy)
		if err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
		return nil
	}
	if d.zero != nil {
		return writeListZeroNotice(stdout, *d.zero)
	}
	return writeListTruncationNotice(stdout, d.trunc)
}

// advisoryTextRow is one listing line: id, state, change, CVEs, modules and
// the function count, or that the advisory names no function.
func advisoryTextRow(a vuldomain.Advisory, since *time.Time) string {
	cves := strings.Join(a.CVEs(), ",")
	if cves == "" {
		cves = "no CVE"
	}
	fns := "names no function"
	if n := a.FunctionCount(); n > 0 {
		fns = fmt.Sprintf("%d function%s", n, pluralise(n, "", "s"))
	}
	change := ""
	if since != nil {
		change = fmt.Sprintf("%-10s", a.ChangeSince(*since))
	}
	return fmt.Sprintf("%-14s %-10s %s%s  %s  %s", a.ID, a.State(), change, cves, strings.Join(a.Modules(), ","), fns)
}

// advisoryJSON is one advisory under --json, on the listing and on show. Every
// scalar is present: withdrawn_at null on a live advisory, change null without
// --since, function_count 0 beside names_no_function.
type advisoryJSON struct {
	ID              string               `json:"id"`
	Aliases         []string             `json:"aliases"`
	State           string               `json:"state"`
	WithdrawnAt     *string              `json:"withdrawn_at"`
	Published       string               `json:"published"`
	Modified        string               `json:"modified"`
	ReviewStatus    string               `json:"review_status"`
	Summary         string               `json:"summary"`
	Details         string               `json:"details,omitempty"`
	Change          *string              `json:"change"`
	FunctionCount   int                  `json:"function_count"`
	NamesNoFunction bool                 `json:"names_no_function"`
	Affected        []advisoryModuleJSON `json:"affected"`
	References      []advisoryRefJSON    `json:"references,omitempty"`
}

type advisoryModuleJSON struct {
	Module       string                `json:"module"`
	Ranges       []advisoryRangeJSON   `json:"ranges"`
	CustomRanges []advisoryRangeJSON   `json:"custom_ranges"`
	Packages     []advisoryPackageJSON `json:"packages"`
}

type advisoryRangeJSON struct {
	Type   string              `json:"type"`
	Events []advisoryEventJSON `json:"events"`
}

type advisoryEventJSON struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type advisoryPackageJSON struct {
	Path      string   `json:"path"`
	Functions []string `json:"functions"`
	GOOS      []string `json:"goos"`
	GOARCH    []string `json:"goarch"`
}

type advisoryRefJSON struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// advisoryRow projects an advisory; full adds the details and references
// only vuln-advisory-show prints.
func advisoryRow(a vuldomain.Advisory, since *time.Time, full bool) advisoryJSON {
	out := advisoryJSON{
		ID: a.ID, Aliases: orEmpty(a.Aliases), State: string(a.State()),
		Published: ledgerStamp(a.Published), Modified: ledgerStamp(a.Modified),
		ReviewStatus: a.ReviewStatus, Summary: a.Summary,
		FunctionCount: a.FunctionCount(), NamesNoFunction: a.NamesNoFunction(),
		Affected: []advisoryModuleJSON{},
	}
	if a.Withdrawn != nil {
		w := ledgerStamp(*a.Withdrawn)
		out.WithdrawnAt = &w
	}
	if since != nil {
		c := string(a.ChangeSince(*since))
		out.Change = &c
	}
	for _, m := range a.Affected {
		mj := advisoryModuleJSON{Module: m.Module, Ranges: rangesJSON(m.Ranges), CustomRanges: rangesJSON(m.CustomRanges),
			Packages: []advisoryPackageJSON{}}
		for _, p := range m.Packages {
			mj.Packages = append(mj.Packages, advisoryPackageJSON{Path: p.Path, Functions: orEmpty(p.Functions),
				GOOS: orEmpty(p.GOOS), GOARCH: orEmpty(p.GOARCH)})
		}
		out.Affected = append(out.Affected, mj)
	}
	if full {
		out.Details = a.Details
		for _, r := range a.References {
			out.References = append(out.References, advisoryRefJSON{Type: r.Type, URL: r.URL})
		}
	}
	return out
}

func rangesJSON(rs []vuldomain.AdvisoryRange) []advisoryRangeJSON {
	out := []advisoryRangeJSON{}
	for _, r := range rs {
		rj := advisoryRangeJSON{Type: r.Type, Events: []advisoryEventJSON{}}
		for _, e := range r.Events {
			rj.Events = append(rj.Events, advisoryEventJSON{Introduced: e.Introduced, Fixed: e.Fixed})
		}
		out = append(out, rj)
	}
	return out
}

// orEmpty keeps an array an array at zero length.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func newVulnAdvisoryShowCmd(stdout, stderr io.Writer) *cobra.Command {
	var source, version string
	cmd := &cobra.Command{
		Use: "vuln-advisory-show <id>",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentRead,
			annotationNetworkUse:  NetworkNever,
		},
		Short: "Show one advisory from a stored vulnerability database snapshot",
		Long: `vuln-advisory-show prints one advisory, found by its GO, CVE or GHSA id, from
the newest stored snapshot or the one --snapshot-source/--snapshot-version
names: details, every affected module with its ranges and custom ranges, the
functions it names grouped by package, platforms and references.`,
		Example: `  kanonarion vuln-advisory-show GO-2026-4923
  kanonarion vuln-advisory-show CVE-2026-33817 --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (source == "") != (version == "") {
				return &exitError{code: ExitConfig, msg: "--snapshot-source and --snapshot-version must be provided together"}
			}
			logger := buildLogger(logLevel, stderr)
			ctr, cleanup, err := NewContainer(storeRoot, "", "", false, activeConfig, logger)
			if err != nil {
				return fmt.Errorf("initialising store: %w", err)
			}
			defer releaseStore(cleanup)
			return runAdvisoryShow(cmd.Context(), args[0], source, version, ctr.QueryAdvisories, stdout, stderr)
		},
	}
	cmd.Flags().StringVar(&source, "snapshot-source", "", "read this snapshot source (requires --snapshot-version)")
	cmd.Flags().StringVar(&version, "snapshot-version", "", "read this snapshot version (requires --snapshot-source)")
	return cmd
}

func runAdvisoryShow(ctx context.Context, id, source, version string, uc *vulnapp.QueryAdvisoriesUseCase, stdout, stderr io.Writer) error {
	res, err := uc.ShowAdvisory(ctx, id, source, version)
	var notHeld *vulnapp.SnapshotNotHeldError
	switch {
	case errors.As(err, &notHeld):
		return snapshotMiss(notHeld.Held, notHeld.Source, notHeld.Version, jsonOut, stderr)
	case errors.Is(err, vulnapp.ErrNoAdvisorySnapshot):
		return advisoryMiss(id, vuldomain.DatabaseSnapshot{}, 0, stderr)
	case err != nil:
		return fmt.Errorf("reading advisory %s: %w", id, err)
	case !res.Found:
		return advisoryMiss(id, res.Snapshot, res.Total, stderr)
	}
	if jsonOut {
		snap := vulnScanSnapshotOf(res.Snapshot)
		doc := struct {
			Snapshot vulnScanSnapshotJSON `json:"snapshot"`
			Advisory advisoryJSON         `json:"advisory"`
		}{snap, advisoryRow(res.Advisory, nil, true)}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return fmt.Errorf("encoding JSON: %w", err)
		}
		return nil
	}
	if _, err := io.WriteString(stdout, advisoryShowText(res.Advisory, res.Snapshot)); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	return nil
}

// advisoryMiss refuses an id the snapshot does not hold, exit 4, naming the
// snapshot searched and the refresh that brings in a newer one.
func advisoryMiss(id string, snapshot vuldomain.DatabaseSnapshot, held int, stderr io.Writer) error {
	scope := listZeroScope{
		subject: "advisory", filterName: "advisory id", filterValue: id,
		field: "id and aliases", matchKind: matchExact, considered: held,
		produce: advisoryListFresh, listAll: advisoryListFresh,
	}
	msg := fmt.Sprintf("the store holds no advisory database snapshot, so advisory %q could not be looked up; to bring one in: %s",
		id, advisoryListFresh)
	if !snapshot.IsZero() {
		msg = fmt.Sprintf("no advisory matched %q — compared %s against the id and aliases of all %d %s in snapshot %s; to bring in a newer snapshot: %s",
			id, matchExact, held, pluralise(held, "advisory", "advisories"), snapshotLabel(snapshot), advisoryListFresh)
	}
	if jsonOut {
		doc := struct {
			listZeroJSON
			Snapshot *vulnScanSnapshotJSON `json:"snapshot"`
		}{listZeroJSON: listZeroStatementJSON(scope)}
		if !snapshot.IsZero() {
			s := vulnScanSnapshotOf(snapshot)
			doc.Snapshot = &s
		}
		if err := json.NewEncoder(stderr).Encode(doc); err != nil {
			return fmt.Errorf("encoding zero-result notice: %w", err)
		}
	}
	return &exitError{code: ExitNotFound, msg: msg}
}

// advisoryShowText renders one advisory in full. Functions stay under their
// package, and a custom range is printed beside the range it qualifies so a
// fix stated only there is not read as no fix.
func advisoryShowText(a vuldomain.Advisory, snapshot vuldomain.DatabaseSnapshot) string {
	var b strings.Builder
	state := string(a.State())
	if a.Withdrawn != nil {
		state += " " + ledgerStamp(*a.Withdrawn)
	}
	fmt.Fprintf(&b, "%s  %s\n", a.ID, state)
	fmt.Fprintf(&b, "snapshot:   %s\n", snapshotLabel(snapshot))
	aliases := strings.Join(a.Aliases, ", ")
	if aliases == "" {
		aliases = "none"
	}
	fmt.Fprintf(&b, "aliases:    %s\n", aliases)
	fmt.Fprintf(&b, "published:  %s\n", ledgerStamp(a.Published))
	fmt.Fprintf(&b, "modified:   %s\n", ledgerStamp(a.Modified))
	if a.ReviewStatus != "" {
		fmt.Fprintf(&b, "review:     %s\n", a.ReviewStatus)
	}
	fmt.Fprintf(&b, "summary:    %s\n", a.Summary)
	if n := a.FunctionCount(); n > 0 {
		fmt.Fprintf(&b, "functions:  %d\n", n)
	} else {
		b.WriteString("functions:  the advisory names no function\n")
	}
	for _, m := range a.Affected {
		writeAdvisoryModuleText(&b, m)
	}
	if a.Details != "" {
		fmt.Fprintf(&b, "\ndetails:\n  %s\n", strings.ReplaceAll(strings.TrimSpace(a.Details), "\n", "\n  "))
	}
	if len(a.References) > 0 {
		b.WriteString("\nreferences:\n")
		for _, r := range a.References {
			fmt.Fprintf(&b, "  %-8s %s\n", r.Type, r.URL)
		}
	}
	return b.String()
}

// writeAdvisoryModuleText renders one affected module: its ranges, then each
// package with its platforms and the functions it names.
func writeAdvisoryModuleText(b *strings.Builder, m vuldomain.AdvisoryModule) {
	fmt.Fprintf(b, "\nmodule %s\n", m.Module)
	for _, r := range m.Ranges {
		fmt.Fprintf(b, "  range (%s): %s\n", r.Type, rangeText(r))
	}
	for _, r := range m.CustomRanges {
		fmt.Fprintf(b, "  custom range (%s): %s\n", r.Type, rangeText(r))
	}
	for _, p := range m.Packages {
		line := "  package " + p.Path
		if len(p.GOOS) > 0 {
			line += "  goos: " + strings.Join(p.GOOS, ",")
		}
		if len(p.GOARCH) > 0 {
			line += "  goarch: " + strings.Join(p.GOARCH, ",")
		}
		b.WriteString(line + "\n")
		if len(p.Functions) == 0 {
			b.WriteString("    (names no function)\n")
		}
		for _, fn := range p.Functions {
			fmt.Fprintf(b, "    %s\n", fn)
		}
	}
}

// rangeText renders a range's events in order: "introduced 0, fixed 1.2.3".
func rangeText(r vuldomain.AdvisoryRange) string {
	parts := make([]string, 0, len(r.Events))
	for _, e := range r.Events {
		if e.Introduced != "" {
			parts = append(parts, "introduced "+e.Introduced)
		}
		if e.Fixed != "" {
			parts = append(parts, "fixed "+e.Fixed)
		}
	}
	if !strings.Contains(strings.Join(parts, ","), "fixed ") {
		parts = append(parts, "no fixed version in this range")
	}
	return strings.Join(parts, ", ")
}
