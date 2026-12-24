package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"code.eitanity.com/kanonarion/internal/adapters/clock"
	proxyadapter "code.eitanity.com/kanonarion/internal/adapters/proxy/direct"
	"code.eitanity.com/kanonarion/internal/adapters/sumdb/gosum"
	sumdbretry "code.eitanity.com/kanonarion/internal/adapters/sumdb/retrying"
	"code.eitanity.com/kanonarion/internal/adapters/vcs/gitexec"
	"code.eitanity.com/kanonarion/internal/composition/storage"
	"code.eitanity.com/kanonarion/internal/coordinate"
	"code.eitanity.com/kanonarion/internal/fetch/application"
	"code.eitanity.com/kanonarion/internal/fetch/domain"
	stalegolist "code.eitanity.com/kanonarion/internal/staleness/adapters/golist"
	staledomain "code.eitanity.com/kanonarion/internal/staleness/domain"
	staleports "code.eitanity.com/kanonarion/internal/staleness/ports"
	"github.com/spf13/cobra"
)

type fetchFlags struct {
	force         bool
	strict        bool
	insecure      bool
	skipVCSVerify bool
	goproxy       string
	listVersions  bool
	tool          bool
	project       bool
	gomod         string
	policyPath    string
	// vcsHosts is the effective VCS forge allowlist, resolved once from the
	// depth policy before any fetch runs. The zero value enforces the built-in
	// default set.
	vcsHosts domain.VCSHostAllowlist
	// excludeTests is parsed only so the refusal can name it. A scope fetch
	// populates the store for a walk of that scope; see
	// refuseTestScopeOnRecordingCommand.
	excludeTests bool
	noProgress   bool
	// scopeGoSum is the go.sum beside --gomod's go.mod, the anchor every module
	// it holds is verified against. Empty for a positional fetch.
	scopeGoSum string
}

func newFetchCmd(stdout, stderr io.Writer) *cobra.Command {
	var f fetchFlags

	cmd := &cobra.Command{
		Use: "fetch <module>[@<version>]",
		Annotations: map[string]string{
			annotationStoreIntent: StoreIntentCreate,
			annotationNetworkUse:  NetworkAlways,
			// fetch exists to acquire bytes this host has not got, so no flag
			// makes it offline. A project's modules can still be recorded from
			// a cache the host already holds, and that is a walk, not a fetch.
			annotationOfflineAlternative: "kanonarion walk --gomod ./go.mod --from-modcache",
		},
		Short: "Fetch, verify, and persist a Go module fact record",
		Example: `  kanonarion fetch github.com/spf13/cobra@v1.8.1
  kanonarion fetch github.com/spf13/cobra@latest
  kanonarion fetch github.com/spf13/cobra --list-versions
  kanonarion fetch github.com/spf13/cobra@v1.8.1 --json
  kanonarion fetch github.com/spf13/cobra@v1.8.1 --force --strict --store-root /var/mirror
  kanonarion fetch --gomod ./go.mod
  kanonarion fetch --gomod ./go.mod --tool`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// A GOSUMDB the go command would refuse is refused before any store
			// opens; --list-versions never asks the checksum database.
			if !f.listVersions {
				if err := gosum.CheckConfig(runCaches.env); err != nil {
					return err
				}
			}
			// The fetch stage's allowed_vcs_hosts governs which forges this
			// command may cross-verify against, so resolve the policy once here
			// rather than per module in the scope loop.
			hosts, herr := resolveFetchVCSHosts(cmd.Context(), f.policyPath, stderr)
			if herr != nil {
				return herr
			}
			f.vcsHosts = hosts

			goModScope := f.gomod != "" || f.tool || f.project
			if fetchesOneAgainstProject(args, f) {
				return runFetchAgainstProject(cmd.Context(), args[0], f, stdout, stderr)
			}
			if goModScope {
				if len(args) > 0 {
					return fmt.Errorf("cannot combine a go.mod scope fetch (--gomod/--tool/--project) with a positional argument")
				}
				if f.listVersions {
					return fmt.Errorf("cannot combine --list-versions with a go.mod scope fetch")
				}
				scope, serr := scopeFromFlags(f.tool, f.project)
				if serr != nil {
					return serr
				}
				gomodPath, err := resolveGoModPath(f.gomod)
				if err != nil {
					return err
				}
				return runFetchScope(cmd.Context(), gomodPath, scope, f, stdout, stderr)
			}
			if len(args) == 0 {
				return usageErr(cmd)
			}
			if len(args) > 1 {
				return fmt.Errorf("accepts 1 arg, received %d", len(args))
			}
			return runFetch(cmd.Context(), args[0], f, stdout, stderr)
		},
	}

	cmd.Flags().BoolVar(&f.force, "force", false, "re-fetch even if cached")
	registerAllowVerificationDowngradeFlag(cmd)
	cmd.Flags().BoolVar(&f.strict, "strict", false, "exit non-zero on verification failure")
	cmd.Flags().BoolVar(&f.insecure, "insecure", false, "allow plain HTTP proxy URLs (forces unverified status)")
	cmd.Flags().BoolVar(&f.skipVCSVerify, "skip-vcs-verify", false, "skip git cross-verification; sumdb verification still runs")
	cmd.Flags().StringVar(&f.goproxy, "goproxy", "", "override GOPROXY (default: $GOPROXY or proxy.golang.org)")
	cmd.Flags().BoolVar(&f.listVersions, "list-versions", false, "list available versions from the proxy and exit without fetching")
	cmd.Flags().BoolVar(&f.tool, "tool", false, "fetch the tooling supply chain (the go.mod tool directives' closure) instead of a positional module@version")
	cmd.Flags().BoolVar(&f.project, "project", false, "fetch the complete set: the project's code AND tooling")
	cmd.Flags().StringVar(&f.gomod, "gomod", "", "path to a go.mod file to fetch a dependency scope from (default: ./go.mod); with a module, the project whose go.sum verifies it")
	cmd.Flags().StringVar(&f.policyPath, "policy", "", "path to depth policy YAML (default: search for .kanonarion/policy.yaml)")
	registerRecordedTestScopeFlag(cmd, &f.excludeTests)
	registerNoProgressFlag(cmd, &f.noProgress)

	return cmd
}

// resolveFetchVCSHosts resolves the effective VCS forge allowlist for a fetch
// from the depth policy's fetch stage. An absent policy, or a policy without
// allowed_vcs_hosts, yields the built-in default set; a malformed list is an
// error rather than a silent fall-back to the default, which would verify
// against forges the operator did not authorise.
func resolveFetchVCSHosts(ctx context.Context, policyPath string, stderr io.Writer) (domain.VCSHostAllowlist, error) {
	logger := buildLogger(logLevel, stderr)
	policy, _, err := loadPolicy(ctx, policyPath, logger)
	if err != nil {
		return domain.VCSHostAllowlist{}, fmt.Errorf("loading policy: %w", err)
	}
	hosts, err := policy.FetchStage().VCSHostAllowlist()
	if err != nil {
		return domain.VCSHostAllowlist{}, fmt.Errorf("resolving fetch-stage VCS host allowlist: %w", err)
	}
	return hosts, nil
}

// runFetchScope fetches every module in a go.mod's dependency scope (default
// code, or --tool / --project), continuing on per-module errors.
func runFetchScope(ctx context.Context, gomodPath string, scope depScope, f fetchFlags, stdout, stderr io.Writer) error {
	if rerr := refuseTestScopeOnRecordingCommand("fetch --gomod", f.excludeTests); rerr != nil {
		return rerr
	}
	mods, res, err := resolveScopeModules(ctx, gomodPath, scope, false)
	if err != nil {
		return fmt.Errorf("resolving %s scope: %w", scope, err)
	}
	// The require entries: a fetch of a replaced module is a fetch of the
	// requirement as the walk resolves it, and the walk applies the replacement
	// itself. A local-path replacement is compiled from a directory, so there is
	// nothing published to fetch and its path is never named to a proxy.
	coords := publishedCoords(mods)
	// Which set is about to be fetched, on the same channel as the progress line
	// below it and before the empty-scope return, so a fetch that pulled nothing
	// still says which set was empty.
	if nerr := writeDepScopeNotice(stderr, res, len(mods), false); nerr != nil {
		return nerr
	}
	if len(mods) == 0 {
		// Diagnostic, not data: keep stdout clean so a --json caller reading
		// the per-module object stream is not handed prose on an empty scope.
		_, _ = fmt.Fprintf(stderr, "no %s dependencies found in %s\n", scope, gomodPath)
		return nil
	}
	progress := fmt.Sprintf("fetching %d %s modules from %s", len(coords), scope, gomodPath)
	if local := len(mods) - len(coords); local > 0 {
		progress += fmt.Sprintf("; %d compiled from a local directory, not fetched", local)
	}
	_, _ = fmt.Fprintln(stderr, progress)
	if goSum := filepath.Join(filepath.Dir(gomodPath), "go.sum"); statOK(goSum) {
		f.scopeGoSum = goSum
	}
	var errs []error
	for _, coord := range coords {
		if ferr := fetchOne(ctx, coord, f, stdout, stderr); ferr != nil {
			_, _ = fmt.Fprintf(stderr, "fetch %s: %v\n", coord, ferr)
			errs = append(errs, fmt.Errorf("%s: %w", coord, ferr))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d of %d fetches failed", len(errs), len(coords))
	}
	return nil
}

// runFetch fetches the single module named positionally. The go.mod scope
// flags select the other path entirely, so a positional fetch refuses them by
// name rather than parsing and dropping them; the scope loop calls fetchOne
// directly, where they have already been acted on.
func runFetch(ctx context.Context, arg string, f fetchFlags, stdout, stderr io.Writer) error {
	if err := refuseInapplicableFlags("fetch <module>[@<version>]",
		append(fetchGoModOnlyFlags(f), testScopeNoScopeFlag(f.excludeTests)...)); err != nil {
		return err
	}
	return fetchOne(ctx, arg, f, stdout, stderr)
}

func fetchOne(ctx context.Context, arg string, f fetchFlags, stdout, stderr io.Writer) (err error) {
	logger := buildLogger(logLevel, stderr)

	path, version, err := parseFetchArg(arg, f)
	if err != nil {
		return err
	}

	proxyAdapter, err := proxyadapter.New(runCaches.env, f.goproxy, f.insecure)
	if err != nil {
		return proxyAdapterError(err)
	}

	if f.listVersions {
		return runListVersions(ctx, path, jsonOut, proxyAdapter, stdout)
	}

	if version == "" {
		return moduleVersionRequired("fetch", path)
	}

	coord, err := fetchCoordinate(ctx, arg, path, version, proxyAdapter, stderr)
	if err != nil {
		return err
	}

	if merr := os.MkdirAll(storeRoot, 0o750); merr != nil {
		return fmt.Errorf("creating store root: %w", merr)
	}
	// A writable open through the backend, so the store has a ledger from here on.
	st, err := openStorage(storage.Request{
		StoreRoot: storeRoot, Intent: storage.IntentCreate, SetAside: storeSetAside.report, Logger: logger, Config: activeConfig,
	})
	if err != nil {
		return fmt.Errorf("opening fact store: %w", err)
	}
	// The container's refusal, so fetch cannot write into a store from a newer build.
	if aerr := admitStorage(st, storeRoot); aerr != nil {
		return errors.Join(aerr, storageCloser(st)())
	}
	defer func() {
		if cerr := storageCloser(st)(); cerr != nil && err == nil {
			err = fmt.Errorf("closing fact store: %w", cerr)
		}
	}()
	result, err := executeFetchOne(ctx, st, proxyAdapter, coord, f, logger)
	if err != nil {
		return err
	}

	// Check staleness for pinned versions. Usually one fast request; a lookup the
	// proxy has not finished is re-asked for up to four minutes, narrated on stderr.
	stale := fetchStalenessFor(ctx, fetchStalenessPort(proxyAdapter, coord, f, stderr), coord, version, stderr)

	if err := writeFetchResult(stdout, coord, version, result, stale); err != nil {
		return err
	}

	if f.strict && result.Record.VerificationStatus != string(domain.Verified) {
		return &exitError{code: ExitFailed, msg: "verification failed: " + result.Record.VerificationStatus}
	}
	return nil
}

// fetchesOneAgainstProject reports `fetch <module> --gomod <path>`: one module,
// verified against that project's go.sum.
func fetchesOneAgainstProject(args []string, f fetchFlags) bool {
	return len(args) == 1 && f.gomod != "" && !f.tool && !f.project && !f.listVersions
}

// runFetchAgainstProject fetches one module with the go.sum beside --gomod as
// the anchor it is verified against.
func runFetchAgainstProject(ctx context.Context, arg string, f fetchFlags, stdout, stderr io.Writer) error {
	if err := refuseInapplicableFlags("fetch <module>@<version> --gomod", testScopeNoScopeFlag(f.excludeTests)); err != nil {
		return err
	}
	gomodPath, err := resolveGoModPath(f.gomod)
	if err != nil {
		return err
	}
	if goSum := filepath.Join(filepath.Dir(gomodPath), "go.sum"); statOK(goSum) {
		f.scopeGoSum = goSum
	}
	return fetchOne(ctx, arg, f, stdout, stderr)
}

// parseFetchArg parses the module argument, refusing a private module named on
// its own: a positional fetch has no go.sum to verify it against.
func parseFetchArg(arg string, f fetchFlags) (string, string, error) {
	path, version, err := parseModuleArg(arg)
	if err != nil {
		return "", "", fmt.Errorf("invalid argument %q: %w", arg, err)
	}
	if positional := f.gomod == "" && !f.tool && !f.project; positional || version == "latest" {
		if perr := refusePrivateCoordinate(path, positional); perr != nil {
			return "", "", perr
		}
	}
	return path, version, nil
}

// executeFetchOne fetches coord through the proxy, or through the module
// cache against the scope's go.sum when it is a private module. The scope's
// go.sum also anchors every module it holds, as it does for audit.
func executeFetchOne(ctx context.Context, st *storage.Storage, proxyAdapter *proxyadapter.Proxy, coord coordinate.ModuleCoordinate,
	f fetchFlags, logger *slog.Logger) (application.FetchResult, error) {
	// Retry transient checksum-database failures before they can downgrade the
	// module's verification status, matching the walk path's wiring.
	client, err := gosum.New(runCaches.env, activeConfig.Storage.SumDBCacheDir(storeRoot))
	if err != nil {
		return application.FetchResult{}, fmt.Errorf("creating checksum-database client: %w", err)
	}
	uc, err := projectGoSumAnchor(application.NewFetchModuleUseCase(
		withPrivateRoute(proxyAdapter, "", f.scopeGoSum, logger), gitexec.New(runCaches.env), st.Blobs, st.Facts,
		sumdbretry.New(client, logger), clock.System{}, clock.Monotonic{}, "", logger,
	).WithSigner(storageSigner(st), st.Attestations).
		WithAudit(st.Audit).
		WithAllowVerificationDowngrade(allowVerificationDowngrade), f.scopeGoSum, logger)
	if err != nil {
		return application.FetchResult{}, err
	}
	if uc, err = privateFetchUseCase(uc, f.scopeGoSum, logger); err != nil {
		return application.FetchResult{}, err
	}
	result, err := uc.Execute(ctx, application.FetchRequest{
		Coordinate:    coord,
		Force:         f.force,
		SkipVCSVerify: f.skipVCSVerify,
		VCSHosts:      f.vcsHosts,
	})
	if err != nil {
		return application.FetchResult{}, fmt.Errorf("fetching module: %w", err)
	}
	return result, nil
}

// fetchStalenessPort asks the proxy, or the go command for a private module.
func fetchStalenessPort(proxyAdapter *proxyadapter.Proxy, coord coordinate.ModuleCoordinate, f fetchFlags, stderr io.Writer) staleports.LatestResolver {
	if runCaches.env.PrivateModulePath(coord.Path()) {
		return stalegolist.NewPrivate(runCaches.env, filepath.Dir(f.scopeGoSum), f.goproxy)
	}
	return commandStalenessPort(proxyAdapter, stderr, f.noProgress)
}

func statOK(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// fetchCoordinate is the coordinate to fetch, resolving @latest through the
// proxy.
func fetchCoordinate(ctx context.Context, arg, path, version string, proxyAdapter latestResolver, stderr io.Writer) (coordinate.ModuleCoordinate, error) {
	var err error
	var coord coordinate.ModuleCoordinate
	if version == "latest" {
		coord, err = resolveLatest(ctx, path, proxyAdapter, stderr)
		if err != nil {
			return coordinate.ModuleCoordinate{}, err
		}
	} else {
		coord, err = coordinate.NewModuleCoordinate(path, version)
		if err != nil {
			return coordinate.ModuleCoordinate{}, fmt.Errorf("invalid coordinate %q: %w", arg, err)
		}
	}
	return coord, nil
}

// writeFetchResult reports the fetched record, as JSON or as a status line.
func writeFetchResult(stdout io.Writer, coord coordinate.ModuleCoordinate, version string, result application.FetchResult, stale stalenessInfo) error {
	if jsonOut {
		type fetchOutput struct {
			Record    any           `json:"record"`
			Staleness stalenessInfo `json:"staleness"`
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(fetchOutput{Record: result.Record, Staleness: stale}); err != nil {
			return fmt.Errorf("encoding JSON: %w", err)
		}
	} else {
		status := result.Record.VerificationStatus
		cached := ""
		if result.FromCache {
			cached = " (cached)"
		}
		retracted := ""
		if result.Record.Retracted {
			retracted = " [RETRACTED]"
		}
		resolved := ""
		if version == "latest" {
			resolved = " (resolved from @latest)"
		}
		stalenessNote := fetchStalenessNote(stale)
		if _, err := fmt.Fprintf(stdout, "%s: %s%s%s%s%s\n", coord.String(), status, retracted, resolved, cached, stalenessNote); err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
		if result.Record.VerificationDetail != "" {
			if _, err := fmt.Fprintf(stdout, "  detail: %s\n", result.Record.VerificationDetail); err != nil {
				return fmt.Errorf("writing output: %w", err)
			}
		}
	}
	return nil
}

// stalenessInfo is the `staleness` block of `fetch --json`, and the note beside
// the text line. It is OUTPUT ONLY: nothing here is persisted or hashed — the
// fetch record the run seals is result.Record, which this type never touches —
// so stating an unmeasured column costs no migration and no pipeline version.
type stalenessInfo struct {
	// IsLatest is null when the comparison was not made: a lookup that failed, or
	// an @latest fetch, which resolves the newest version and therefore has no pin
	// to be behind. It used to default to true through both, so a failed lookup
	// and an unasked question both reported the module as current.
	IsLatest *bool `json:"is_latest"`
	// PinAheadOfLatest is true when the requested version sorts ABOVE the
	// newest version published at this path, which is not an upgrade to offer
	// and carries no DaysSince.
	//
	// Emitted on every block, false included, so "measured, and not in that
	// state" is distinguishable from "this build does not derive the field"; a
	// POINTER, and null wherever IsLatest is null, because an unmeasured block
	// made no comparison and a bare false there would be an answer to a
	// question nobody put.
	PinAheadOfLatest *bool `json:"pin_ahead_of_latest"`
	// Unmeasured names why IsLatest is null, from the vocabulary shared with
	// `audit` and `latest` (see staleness.go). Absent on a measured row, which
	// keeps a measured block byte-identical to what it has always emitted.
	Unmeasured    string `json:"staleness_unmeasured,omitempty"`
	LatestVersion string `json:"latest_version,omitempty"`
	// DaysSince is the age of LatestVersion, and shares LatestReleaseAgeDays'
	// shape for the same reason: zero is a real answer — a release that shipped
	// today — and under `omitempty` it was erased, so "released today" and "no
	// publication date" were the same absence. It is emitted on every block,
	// 0 included.
	//
	// Null means there is no age here, which on this surface has three causes,
	// each of them read off the two fields above rather than off this one: the
	// pin is current (IsLatest true, and `fetch` has never reported an age for a
	// coordinate that is not behind), the pin is ahead (PinAheadOfLatest true,
	// no distance to offer), or the proxy supplied no publication date (both
	// false). Null is never a fabricated "released today".
	DaysSince *int `json:"days_since_latest"`
}

// The lookup this surface asks is the staleness context's own port
// (staleports.LatestResolver), not the proxy adapter's method.
//
// It was a locally declared interface over *direct.Proxy, which is how this
// call site came to be the one @latest lookup in the product with no retry in
// front of it: the retry decorator is a decorator on the PORT, and a caller
// that names its own interface over the adapter routes around every decorator
// the port has. Nothing is widened by the change — the port has one method, so
// the dependency is exactly as narrow, and a stub still exercises the failed
// lookup this rendering exists for.

// fetchStalenessFor answers "is the fetched coordinate the newest version", or
// states that it did not.
//
// requestedVersion is what the user wrote, not what was resolved: "@latest" is
// the never-asked case even though the coordinate it produced is pinned.
func fetchStalenessFor(ctx context.Context, proxy staleports.LatestResolver, coord coordinate.ModuleCoordinate, requestedVersion string, stderr io.Writer) stalenessInfo {
	if requestedVersion == "latest" {
		return stalenessInfo{Unmeasured: stalenessNotAsked}
	}
	info, lerr := proxy.LatestInfo(ctx, coord.Path())
	if lerr != nil || info.Version == "" {
		// An empty version with no error is the same absence as an error: there
		// is no version to compare the pin against, so there is no comparison.
		if lerr != nil {
			_, _ = fmt.Fprintf(stderr, "staleness %s: %v\n", coord.Path(), lerr)
		}
		if errors.Is(lerr, staleports.ErrPrivateModule) {
			return stalenessInfo{Unmeasured: stalenessPrivateModule}
		}
		return stalenessInfo{Unmeasured: stalenessLookupFailed}
	}
	// Placed with semver, not string equality, for the same reason the audit and
	// latest rows are: a pin can sort ABOVE @latest, and string equality has no
	// third outcome to put that in.
	pos := staledomain.ComparePin(coord.Version(), info.Version)
	isLatest := pos == staledomain.PinLevel
	ahead := pos == staledomain.PinAhead
	out := stalenessInfo{IsLatest: &isLatest, PinAheadOfLatest: &ahead}
	if !isLatest {
		out.LatestVersion = info.Version
		// The age is only recorded where it means "how long you have been
		// behind"; a pin ahead of the latest tag is behind nothing.
		if pos == staledomain.PinBehind {
			out.DaysSince = latestReleaseAgeDays(info.Time)
		}
	}
	return out
}

// fetchStalenessNote renders the clause the text line carries after the
// verification status. A current pin adds nothing — silence there means
// "measured, and current", which the unmeasured cases must therefore not
// borrow: they say so in words.
func fetchStalenessNote(stale stalenessInfo) string {
	if stale.IsLatest == nil {
		return " [staleness " + stalenessUnmeasuredLabel(stale.Unmeasured) + "]"
	}
	if *stale.IsLatest {
		return ""
	}
	if stale.PinAheadOfLatest != nil && *stale.PinAheadOfLatest {
		return fmt.Sprintf(" [ahead of latest tag: %s]", stale.LatestVersion)
	}
	if stale.DaysSince == nil {
		// A newer version with no publication date: named without an invented
		// age, where it used to read "released today".
		return fmt.Sprintf(" [latest: %s]", stale.LatestVersion)
	}
	if *stale.DaysSince == 0 {
		return fmt.Sprintf(" [latest: %s, released today]", stale.LatestVersion)
	}
	return fmt.Sprintf(" [latest: %s, %d days ago]", stale.LatestVersion, *stale.DaysSince)
}

// latestResolver resolves a module path's @latest to a pinned coordinate. The
// concrete proxy adapter satisfies it; narrowing the dependency here lets the
// resolution logic be tested without a live proxy.
type latestResolver interface {
	Latest(ctx context.Context, path string) (coordinate.ModuleCoordinate, error)
}

// versionLister lists a module path's published versions. The concrete proxy
// adapter satisfies it; see latestResolver for the rationale.
type versionLister interface {
	ListVersions(ctx context.Context, path string) ([]string, error)
}

// resolveLatest calls the proxy to resolve @latest to a pinned coordinate,
// prints the resolution to stderr, and returns the pinned coordinate.
// It is called by both fetch and walk before any store operations.
func resolveLatest(ctx context.Context, path string, proxy latestResolver, stderr io.Writer) (coordinate.ModuleCoordinate, error) {
	coord, err := proxy.Latest(ctx, path)
	if err != nil {
		return coordinate.ModuleCoordinate{}, fmt.Errorf("resolving %s@latest: %w", path, err)
	}
	if _, wErr := fmt.Fprintf(stderr, "resolved %s@latest → %s\n", path, coord.Version()); wErr != nil {
		return coordinate.ModuleCoordinate{}, fmt.Errorf("writing output: %w", wErr)
	}
	return coord, nil
}

// runListVersions queries the proxy for all known versions of path and prints
// them newest-first. With jsonOut the result is a JSON array.
func runListVersions(ctx context.Context, path string, jsonOut bool, proxy versionLister, stdout io.Writer) error {
	versions, err := proxy.ListVersions(ctx, path)
	if err != nil {
		return fmt.Errorf("listing versions for %s: %w", path, err)
	}
	// The empty case is answered on the caller's own channel: under --json an
	// empty array, never a human sentence that fails to parse. Only the text
	// path gets the prose.
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if versions == nil {
			versions = []string{}
		}
		if encErr := enc.Encode(versions); encErr != nil {
			return fmt.Errorf("encoding JSON: %w", encErr)
		}
		return nil
	}
	if len(versions) == 0 {
		if _, wErr := fmt.Fprintf(stdout, "no versions found for %s\n", path); wErr != nil {
			return fmt.Errorf("writing output: %w", wErr)
		}
		return nil
	}
	for _, v := range versions {
		if _, wErr := fmt.Fprintln(stdout, v); wErr != nil {
			return fmt.Errorf("writing output: %w", wErr)
		}
	}
	return nil
}
