package kanonarion_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/pkg/kanonarion"
)

// The wrapped message and its chain are all a consumer outside the module is
// told when a facade constructor refuses, so each refusal is checked for the
// facade's context, the cause behind it, and a chain that still reaches it.
func TestFacadeConstructors_AcceptAndRefuseFromThePublishedSurface(t *testing.T) {
	cases := []struct {
		name    string
		accept  func(t *testing.T)
		refuse  func(t *testing.T) error
		context string // what the facade prepends
		cause   string // text of the error the facade wraps
		is      error  // the exported sentinel the chain reaches, if any
	}{
		{
			name:   "ParseModuleHash",
			accept: acceptParseModuleHash,
			refuse: func(*testing.T) error {
				_, err := kanonarion.ParseModuleHash("nocolon")
				return err
			},
			context: "parsing module hash",
			cause:   `invalid module hash "nocolon": expected algorithm:value`,
		},
		{
			name:   "NewModuleHash",
			accept: acceptNewModuleHash,
			refuse: func(*testing.T) error {
				_, err := kanonarion.NewModuleHash("", "x")
				return err
			},
			context: "building module hash",
			cause:   `invalid module hash "":"x": both algorithm and value are required`,
		},
		{
			name:   "ComposeFetchRecords",
			accept: acceptComposeFetchRecords,
			refuse: func(*testing.T) error {
				_, err := kanonarion.ComposeFetchRecords(nil)
				return err
			},
			context: "composing fetch records",
			cause:   "no fetch records to compose",
		},
		{
			name: "ComposeFetchRecords/unreadable module hash",
			refuse: func(*testing.T) error {
				_, err := kanonarion.ComposeFetchRecords([]kanonarion.FactRecord{exampleFactRecord("nocolon")})
				return err
			},
			context: "composing fetch records",
			cause:   `parsing module hash of example.com/mod@v1.0.0: invalid module hash "nocolon": expected algorithm:value`,
		},
		{
			name:   "ParseModuleCoordinate",
			accept: acceptParseModuleCoordinate,
			refuse: func(*testing.T) error {
				_, err := kanonarion.ParseModuleCoordinate("noat")
				return err
			},
			context: `module coordinate "noat"`,
			cause:   `invalid module coordinate "noat": missing @`,
		},
		{
			name:   "NewModuleCoordinate",
			accept: acceptNewModuleCoordinate,
			refuse: func(*testing.T) error {
				_, err := kanonarion.NewModuleCoordinate("", "v1.0.0")
				return err
			},
			context: "module coordinate @v1.0.0",
			cause:   "module path must not be empty",
		},
		{
			name:   "NewDatabaseSnapshot",
			accept: acceptNewDatabaseSnapshot,
			refuse: func(*testing.T) error {
				_, err := kanonarion.NewDatabaseSnapshot("", "v", time.Time{}, "")
				return err
			},
			context: "building database snapshot",
			cause:   `building database snapshot ""@"v": database snapshot is zero`,
		},
		{
			name:   "ParseDatabaseSnapshot",
			accept: acceptParseDatabaseSnapshot,
			refuse: func(*testing.T) error {
				_, err := kanonarion.ParseDatabaseSnapshot("")
				return err
			},
			context: "parsing database snapshot",
			cause:   `parsing database snapshot "": database snapshot is zero`,
		},
		{
			name: "ParseDatabaseSnapshot/wrong part count",
			refuse: func(*testing.T) error {
				_, err := kanonarion.ParseDatabaseSnapshot("a|b")
				return err
			},
			context: "parsing database snapshot",
			cause:   `invalid database snapshot "a|b": expected source@version@retrieved-at@content-hash`,
		},
		{
			name:   "DefaultVCSHostAllowlist",
			accept: acceptDefaultVCSHostAllowlist,
		},
		{
			name:   "NewVCSHostAllowlist",
			accept: acceptNewVCSHostAllowlist,
			refuse: func(*testing.T) error {
				_, err := kanonarion.NewVCSHostAllowlist(nil)
				return err
			},
			context: "VCS host allowlist",
			cause:   "VCS host allowlist must not be empty",
			is:      kanonarion.ErrEmptyVCSHostAllowlist,
		},
		{
			name: "NewVCSHostAllowlist/malformed host",
			refuse: func(*testing.T) error {
				_, err := kanonarion.NewVCSHostAllowlist([]string{"bad host/"})
				return err
			},
			context: "VCS host allowlist",
			cause:   `VCS host "bad host/" must be a bare hostname, not a path (drop everything after the host)`,
		},
		{
			name:   "OpenFrom",
			accept: acceptOpenFrom,
			refuse: func(*testing.T) error {
				_, _, err := kanonarion.OpenFrom(nil)
				return err
			},
			context: "opening kanonarion store",
			cause:   "storage: no storage value",
		},
		{
			name: "OpenFrom/unset stores",
			refuse: func(*testing.T) error {
				_, _, err := kanonarion.OpenFrom(&kanonarion.Storage{})
				return err
			},
			context: "opening kanonarion store",
			cause:   "storage: Facts, Attestations, Audit, Blobs, Walks,",
		},
		{
			name:   "OpenDriverFrom",
			accept: acceptOpenDriverFrom,
			refuse: func(t *testing.T) error {
				_, _, err := kanonarion.OpenDriverFrom(&kanonarion.Storage{}, t.TempDir())
				return err
			},
			context: "opening kanonarion driver",
			cause:   "storage: Facts, Attestations, Audit, Blobs, Walks,",
		},
		{
			name:    "OpenDriverFrom/unparsable configuration",
			refuse:  refuseOpenDriverFromUnparsableConfig,
			context: "opening kanonarion driver",
			cause:   "loading store configuration: invalid YAML",
		},
		{
			name: "OpenDriverFrom/store written by a newer build",
			refuse: func(t *testing.T) error {
				st, _ := completeStorage()
				st.Writable = func(context.Context) error { return kanonarion.ErrStoreSchemaNewer }
				_, _, err := kanonarion.OpenDriverFrom(st, t.TempDir())
				return err
			},
			context: "opening kanonarion driver",
			cause:   kanonarion.ErrStoreSchemaNewer.Error(),
			is:      kanonarion.ErrStoreSchemaNewer,
		},
		{
			name:   "NewStalenessResolver",
			accept: acceptNewStalenessResolver,
			refuse: func(t *testing.T) error {
				t.Setenv("GOPROXY", "off")
				_, err := kanonarion.NewStalenessResolver(nil, kanonarion.StalenessResolverConfig{})
				return err
			},
			context: "kanonarion",
			cause:   "building the staleness resolver's module proxy: GOPROXY=off: the environment declares no module fetching",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.accept != nil {
				tc.accept(t)
			}
			if tc.refuse == nil {
				return
			}
			err := tc.refuse(t)
			if err == nil {
				t.Fatal("no refusal")
			}
			msg := err.Error()
			rest, ok := strings.CutPrefix(msg, tc.context+": ")
			if !ok {
				t.Fatalf("refusal %q does not start with the facade's context %q", msg, tc.context)
			}
			inner := errors.Unwrap(err)
			if inner == nil || inner.Error() != rest {
				t.Fatalf("refusal %q does not wrap its cause: unwraps to %v", msg, inner)
			}
			if !strings.HasPrefix(rest, tc.cause) {
				t.Errorf("refusal %q: cause %q, want it to begin %q", msg, rest, tc.cause)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("refusal %q does not reach %v", msg, tc.is)
			}
		})
	}
}

func acceptParseModuleHash(t *testing.T) {
	h, err := kanonarion.ParseModuleHash("h1:placeholder=")
	if err != nil || h.String() != "h1:placeholder=" {
		t.Fatalf("ParseModuleHash = %q, %v", h, err)
	}
}

func acceptNewModuleHash(t *testing.T) {
	h, err := kanonarion.NewModuleHash("h1", "placeholder=")
	if err != nil || h.String() != "h1:placeholder=" {
		t.Fatalf("NewModuleHash = %q, %v", h, err)
	}
}

func acceptComposeFetchRecords(t *testing.T) {
	c, err := kanonarion.ComposeFetchRecords([]kanonarion.FactRecord{exampleFactRecord("h1:placeholder=")})
	if err != nil || c.MeasurementCount != 1 || c.Identity.IsZero() || c.ModulePath != "example.com/mod" {
		t.Fatalf("ComposeFetchRecords = %+v, %v", c, err)
	}
}

func acceptParseModuleCoordinate(t *testing.T) {
	c, err := kanonarion.ParseModuleCoordinate("example.com/mod@v1.0.0")
	if err != nil || c.Path() != "example.com/mod" || c.Version() != "v1.0.0" {
		t.Fatalf("ParseModuleCoordinate = %q, %v", c, err)
	}
}

func acceptNewModuleCoordinate(t *testing.T) {
	c, err := kanonarion.NewModuleCoordinate("example.com/mod", "v1.0.0")
	if err != nil || c.String() != "example.com/mod@v1.0.0" {
		t.Fatalf("NewModuleCoordinate = %q, %v", c, err)
	}
}

func acceptNewDatabaseSnapshot(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s, err := kanonarion.NewDatabaseSnapshot("example-db", "v1", at, "")
	if err != nil || s.IsZero() || s.String() != "example-db@v1@2026-01-02T03:04:05Z@" {
		t.Fatalf("NewDatabaseSnapshot = %q, %v", s, err)
	}
}

func acceptParseDatabaseSnapshot(t *testing.T) {
	const spelled = "example-db@v1@2026-01-02T03:04:05Z@"
	s, err := kanonarion.ParseDatabaseSnapshot(spelled)
	if err != nil || s.String() != spelled {
		t.Fatalf("ParseDatabaseSnapshot = %q, %v", s, err)
	}
}

func acceptDefaultVCSHostAllowlist(t *testing.T) {
	a := kanonarion.DefaultVCSHostAllowlist()
	if !a.IsDefault() || a.IsEnforcing() || len(a.Hosts()) == 0 {
		t.Fatalf("DefaultVCSHostAllowlist = default %t, enforcing %t, hosts %q", a.IsDefault(), a.IsEnforcing(), a.Hosts())
	}
}

func acceptNewVCSHostAllowlist(t *testing.T) {
	a, err := kanonarion.NewVCSHostAllowlist([]string{"git.example.com"})
	if err != nil || !a.IsEnforcing() || !a.IsAllowed("git.example.com") || a.IsAllowed("other.example.com") {
		t.Fatalf("NewVCSHostAllowlist = hosts %q, enforcing %t, %v", a.Hosts(), a.IsEnforcing(), err)
	}
}

func acceptOpenFrom(t *testing.T) {
	st, closed := completeStorage()
	q, cleanup, err := kanonarion.OpenFrom(st)
	if err != nil || q == nil || q.Fetch == nil {
		t.Fatalf("OpenFrom = %v, %v", q, err)
	}
	if err := cleanup(); err != nil || !*closed {
		t.Fatalf("cleanup = %v, closed %t; want the storage closed", err, *closed)
	}
}

func acceptOpenDriverFrom(t *testing.T) {
	st, closed := completeStorage()
	d, cleanup, err := kanonarion.OpenDriverFrom(st, t.TempDir())
	if err != nil || d == nil || d.LocalWalkExtract == nil {
		t.Fatalf("OpenDriverFrom = %v, %v", d, err)
	}
	if err := cleanup(); err != nil || !*closed {
		t.Fatalf("cleanup = %v, closed %t; want the storage closed", err, *closed)
	}
}

func acceptNewStalenessResolver(t *testing.T) {
	r, err := kanonarion.NewStalenessResolver(nil, kanonarion.StalenessResolverConfig{Upstream: oneModuleUpstream{}})
	if err != nil {
		t.Fatalf("NewStalenessResolver: %v", err)
	}
	answer, err := r.Resolve(t.Context(), "example.com/mod", "v1.0.0")
	if err != nil || answer.LatestVersion != "v1.2.0" {
		t.Fatalf("Resolve = %+v, %v", answer.Record, err)
	}
}

func refuseOpenDriverFromUnparsableConfig(t *testing.T) error {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte("storage: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := kanonarion.OpenDriverFrom(&kanonarion.Storage{}, root)
	return err
}

// exampleFactRecord is a fetch record for a placeholder module whose zip hash
// is moduleHash.
func exampleFactRecord(moduleHash string) kanonarion.FactRecord {
	return kanonarion.FactRecord{
		ModulePath: "example.com/mod", ModuleVersion: "v1.0.0", ModuleHash: moduleHash,
		FetchedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

// Each store embeds its port with no implementation behind it: opening never
// calls a store, so a method call here would be a bug the panic reports.
type (
	composingFacts struct {
		kanonarion.FactStore
		kanonarion.FactRecordComposer
	}
	attestations struct{ kanonarion.AttestationStore }
	audit        struct{ kanonarion.AuditSink }
	blobs        struct{ kanonarion.BlobStore }
	walks        struct{ kanonarion.WalkStore }
	presence     struct{ kanonarion.WalkPresence }
	licences     struct{ kanonarion.LicenseStore }
	interfaces   struct{ kanonarion.InterfaceStore }
	callGraphs   struct{ kanonarion.CallGraphStore }
	outcomes     struct {
		kanonarion.CallGraphOutcomeReader
	}
	examples    struct{ kanonarion.ExampleStore }
	extractions struct{ kanonarion.ExtractionStore }
	vulns       struct{ kanonarion.VulnerabilityStore }
	sboms       struct{ kanonarion.SBOMStore }
	directives  struct{ kanonarion.DirectiveStore }
	goDebug     struct{ kanonarion.GoDebugStore }
	vendor      struct{ kanonarion.VendorStore }
	fips        struct{ kanonarion.FIPSStore }
	stdlib      struct{ kanonarion.StdlibStore }
	staleness   struct{ kanonarion.StalenessLedger }
	native      struct{ kanonarion.NativeStore }
)

// completeStorage is a Storage with every required store set, and whether its
// Close has run.
func completeStorage() (*kanonarion.Storage, *bool) {
	closed := new(bool)
	return &kanonarion.Storage{
		Facts: composingFacts{}, Attestations: attestations{}, Audit: audit{}, Blobs: blobs{},
		Walks: walks{}, WalkPresence: presence{}, Licenses: licences{}, Interfaces: interfaces{},
		CallGraphs: callGraphs{}, CallGraphOutcomes: outcomes{}, Examples: examples{},
		Extractions: extractions{}, Vulnerabilities: vulns{}, SBOMs: sboms{},
		Directives: directives{}, GoDebug: goDebug{}, Vendor: vendor{}, FIPS: fips{},
		Stdlib: stdlib{}, Staleness: staleness{}, Native: native{},
		Close: func() error { *closed = true; return nil },
	}, closed
}

// oneModuleUpstream publishes example.com/mod at v1.2.0 and nothing else.
type oneModuleUpstream struct{}

func (oneModuleUpstream) LatestInfo(_ context.Context, path string) (kanonarion.LatestInfo, error) {
	if path == "example.com/mod" {
		return kanonarion.LatestInfo{Version: "v1.2.0"}, nil
	}
	return kanonarion.LatestInfo{}, kanonarion.ErrPathAbsent
}
