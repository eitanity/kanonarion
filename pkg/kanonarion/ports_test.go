package kanonarion_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	callgraphports "code.eitanity.com/kanonarion/internal/callgraph/ports"
	configports "code.eitanity.com/kanonarion/internal/config/ports"
	exampleports "code.eitanity.com/kanonarion/internal/example/ports"
	extractports "code.eitanity.com/kanonarion/internal/extract/ports"
	fetchdomain "code.eitanity.com/kanonarion/internal/fetch/domain"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
	ifaceports "code.eitanity.com/kanonarion/internal/iface/ports"
	licenseports "code.eitanity.com/kanonarion/internal/license/ports"
	sbomports "code.eitanity.com/kanonarion/internal/sbom/ports"
	vulnports "code.eitanity.com/kanonarion/internal/vuln/ports"
	walkports "code.eitanity.com/kanonarion/internal/walk/ports"

	"code.eitanity.com/kanonarion/pkg/kanonarion"
)

// The compile-time assignments below pin every published substitution port to
// the internal interface it must alias (§2.3). Each assigns a typed nil
// of the internal interface to the façade name and back; both directions compile
// only when the two names denote the identical interface type, so a re-wired or
// forked port alias fails the build. These also serve as the reachability proof:
// each named port resolves through pkg/kanonarion.
var (
	_ kanonarion.FactStore          = (fetchports.FactStore)(nil)
	_ fetchports.FactStore          = (kanonarion.FactStore)(nil)
	_ kanonarion.WalkStore          = (walkports.WalkStore)(nil)
	_ walkports.WalkStore           = (kanonarion.WalkStore)(nil)
	_ kanonarion.LicenseStore       = (licenseports.LicenseStore)(nil)
	_ licenseports.LicenseStore     = (kanonarion.LicenseStore)(nil)
	_ kanonarion.InterfaceStore     = (ifaceports.InterfaceStore)(nil)
	_ ifaceports.InterfaceStore     = (kanonarion.InterfaceStore)(nil)
	_ kanonarion.CallGraphStore     = (callgraphports.CallGraphStore)(nil)
	_ callgraphports.CallGraphStore = (kanonarion.CallGraphStore)(nil)
	_ kanonarion.ExampleStore       = (exampleports.ExampleStore)(nil)
	_ exampleports.ExampleStore     = (kanonarion.ExampleStore)(nil)
	_ kanonarion.ExtractionStore    = (extractports.ExtractionStore)(nil)
	_ extractports.ExtractionStore  = (kanonarion.ExtractionStore)(nil)
	_ kanonarion.VulnerabilityStore = (vulnports.VulnerabilityStore)(nil)
	_ vulnports.VulnerabilityStore  = (kanonarion.VulnerabilityStore)(nil)
	_ kanonarion.SBOMStore          = (sbomports.SBOMStore)(nil)
	_ sbomports.SBOMStore           = (kanonarion.SBOMStore)(nil)

	_ kanonarion.BlobStore         = (fetchports.BlobStore)(nil)
	_ fetchports.BlobStore         = (kanonarion.BlobStore)(nil)
	_ kanonarion.BlobPathOptimizer = (fetchports.BlobPathOptimizer)(nil)
	_ fetchports.BlobPathOptimizer = (kanonarion.BlobPathOptimizer)(nil)
	_ kanonarion.BlobIdentity      = fetchports.BlobIdentity{}
	_ fetchports.BlobIdentity      = kanonarion.BlobIdentity{}
	_ kanonarion.BlobKind          = fetchports.BlobKind("")
	_ fetchports.BlobKind          = kanonarion.BlobKind("")

	_ kanonarion.FactRecordLister = (fetchports.FactRecordLister)(nil)
	_ fetchports.FactRecordLister = (kanonarion.FactRecordLister)(nil)
	_ kanonarion.SealedRecord     = fetchdomain.SealedRecord{}
	_ fetchdomain.SealedRecord    = kanonarion.SealedRecord{}
	_ kanonarion.CompositeRecord  = fetchdomain.CompositeRecord{}
	_ fetchdomain.CompositeRecord = kanonarion.CompositeRecord{}

	_ kanonarion.ConfigStore  = (configports.ConfigStore)(nil)
	_ configports.ConfigStore = (kanonarion.ConfigStore)(nil)
	_ kanonarion.Clock        = (fetchports.Clock)(nil)
	_ fetchports.Clock        = (kanonarion.Clock)(nil)
	_ kanonarion.ModuleProxy  = (fetchports.ModuleProxy)(nil)
	_ fetchports.ModuleProxy  = (kanonarion.ModuleProxy)(nil)
	_ kanonarion.VCSClient    = (fetchports.VCSClient)(nil)
	_ fetchports.VCSClient    = (kanonarion.VCSClient)(nil)
	_ kanonarion.SumDBClient  = (fetchports.SumDBClient)(nil)
	_ fetchports.SumDBClient  = (kanonarion.SumDBClient)(nil)

	_ kanonarion.ConfigHashLedger  = (configports.ConfigHashLedger)(nil)
	_ configports.ConfigHashLedger = (kanonarion.ConfigHashLedger)(nil)

	// Signer is aliased in signer.go; pin it here with the other ports.
	_ kanonarion.Signer = (fetchports.Signer)(nil)
	_ fetchports.Signer = (kanonarion.Signer)(nil)
)

// staysInternalPorts is the §3 deny-list: AST/parse-coupled and
// infrastructure-leaning ports that must never become reachable through the
// façade. Enterprise reuses core's implementations of these via the DI
// container, so they need no public contract.
var staysInternalPorts = map[string]bool{
	"Extractor":            true,
	"InterfaceExtractor":   true,
	"CallGraphAnalyser":    true,
	"ReachabilityAnalyser": true,
	"GoModParser":          true,
	"ExampleParser":        true,
	"LicenseDetector":      true,
	"SBOMGenerator":        true,
	"ZipFS":                true,
}

// allowedPortAliases is the closed set of names the façade may alias out of an
// internal ".../ports" package. It is the named substitution-port surface
// (§2.3) plus the supporting value types that travel with those ports
// (BlobIdentity/BlobKind for BlobStore; SubjectDigest/Attestation for Signer).
// Any new ports-package alias outside this set fails
// TestPorts_NoUnexpectedPortAlias, forcing a deliberate decision rather than an
// accidental surface growth.
//
// Three names were added deliberately when the fetch ledger landed:
//
//   - FactRecordLister, the optional capability that returns the individual
//     measurements behind a composed record. It is the port-asymmetry rule
//     working as intended — FactStore grew a capability without growing a
//     method.
//   - BlobIdentity and BlobKind, which replace BlobHandle. A store no longer
//     chooses an artefact's address, so there is no opaque handle to name; an
//     external implementer needs the identity type instead, and cannot build one
//     without the kind.
var allowedPortAliases = map[string]bool{
	"FactStore": true, "FactRecordLister": true,
	"WalkStore": true, "LicenseStore": true,
	"InterfaceStore": true, "CallGraphStore": true, "ExampleStore": true,
	"ExtractionStore": true, "VulnerabilityStore": true, "SBOMStore": true,
	"BlobStore": true, "BlobPathOptimizer": true,
	"BlobIdentity": true, "BlobKind": true,
	"ConfigStore": true, "ConfigHashLedger": true, "Clock": true, "ModuleProxy": true,
	"VCSClient": true, "SumDBClient": true,
	"Signer": true, "SubjectDigest": true, "Attestation": true,
	// The partial-result error the VulnerabilityStore port returns beside an
	// answer: an implementer returns it and a caller matches it.
	"UnreadableRows": true, "UnreadableRow": true,
	// The storage value names every store, so each is a substitution port; the
	// rest are the ports-package types their signatures name, which
	// TestPublishedPortsNameOnlyPublishedTypes requires published.
	"AttestationStore": true, "AuditSink": true, "DirectiveStore": true,
	"GoDebugStore": true, "VendorStore": true, "FIPSStore": true,
	"StdlibStore": true, "StalenessLedger": true, "NativeStore": true,
	"BuildEnvFilter": true, "WalkFilter": true, "WalkSummary": true,
	"CallEdgeRef": true, "CallGraphFilter": true, "CallGraphSummary": true, "EdgeQueryOptions": true,
	"ExampleFilter": true, "ExampleRef": true, "ExampleSummary": true,
	"ExtractionRunFilter": true, "ExtractionRunSummary": true,
	"InterfaceFilter": true, "InterfaceSummary": true, "SymbolRef": true,
	"LicenseFilter": true, "LicenseSummary": true,
	"GoModDownload": true, "ModuleDownload": true, "ModuleInfo": true, "ModuleOrigin": true,
	"SumDBResult": true, "SumDBUnavailability": true,
	"VulnerabilityRecordGeneration": true,
	"WalkPresence":                  true, "CallGraphOutcomeReader": true, "CallGraphOutcome": true,
	// The staleness resolver's upstream, so a consumer can supply its own and
	// still tell an absent path from a failed lookup.
	"LatestResolver": true, "LatestInfo": true,
	// The types QueryCallGraphUseCase's methods take and return, so every one
	// of them can be called from another module.
	"CallGraphCoordinate": true, "CallGraphGeneration": true, "UnservedCoordinate": true,
	"WorktreeRouting": true, "TraversalProgressReporter": true, "InterfaceGeneration": true,
	// The store capabilities a backend's stores may implement, each looked for
	// by a type assertion; FactRecordComposer is required.
	"FactRecordComposer": true, "SupersededArtefactLister": true,
	"CallGraphCoordinateLister": true, "CallGraphForeignModuleReader": true, "CallGraphFrontierFinder": true,
	"CallGraphRecordLister": true, "CallGraphSourceReader": true, "CallGraphUnservedReader": true,
	"CallGraphWorktreeRouter": true, "CallGraphIdenticalGenerationReader": true, "CallGraphWorktreeGenerationReader": true,
	"CallGraphWriteReporter": true, "CallGraphWriteProgress": true,
	"InterfaceRecordLister": true, "InterfaceGenerationLister": true, "InterfaceIdenticalGenerationReader": true,
	"ExampleRecordLister": true, "ExamplePipelinesHeldReader": true, "ExampleIdenticalGenerationReader": true,
	"LicenseRecordLister": true, "LicensePipelinesHeldReader": true, "LicenseIdenticalGenerationReader": true,
	"RoundResolver": true, "RoundAnswer": true,
	"ScanProjectLister": true,
}

// facadeAlias is one exported type-alias declaration in the façade package.
type facadeAlias struct {
	name    string // the exported façade name (LHS)
	pkg     string // the RHS package identifier (e.g. "fetchports")
	sel     string // the RHS internal type name (e.g. "FactStore")
	imports map[string]string
}

// parseFacadeAliases parses every non-test.go file in the façade package and
// returns its exported type-alias declarations. It works at the source level so
// the deny-list guard sees exactly what a consumer could import.
func parseFacadeAliases(t *testing.T) []facadeAlias {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read façade package dir: %v", err)
	}

	fset := token.NewFileSet()
	var aliases []facadeAlias
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		imports := map[string]string{}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			alias := path[strings.LastIndex(path, "/")+1:]
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			imports[alias] = path
		}
		aliases = append(aliases, typeAliasesIn(file, imports)...)
	}
	return aliases
}

// typeAliasesIn lists the exported type aliases file declares.
func typeAliasesIn(file *ast.File, imports map[string]string) []facadeAlias {
	var aliases []facadeAlias
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || !ts.Assign.IsValid() || !ts.Name.IsExported() {
				continue
			}
			a := facadeAlias{name: ts.Name.Name, imports: imports}
			if sel, ok := ts.Type.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok {
					a.pkg = x.Name
				}
				a.sel = sel.Sel.Name
			}
			aliases = append(aliases, a)
		}
	}
	return aliases
}

// TestPorts_StaysInternalNotReachable is the §3 acceptance guard: no
// exported façade alias names a stays-internal port or a *Hasher, on either the
// façade name or the internal type it re-exports.
func TestPorts_StaysInternalNotReachable(t *testing.T) {
	t.Parallel()

	aliases := parseFacadeAliases(t)
	if len(aliases) == 0 {
		t.Fatal("no exported aliases found in façade; parser wiring is broken")
	}
	for _, a := range aliases {
		// The internal name is matched against the port deny-list only out of a
		// ports package: a domain value type may share a port's name
		// (vuln/domain.ReachabilityAnalyser).
		fromPorts := strings.HasSuffix(a.imports[a.pkg], "/ports")
		for _, name := range []string{a.name, a.sel} {
			if staysInternalPorts[name] && (name == a.name || fromPorts) {
				t.Errorf("façade exposes stays-internal port %q (alias %q); it must remain internal", name, a.name)
			}
			if strings.Contains(name, "Hasher") {
				t.Errorf("façade alias %q reaches a Hasher (%q); hashers must stay internal", a.name, name)
			}
		}
	}
}

// TestPorts_NoUnexpectedPortAlias asserts the façade aliases exactly the named
// ports out of internal ".../ports" packages — no more (§2.3). A new
// ports alias outside allowedPortAliases fails here, so the substitution surface
// cannot grow by accident.
func TestPorts_NoUnexpectedPortAlias(t *testing.T) {
	t.Parallel()

	for _, a := range parseFacadeAliases(t) {
		path := a.imports[a.pkg]
		if !strings.HasSuffix(path, "/ports") {
			continue
		}
		if !allowedPortAliases[a.name] {
			t.Errorf("façade aliases %q from %q, which is not an approved substitution-port export", a.name, path)
		}
	}
}
