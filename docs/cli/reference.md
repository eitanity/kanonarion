# kanonarion CLI reference

Index of the per-command documentation. Each command's authoritative page
lives in its own file in this directory; this page only links to them.

New to kanonarion? Start with the
[getting-started guide](../getting-started.md) - it sequences these
commands from a fresh checkout to per-module dependency answers.

For semantics that apply across every command - configuration layering,
depth policy, store layout, and exit codes - see
[`conventions.md`](conventions.md).

## Commands by area

### Fetch & walk

- [`fetch`](fetch.md) - fetch, verify, and persist a Go module
- [`walk`](walk.md) - walk a module's dependency closure and persist the walk record (also `walk-list`, `walk-show`, `walk-diff`)
- [`latest`](latest.md) - resolve the latest published version of one or more modules
- [`use`](use.md) - copy walked, verified modules from the store into a local Go module cache

### Extraction stages

- [`extract`](extract.md) - run extraction stages for all modules in a walk
- [`interface`](interface.md) - extract and summarise a module's public API (also `symbol-find`)
- [`interface-diff`](interface-diff.md) - report exported API changes between two versions of a module
- [`callgraph`](callgraph.md) - extract and summarise a module's call graph (also `callers`, `callees`, `implementers`)
- [`local`](local.md) - ingest the working tree's call graph so `callers`/`callees` resolve internal symbols
- [`examples`](examples.md) - harvest Example\* functions
- [`symbol-context`](symbol-context.md) - assemble a per-module symbol record (signature, godoc, examples) for AI context
- [`context`](context.md) - aggregate all stored records for a module into AI-ready context
- [`usage`](usage.md) - report what the analysed project's own code uses from one dependency
- [`dependents`](dependents.md) - find which modules in one build depend on a given module

### Licence & attribution

- [`licence`](license.md) - extract and persist licence information for a Go module
- [`licence-list`](license.md#kanonarion-licence-list) - list licence records, filterable by SPDX identifier, copyright status and the modules one build compiles
- [`license-compat`](license-compat.md) - report licence conflicts in a closure against a target SPDX expression
- [`license-diff`](license-diff.md) - report licence changes between two versions of a module
- [`notice`](notice.md) - generate a deterministic THIRD-PARTY-LICENSES attribution document
- [`licence-model`](licence-model.md) - shared explainers: SPDX expressions, copyright extraction, per-file mode

### Vulnerability & SBOM

- [`vuln-scan`](vuln.md) - scan all modules in a walk for vulnerabilities (and all `vuln-*` companions, including `vuln-advisory-list`/`vuln-advisory-show` for the advisory database itself)
- [`reachability`](reachability.md) - determine whether CVE-affected symbols are reachable in the shipped binary
- [`capability`](capability.md) - report the sensitive capabilities a module's reachable code can use (also diffs two versions)
- [`vuln-scan-rescan`](rescan.md) - re-scan an existing walk against a fresh vulnerability snapshot
- [`sbom`](sbom.md) - generate a Software Bill of Materials for a walk

### Compliance, policy & inspection

- [`audit`](audit.md) - audit direct dependencies from a go.mod (fetch, licence, vuln in one line per module)
- [`directives`](directives.md) - detect, classify & policy-check go.mod/go.work replace & exclude directives
- [`godebug`](godebug.md) - detect, classify & policy-check `//go:debug` settings
- [`vendor`](vendor.md) - analyse a vendored project; detect drift and `modules.txt` inconsistency
- [`fips`](fips.md) - assess FIPS toolchain eligibility and non-FIPS algorithm / cgo-crypto usage
- [`native`](native.md) - record the third-party C/C++ library a cgo module ships and compiles into the binary, and the ones it links but does not ship
- [`native-list`](native.md#native-list---reading-the-records-back-in-bulk) - list the modules examined for native code, filterable by what was found
- [`policy`](policy.md) - `policy validate` and `policy show`
- [`inspect`](inspect.md) - run the full pipeline (walk → extract → vuln-scan → context) for a module
- [`verification-coverage`](verification-coverage.md) - report how a walk's modules were verified, and whether cross-verification collapsed
- [`provenance`](provenance.md) - fork/republication provenance facts for a module (name-path heuristic + licence copyright lines)
- [`config`](config.md) - read and write configuration values
- [`store`](store.md) - inspect and manage the kanonarion store

## Conventions

See [`conventions.md`](conventions.md) for:

- Global conventions (output, store discovery)
- Layered configuration (file → env → flag)
- Depth policy
- Store layout
- **[The exit-code table](conventions.md#exit-codes)** - the authoritative
  definition of every code, which failure class each names, and which commands
  use it. It lives there and only there; per-command `--help` repeats only the
  rows that command can produce.
