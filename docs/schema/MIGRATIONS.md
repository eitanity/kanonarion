# Output & Config Schema Migrations

Kanonarion versions schemas **per registered unit** (per-module fact records,
per-stage pipeline versions, the config schema), not via a single global
envelope. This file is the human-readable migration log; it complements the
output-schema stability contract and the store-migration policy.

## Compatibility contract

- Adding a field or a new optional top-level output **section** is a
  non-breaking, additive change. Consumers MUST ignore unknown fields.
- Removing/renaming a field, changing a type, or changing an exit-code meaning
  is breaking and requires a version bump + an entry here.

## Config schema

### v2 → v3

**Additive, backward-compatible.** v3 adds the `storage` section to
`config.yaml`:

- `storage.backend` - the storage backend that holds the store's records,
  default `sqlite`
- `storage.sumdb_cache` - the checksum-database tile cache directory, default
  empty (`<store-root>/sumdb`)

It also lets a file carry one more top-level section per storage backend the
binary registered, named after the backend; `config init` writes the `sqlite`
section, which has no settings. Top-level sections the schema does not define
were already ignored and still are; a registered backend now reads its own.

`config init` and `config set` stamp `version: "3"` on a new file, and append
the `storage` section and each registered backend's section, commented out, to
an existing one. `config show --json` gains a `storage` object and, when the
file carries backend sections, a `sections` object; `config show` lists
`storage.backend` and `storage.sumdb_cache`.

Migration for existing configs: **none required.** A `version: "1"` or
`version: "2"` file has no `storage` section and opens the SQLite store under
the store root exactly as before. A v3 file is refused by a binary that
supports only v2, as every newer config version is.

### v1 → v2

**Additive, backward-compatible.** v2 adds four unified supply-chain
governance blocks to `config.yaml`:

- `directive_policy` - replace/exclude classification outcomes
- `godebug_policy` - red/amber/green tier outcomes
- `vendor_policy` - drift/inconsistency outcomes + `vendor_only`
- `fips_policy` - `required` + `on_deviation`

Migration for existing configs: **none required.** A `version: "1"` file with
no governance blocks continues to load; absent blocks resolve to the default
governance posture (`DefaultConfig`), and an unset outcome resolves to an
implicit allow. To adopt v2 explicitly, set `version: "2"` and add any blocks
you wish to override.

### Additive within v2 - `copyright_declarations`

**Additive, backward-compatible, no version bump.** `config.yaml` gains an
optional top-level `copyright_declarations` section: per module path (optionally
`path@version`), the copyright line a human read upstream, who declared it, when,
and the basis they cite. It exists so `notice` can publish an attribution
document for a module whose archive carries no copyright statement.

All four fields (`copyright`, `declared_by`, `declared_on`, `basis`) are
required; an incomplete entry is refused at config load, naming the coordinate.
`declared_on` is an ISO 8601 date.

Migration for existing configs: **none required.** An absent section resolves to
no declarations and every existing refusal and document is unchanged.

`store config show --json` gains a matching `copyright_declarations` object under
the same additive rule (consumers ignore unknown fields). No store table and no
store migration: a human-supplied copyright is an operator assertion, not a
measurement, so it lives in configuration rather than in the measurement ledger.

### Additive within v2 - attributed `license_overrides`

**Additive in the config file, breaking in one JSON view, no version bump.** An
entry under `license_overrides` may now be written either as the bare SPDX
identifier it has always been

```yaml
license_overrides:
  golang.org/x/mod: MIT
```

or as a mapping that records who determined the licence, when, and what they
read:

```yaml
license_overrides:
  github.com/example/mod:
    spdx: "Apache-2.0"
    declared_by: "you@example.com"
    declared_on: "2026-01-31"
    basis: "README.md at v1.2.3, read 2026-01-31"
```

The attributed form exists because `notice` now honours these entries. An
identifier a reviewer can check against the licence text the module ships needs
no provenance; where the module ships no text — the case the operator is
settling — the three fields are the only thing that makes the determination
auditable, and the attribution document reproduces them.

Provenance is all-or-nothing: an entry giving some of `declared_by`,
`declared_on` and `basis` but not all is refused at config load, naming the
coordinate and the field. `declared_on` is an ISO 8601 date. A mapping form
without `spdx` is refused for the same reason. A key written with no value at
all is still a no-op, as it has always been.

Migration for existing configs: **none required.** Every existing file keeps
loading and resolving identically, and `config get license_overrides.<module>`
still answers with the bare identifier for an entry recorded as one. `config
set license_overrides.<module>` writes the bare form and now refuses, rather
than silently deleting the provenance, when the entry it would replace carries
any.

**Breaking:** `store config show --json` reports each `license_overrides` entry
as an object (`spdx`, plus `declared_by` / `declared_on` / `basis` where
recorded) rather than as a string. A consumer reading that value as a string
reads `.spdx` instead. The text view is unchanged in shape: the value is the
identifier, with the provenance appended in parentheses where it exists.

No store table and no store migration: an operator's determination is an
assertion, not a measurement, so it lives in configuration rather than in the
measurement ledger, and the extraction record it supersedes is left exactly as
the detector wrote it.

## JSON output sections

The following top-level `--json` sections are introduced **additively** by the
supply-chain governance work on top of the shared corpus groundwork. Consumers
pinned to the prior shape are unaffected (unknown-section rule above):

| Section      | Status                |
|--------------|-----------------------|
| `directives` | reserved              |
| `godebug`    | reserved              |
| `vendor`     | reserved              |
| `fips`       | reserved              |

Values added to existing fields, additively (consumers must already accept new
values there, as they did when `verdict` and `reachability_state` gained theirs):

- `reachable.derived_by.fidelity` on a govulncheck finding gains `module`,
  beside `source` and `binary`: a scan under a TinyGo frame whose closure
  compiles C. Existing records are unchanged; no pipeline bump.
- `reachability --json` gains `remedy`, present only on a `not_determined`
  answer whose fidelity is `module`. Additive; absent everywhere else.
- `callers` and `callees` `--transitive --json` gain `answer`
  (`RESOLVED-PRESENT`, `RESOLVED-ABSENT` or `UNRESOLVED`) and `answer_reason`,
  the text after the dash on the text `answer:` line. Both are always present.
  No other field changes, and the single-hop `--json` array is unchanged.
- The `build` object (`vuln-scan-show --json`, `verification-coverage --json`)
  and the SBOM's `kanonarion:build:*` properties gain `goarm`, `tinygo_target`,
  `tinygo_version` and `tinygo_tags` on a TinyGo walk only. They are absent on
  every other walk, so those documents are unchanged.
- On a TinyGo walk only: a `stdlib` finding gains `not_established` and
  `tinygo_note`; a vulnerability record's status and findings axis may read
  `Inconclusive`, and so may a scan run's `findings_status` and
  `overall_status`, with `counts.inconclusive` and an `inconclusive` key on the
  `vuln_scan_completed` event; the `toolchain` section of `vuln-scan --json` and `audit --json`
  gains `tinygo`, in the section's own shape; `native_coverage` gains `tinygo`;
  `vuln-scan-show --json` gains `inconclusive_modules`; and the SBOM gains the
  `github.com/tinygo-org/tinygo` component with `kanonarion:component:tinygo`,
  `kanonarion:tinygo:*` and, on the stdlib component, `kanonarion:stdlib:packages`.
  All are absent on every other walk.
- The call-graph record document (`callgraph-show --json`, and the `local` and
  `callgraph` summary documents) gains `frame`: `text`, `goos`, `goarch`, and
  `goarm`, `tinygo_target`, `tinygo_version`, `tinygo_tags` where set. Absent on
  a record that names no frame. `callgraph-show` text gains a `frame:` line and
  `--history` a `frame:` line per generation, both absent on such a record.

## Store: module `store`, migration 1 - the store plans without statistics

**No table or record change, no pipeline bump.** Migration 1 of the new `store`
module deletes every row of `sqlite_stat1` and `sqlite_stat4`, and the opening
process reloads the empty statistics. Call-graph and interface writes no longer
run `PRAGMA optimize`, so nothing writes statistics, and a fresh store and a
migrated one plan their reads on SQLite's built-in estimates alike. Statistics
left stale by earlier writes had sent symbol and dependency-dispatch reads onto
whole-table scans. Store `v95` -> `v96`; an older build refuses a `v96` store at
the schema gate, naming `store@v1`.

## Fetch record: pipeline `0.6.0` → `0.7.0`

**Derivation change; no record shape change, no store migration.** A `0.7.0`
fetch derives `verification_status` differently in two cases:

- `GOSUMDB` is read as the go command reads it: `<name>[+<key>]`, then an
  optional URL, with the key of `sum.golang.org` built in and
  `sum.golang.google.cn` as its alias. A `0.6.0` build took the first field as
  the host and the second as the key, so a full key, or a name followed by a
  URL, recorded `UnverifiedNoSumDB`; these now record `Verified`. A value the go
  command refuses now stops `fetch`, `audit`, `walk`, `sbom`, `inspect` and
  `OpenDriver` at start-up, exit `20`, with no record written, where `0.6.0`
  recorded `UnverifiedNoSumDB`.
- `fetch --gomod` and `fetch <module>@<version> --gomod` check every module
  against the project's `go.sum`, as `audit` does. Where the checksum database
  cannot answer, a matching module records `VerifiedByGoSum` where `0.6.0`
  recorded `UnverifiedNoSumDB`, and a module whose hash disagrees fails with no
  record. A go.sum match that the git check contradicts records
  `UnverifiedHashMismatch` on every command, `audit` included, where `0.6.0`
  recorded `VerifiedByGoSum`.

Fetch records are append-only, so `0.6.0` rows stay as written. A fetch at
`0.7.0` does not serve a `0.6.0` row from cache: the next fetch of a coordinate
appends a `0.7.0` record, and reads serve it.

## Vulnerability record: pipeline `v26` → `v27`

**Record content change; no store migration; no schema-version bump.** Under
`--tinygo`, every `go` child of a scan, and govulncheck's own loader, runs the
`go` of TinyGo's merged `GOROOT` with `GOTOOLCHAIN=local`. A project whose `go`
line names a newer Go than the installed one was scanned by that newer Go
against its own `GOROOT`, so a closure TinyGo builds with C read as one without:
its findings read `fidelity: source` where they now read `module`. Unchanged
otherwise, and unchanged for every scan without `--tinygo`.

Records are keyed by `(module, version, pipeline_version, snapshot, frame)`:
`v26` rows stay, are not served for a `v27` question, and remain readable in the
ledger. Cost is one re-scan per coordinate.

## Walk record: pipeline `1.11.0` → `1.12.0`, no migration

**Record content change; no DDL and no store migration.** Under `--tinygo`, the
walk lists the closure with the `go` of TinyGo's merged `GOROOT`, merged from the
Go the project's `go` line resolves to on this host. A project whose `go` line
names a newer Go than the installed one recorded every standard package as Go's
and none as TinyGo's; it now records the split TinyGo builds. Unchanged for
every walk without `--tinygo`. Rows at `1.11.0` stay and are re-resolved rather
than read.

## Call graph record: pipeline `0.15.0` → `0.16.0`, and callgraph migration 19 - methods a dependency can call

**Record shape change; store migration 19; no schema-version bump.** An exported
method of a module type records, inside the seal, as `dependency_dispatch`, how a
dependency can call it with no edge in the module's graph: the first conversion
of its type (or a type embedding it) to an interface, or the type passed as a
type argument to a generic declared outside the module or to an owned generic
that converts or hands on that type parameter, with the function and site
(`escape`), and the package-level interfaces declared outside the module
that contain the method and that the type satisfies (`interfaces`); `production`
holds the same over hand-offs outside test code, absent when none is. The field is
omitted when absent, so a node without one marshals to the bytes it always did.
Migration 19 adds its row copy, so an edge answer reads it without decoding the
record:

```sql
CREATE TABLE IF NOT EXISTS callgraph_dependency_dispatch (
    record_content_hash TEXT NOT NULL,
    module_path         TEXT NOT NULL,
    module_version      TEXT NOT NULL,
    pipeline_version    TEXT NOT NULL,
    node_id             TEXT NOT NULL,
    detail              TEXT NOT NULL,
    PRIMARY KEY (record_content_hash, node_id)
);
CREATE INDEX IF NOT EXISTS callgraph_dependency_dispatch_node_idx
    ON callgraph_dependency_dispatch (node_id, pipeline_version)
```

No back-fill: every existing record is at `0.15.0` or earlier, which is never
served at `0.16.0`. Store `v94` -> `v95`.

An empty `callers` answer for such a method reads `UNRESOLVED` naming
`dependency-dispatch-unmeasured`, where a `0.15.0` record read `RESOLVED-ABSENT`.
A non-empty one stays `RESOLVED-PRESENT` and carries the sink on its `answer:`
line; single-hop `--json` states it on stderr. `callers --transitive --json` gains
`dependency_dispatch`, always present, and a `callgraph-show --json` node gains
it, omitted when absent. Where a production hand-off exists, a
`reachability` route root nothing in the module calls reads `ingress`, where it
read `exported-api` or `internal`, and a clean read-time negative search past
such a method that reaches the symbol reads `unconfirmed` and lists that route.

Under `--tinygo`, TinyGo 0.43.0 and 0.44.0 have lowering tables: their records
hold `compiler-inserted` edges and the named wasm export, and are `Extracted`
where they were `Partial` with the lowering sentence, which now lists
`0.42.0, 0.43.0, 0.44.0`. From 0.43.0 a wasm build supports recover, so its
records gain edges to `runtime.setupDeferFrame`, `runtime.destroyDeferFrame`,
`runtime.clearUnwind`, `runtime.unwindPending` and the asyncify panic-replay
functions. TinyGo 0.42.0 records are unchanged. A record under a release no table
covers keeps the cause its load stated (empty, or `module` for a package that
does not compile) where it stated `environment`. No column and no cause value is
added. Such a record, at either cause, is never served as a cache hit, its remedy
names the release instead of the module cache, and its re-run keeps `--tinygo`.
A `callers` or `callees` read over it names the sink `tinygo-lowering-unrecorded`:
on the answer line of a list, as `UNRESOLVED` for an empty answer or a symbol only
such a call reaches (where it read `RESOLVED-ABSENT` or "not in the call-graph
store"), on stderr under single-hop `--json`, and as `tinygo_lowering_unrecorded`,
omitted when absent, on `--transitive --json`. A reachability negative search
over it reads `unconfirmed`, never `confirmed` or `disputed`, and its
`negative_search` gains `tinygo_lowering_unrecorded`; route-root classification
reads it as unavailable; `capability` caveats it. Every re-analysis line keeps
the record's frame flag, `--target` included, except this host's own.
A `0.16.0` record written before this change, `environment` with the sentence,
reads the same; it still ranks below a graph with no environment cause, and a
new one ranks by recency. `local`, `callgraph`, the standard-library extraction
and a scan's on-demand call graph reuse a TinyGo record only under the release
that built it; reads still select on the target.

Under `--tinygo`, four changes to cgo packages:

- With clang 22, a preamble's anonymous `typedef struct`, `union` or `enum` is
  translated as under clang 21: the record is `Extracted` where it was
  `Partial`, cause `module`.
- A cgo package whose imports do not reach `syscall` loads. Its record is
  `Extracted` where it was `Partial` with `could not import syscall (no metadata
  for syscall)`.
- A C type the translation refuses, or a `#cgo CFLAGS` line, leads the detail as
  `kanonarion's cgo translation does not cover what <package> uses: …`, and the
  `undefined: _Cgo_<name>` errors it causes leave the detail. With no other
  compile error the cause is empty where it was `module`; beside one it stays
  `module`. Either record is never served as a cache hit, and `callers` and
  `callees` say a package the gap alone dropped was not analysed. A `0.16.0`
  record written before this change quotes the refusal under `module`; it reads
  as the gap too and is re-measured on the next run.
- A preamble is read with TinyGo's libc headers for the target: one including
  `<stdio.h>` under `wasip1` or `pico` is `Extracted` where it was `Partial`,
  cause `module`. clang's refusal reads `clang rejected the preamble, read with
  TinyGo's <libc> headers: …` (or `with no libc headers`), still `module`. While
  TinyGo has not built the target's libc, the detail leads with `TinyGo has not
  built <libc> for target <target> on this host: <dir> does not exist, …`, the
  cause is `environment`, and the remedy is `tinygo build -target <target>`. A
  `0.16.0` record written before this change quotes `clang rejected the
  preamble: …` under `module`; it is re-measured on the next run.

A package with errors of its own whose SSA construction panics, such as one
calling an undefined name or a C name whose preamble clang refused, states `the
errors stated for <package> leave code SSA cannot build, so it is analysed
without its bodies` where it stated `SSA construction panic for <package>: …`.
Graph, cause and completeness are unchanged; a `0.16.0` record written before
this change keeps the old sentence and is not re-measured for it. Under any
pipeline, a record below `BUILT_WITH_BODIES` whose detail names a limit no
rebuild clears (TinyGo's libc, the cgo translation, the lowering table, the
analysing binary) no longer has `callers`/`callees` prescribe `go generate`.

Records are keyed `(module, version, pipeline_version)`: `0.15.0` rows stay and
become unreachable. Cost is one re-extraction per coordinate on its next
`callgraph` or `local` run.

## Call graph record: pipeline `0.14.0` → `0.15.0` - template text in a package var or an embedded file

**Record content change; no store migration; no schema-version bump.** A
template `Execute` or `ExecuteTemplate` edge's `lookup_name` now also reads the
text `Parse` is given as an unexported package-level var whose only store
outside test code is a constant, or an unexported `//go:embed` `string` or
`[]byte` var naming one file. A
`0.14.0` record left such an edge's `lookup_name` empty. Under `--tinygo`, a
tree whose `go` line names a newer Go than the installed one is loaded with the
`go` of TinyGo's merged `GOROOT`, so its graph holds TinyGo's `reflect` and
`runtime` rather than Go's. A package whose SSA construction panics is now kept
without its bodies and the rest of the program rebuilt, where before the build
went on and could wait forever on the panicked package. Unchanged otherwise.

Records are keyed `(module, version, pipeline_version)`: `0.14.0` rows stay and
become unreachable. Cost is one re-extraction per coordinate on its next
`callgraph` or `local` run.

## Call graph record: pipeline `0.13.0` → `0.14.0`, and callgraph migration 18 - the name a reflective lookup passes

**Record shape change; store migration 18; no schema-version bump.** An edge
records inside the seal, as `lookup_name`, the names a reflective lookup there
may bind: on `reflect.(Value).MethodByName` and `reflect.(*rtype).MethodByName`
a constant name argument; on `text/template` and `html/template` `Execute` and
`ExecuteTemplate` the sorted, comma-joined field and method names in every
template text the caller's module parses, `-` where they name none. It is
empty where the names are not known: a computed name, or a module that calls
`Parse` with non-constant text, `ParseFiles`, `ParseGlob`, `ParseFS`, `Delims`
or `AddParseTree`, or parses no template. The field is omitted when empty, so a
record without one marshals to the bytes it always did.
Migration 18 adds its column copy:

```sql
ALTER TABLE callgraph_edges ADD COLUMN lookup_name TEXT NOT NULL DEFAULT ''
```

No back-fill, and no row is changed: every existing row is at `0.13.0` or
earlier, which is never served at `0.14.0`. Store `v93` -> `v94`.
`callgraph-show --json` edges gain `lookup_name` where set.

The read-time `reachability` search binds each lookup its entry points reach to
the exported methods of its names. A negative past bound lookups only reads
`confirmed` or `disputed`, or keeps the recorded rung where a bound method is in
a module whose graph is not joined; one past a lookup with no known names still
reads `unconfirmed`. Each `reflective_dispatch.sites` entry gains `bound`,
`methods_bound` and, where set, `lookup_name`, and a route hop over an added edge
carries `dispatch.kind` `reflect`. Additive.

The same bump marks as test code (`is_test`) a wrapper SSA builds for a method a
test type promotes from an embedded field, and a generic instance with a type
argument declared in test code. A `0.13.0` record held them as production code,
where a dependency join kept them as calls into a module whose graph is not held.
A record also holds a node for every function of the module built with its
body, including one no edge names: a `0.13.0` record omitted those, so another
module's call to one read as a call into a graph not held. `node_count` grows;
`edge_count` does not.

Records are keyed `(module, version, pipeline_version)`: `0.13.0` rows stay and
become unreachable. Cost is one re-extraction per coordinate on its next
`callgraph` or `local` run.

## SBOM: pipeline `0.10.0` → `0.11.0`

**Document bytes change; no store migration.** The bump makes stored `0.10.0`
documents unreachable through the cache, and a request regenerates. The
document now states only public facts, in CycloneDX fields where one exists:

- **Removed:** `kanonarion:pipeline_version`; `kanonarion:document:timestamp_basis`;
  `kanonarion:licence:newest_extraction`; `kanonarion:stdlib:verification`,
  `verification_detail`, `published_sha256` and `anchor_limitation`;
  every `kanonarion:tinygo:custody:*` property; `kanonarion:native:generation`,
  `confidence`, `advisories_searched` and `licence_determined`; and
  `kanonarion:build:goarm` off `arm`.
- **Offline stdlib:** a `--from-modcache` document's stdlib carries no `hashes`
  (they were over a manifest of the local source, not the published tarball)
  and no `distribution` reference (it named the local `$GOROOT/src` path).
- **Moved:** the stdlib's published checksum is the `distribution` reference's
  `hashes`; a native component's version provenance is its `evidence.identity`,
  and it is a subject of the licence-completeness annotation (exit `1` is unchanged).
- **Renamed:** `kanonarion:build:goos`, `goarch` and `go_version` are
  `cdx:gomod:build:env:GOOS`, `GOARCH` and `GOVERSION`.
- **Tool version:** `metadata.tools` and every annotator name the binary's
  release, not the pipeline version.
- **Serial:** `serialNumber` is an RFC 4122 version-5 UUID over the document's
  bytes with the serial left out, so two different documents never share one.
- **Timestamp:** `metadata.timestamp` is present only with `--generated-at`, and
  such a document is not stored, so a later plain `sbom` is never served it.

## Vulnerability store: module `vuln`, migration 17 - snapshots keyed on their bytes, and where they came from

**A table rebuild, one additive field, no pipeline bump.** Migration 17
rebuilds `vulnerability_snapshots` with the key `(source, version,
content_hash)` and an `origin TEXT NOT NULL DEFAULT ''` column. A version
re-published with different bytes was overwritten in place, so a run's
snapshot could no longer be read; it is now stored beside the first, and the
same bytes again write nothing. Existing rows keep their bytes and read
`origin` `''`, which is `vuln.go.dev`. `config.yaml` gains `vulndb.url`,
additive within v3: the base of a mirror of `vuln.go.dev`. The snapshot object
in records and runs gains `origin`, `omitzero`, so a snapshot not from a
mirror keeps its sealed bytes. Store `v92` -> `v93`; an older build refuses a
`v93` store at the schema gate.

## TinyGo store: module `tinygo`, migration 1 - the release archive a TinyGo walk checked against, and a walk record field

**One new table, one additive walk-record field, no pipeline bump.** A walk
taken with `--tinygo` now checks every file TinyGo's packages compile against
TinyGo's module zip and, for the files the zip does not carry, against the
release archive TinyGo publishes on GitHub. The archive is not kept. Migration
1 of the new `tinygo` module adds one append-only table holding each
measurement of an archive:

```sql
CREATE TABLE IF NOT EXISTS tinygo_release_measurements (
    tinygo_version   TEXT NOT NULL,
    asset            TEXT NOT NULL,
    url              TEXT NOT NULL,
    published_sha256 TEXT NOT NULL,
    observed_sha256  TEXT NOT NULL,
    outcome          TEXT NOT NULL,
    reason           TEXT NOT NULL DEFAULT '',
    manifest         TEXT NOT NULL DEFAULT '',
    measured_at      TEXT NOT NULL,
    PRIMARY KEY (tinygo_version, asset, measured_at, observed_sha256)
)
```

`outcome` is `digest_matched` or `digest_mismatch` when the archive's digest
was compared, `no_digest_published` when the release lists no digest, and
`asset_absent` when it has no such archive or no such release. A failure to
reach GitHub writes no row. `manifest` holds one `<sha256>  <path>` line for
every file under the archive's `src/`, and is empty for every outcome but
`digest_matched`. A walk reads the row appended last for its TinyGo release and
asset, and `walk --force` appends a new one. Store `v91` -> `v92`.

The walk record's TinyGo node gains `tinygo.custody`: the module and its fetch
verification, the archive, its outcome, both digests and the measurement time,
the counts verified by each anchor, the differing files, and the files not
established grouped by reason (each reason once, with its sorted paths). It
is `omitempty`, so every walk recorded before it, and every walk without
`--tinygo`, keeps its content hash and its identity. `--gomod` walks always
re-resolve, so the walk pipeline stays `1.11.0` and the next TinyGo walk
records the field. `walk-show --json` carries it.

An older build meets a `v92` store at the schema gate: it names `tinygo@v1` as
a migration it does not know and refuses, and `store info` still reads the
store.

## Fetch record: pipeline `0.5.0` → `0.6.0`, and fetch migrations 11 and 12 - which directory the VCS check hashed, and the version's own time

**Derivation change, two additive fields, two store migrations.** A module that
lives in a subdirectory of its repository (`service/s3` of the AWS SDK,
`client/v3` of etcd) is tagged under that directory (`service/s3/v1.2.3`), and
the proxy zips that directory alone. A `0.5.0` build looked for the module's
`go.mod` only at the repository root and one level below, hashed the root when
it found none there, and on a route with no proxy `Origin` asked for the
unprefixed tag. Every such module read `VerifiedBySumDBOnly`, "proxy hash …
does not match git checkout hash …", although its tree was never compared.
A `0.6.0` build:

- takes the module's directory from the proxy's `Origin.Subdir`, or derives it
  from the module path and the repository root where no `Origin` is used, and
  asks for the prefixed tag on that route;
- hashes exactly the directory the go command zips: that directory, or its
  major-version subdirectory (`client/v3`) where the go command's rule selects
  it. A directory that is absent, or whose `go.mod` names another module,
  is recorded as such in the detail, and nothing is hashed;
- keeps directories named `.hg`, `.svn` or `.bzr` in the hash, as the go
  command's zip does.

So `git_ref`, `git_commit_hash`, `verification_status` and
`verification_detail` change for nested modules: most move from
`VerifiedBySumDBOnly` to `Verified`.

`FactRecord` gains `git_subdir`, the directory the check hashed, relative to the
repository root: `.` for the root, empty where nothing was hashed and on every
record written before the field. The `fetch_records` table gains a column of the
same name:

```sql
ALTER TABLE fetch_records ADD COLUMN git_subdir TEXT NOT NULL DEFAULT ''
```

The field is `omitempty` in the canonical JSON, so every record written before
it existed keeps its content hash. Store `v89` -> `v90`. `fetch --json` and each
`verification-coverage --json` row always carry `git_subdir`: the directory,
`"."` for the root, or `null` where the record names none.
From a `0.6.0` record, `use` writes `Origin.Subdir` into the `.info` it derives,
as the go command names it (`client` for `go.etcd.io/etcd/client/v3`), and an
SBOM component's `vcs` reference comment names the directory compared. Neither
changes for a record that names no directory.

`FactRecord` also gains `version_time`: the time the module proxy or module
cache gave for the version in its `.info`, in UTC with full precision
(`time.RFC3339Nano`). It is empty where the source gave none, on every record
written before the field, and on a `0.6.0` record written before it. Fetch
migration 12 adds the column:

```sql
ALTER TABLE fetch_records ADD COLUMN version_time TEXT NOT NULL DEFAULT ''
```

It is `omitempty` in the canonical JSON on the same terms as `git_subdir`, and
the pipeline stays `0.6.0`. Store `v90` -> `v91`. `fetch --json` always carries
`version_time`: the time, or `null` where the record holds none. `use` writes it
as the `.info` `Time`, as the go command writes it, and leaves `Time` out where
the record holds none. It used to write the time the store first fetched the
module there.

Fetch records are append-only, so `0.5.0` and older rows stay as written and
keep their detail. A fetch at `0.6.0` does not serve a `0.5.0` row from cache:
the next full fetch of a coordinate (`fetch`, `walk --force`) appends a `0.6.0`
record, and reads serve it. The steps that fetch a `go.mod` alone skip a
coordinate held as a full record at any version, or as a `0.6.0` go.mod-only
record; a coordinate held only as a `0.5.0` go.mod-only record is fetched once
more. A walk or scan that is itself reused fetches nothing.

An older build meets a `v91` store at the schema gate: it names `fetch@v11` and
`fetch@v12`, or `fetch@v12` alone, as migrations it does not know and refuses, and
`store info` still reads the store.

## Native record: pipeline `0.4.0` → `0.5.0`

**Derivation change; no record shape change, no store migration.** `0.4.0`
dropped a source file whose own name begins with `_` or `.` even when it was
compiled through `#include`: a `main` package whose `a.c` does `#include
"_ver.h"` builds and prints the value `_ver.h` defines, while `go list` reports
`CFiles=[a.c]` and `HFiles=[]`. A `0.4.0` record could leave such a file out of
the compiled native sources, and miss the component it declares. `0.5.0`
restores the directory-only rule of `0.3.0`: only a directory element beginning
with `_` or `.`, or a `testdata` element, puts a file out of scope.

Records are keyed by generation (`<pipeline>+recipes.<n>`), so the bump is the
migration: `0.4.0` rows stay and are never served for a `0.5.0` request. Cost is
one re-measurement per coordinate on its next `native` run.

## Fetch record: pipeline `0.4.0` → `0.5.0`

**Derivation change; no record shape change, no store migration.** The checksum
database records two hashes per module version: one for the zip and one for the
`go.mod`. A `0.4.0` build never read the `go.mod` hash, so:

- every go.mod-only record read `UnverifiedNoSumDB`, "checksum database
  returned no go.mod hash", or `VerifiedByGoSum` where a project `go.sum`
  confirmed the `go.mod`. A `0.5.0` record compares the `go.mod` with the
  database: `VerifiedBySumDBOnly` on a match, `UnverifiedHashMismatch` naming
  both hashes on a mismatch;
- a full record never compared its `go.mod` with the database. A `0.5.0` full
  record does, and a mismatch records `UnverifiedHashMismatch`.

Fetch records are append-only, so `0.4.0` rows stay as written. A fetch at
`0.5.0` does not serve a `0.4.0` row from cache: the next full fetch of a
coordinate (`fetch`, `walk --force`) appends a `0.5.0` record, and reads serve
it. The steps that fetch a `go.mod` alone (`vuln-scan`'s module-graph
preparation, the call-graph module cache) skip a coordinate held as a full
record at any version, or as a `0.5.0` go.mod-only record. A coordinate held only
as a `0.4.0` go.mod-only record is fetched again: the next scan that needs its
`go.mod` downloads it from the proxy, verifies it and appends a `0.5.0` record,
which reads then serve. A walk or scan that is itself reused fetches nothing.
Cost is one proxy `go.mod` request per such coordinate, once; the checksum
database answers from its local cache when it already holds the lookup.

## Vulnerability record: pipeline `v25` → `v26`

**Derivation change; one additive field, hash-transparent when unset; no store
migration.** Three changes to how a record is derived:

- **A metadata-only record takes the reachability step.** Under
  `vuln-scan --reachability`, a finding on an `Unscannable` record whose
  advisory names symbols is searched over the module's call graph, extracted on
  demand as for an analysed record. Coverage stays `Unscannable`. At `v25` such a
  finding was always `not_analysed`.
- **`reachable.derived_by.graph_pipeline`** names the call-graph pipeline of the
  graph a `callgraph-bfs` answer was read from. It is `omitzero`, so a record
  without it hashes as before.
- **The isolated scan reads what `./...` reads.** The go.mod synthesised for a
  module zip with none takes its requires only from packages `./...` matches:
  not from `_`/`.`-prefixed or `testdata` directories, `vendor/`, nested
  modules, or `_`/`.`-prefixed files. `github.com/klauspost/cpuid@v1.2.3` no
  longer requires `golang.org/x/net` for its `testdata/getall.go`, nor
  `github.com/shirou/gopsutil@v3.21.11+incompatible` `golang.org/x/tools` for
  its `_tools/`. The binary-mode package pick skips the same directories, a
  go.mod below the module root no longer counts as the module's own, and the
  synthesised go.mod is written at the zip's `path@version` directory.

Records are keyed by `(module, version, pipeline_version, snapshot, frame)`, so
the bump is the migration: `v25` rows stay, are not served for a `v26` question,
and remain readable in the ledger. Cost is one re-scan per coordinate.

## Native record: pipeline `0.3.0` → `0.4.0`

**Derivation change; no record shape change, no store migration.** Superseded
by `0.5.0`. A source
file whose own name begins with `_` or `.` is out of scope even in a directory
the go tool builds, as the go tool ignores it: beside `_helper.c`, `go list`
names only the other `.c` file, and linking fails with `undefined reference to
helper`. A `0.3.0` record could count such a file as compiled native source.

Records are keyed by generation (`<pipeline>+recipes.<n>`), so the bump is the
migration: `0.3.0` rows stay and are never served for a `0.4.0` request. Cost is
one re-measurement per coordinate on its next `native` run.

## Call graph record: pipeline `0.12.0` → `0.13.0`

**Derivation and record shape change; no store migration.** Under a TinyGo
frame (`--tinygo`) a record now carries three things inside its seal: edges of
kind `compiler-inserted`, the runtime calls TinyGo's compiler emits for maps,
strings, channels, `append`, panics, bounds checks, `go`, `defer` and heap
allocation; edges of kind `linkname`, from a declaration without a body to the
function `//go:linkname` makes implement it; and an `interrupt_handler` node
fact on each function handed to `runtime/interrupt.New`. The `export_directive`
fact is also read from TinyGo's own packages, a wasm build's
`runtime.wasmEntryCommand` carries it as `wasmexport` `_start` (TinyGo exports
that entry by name), and an `//export` or
`//go:export` on a declaration without a body no longer records one, under any
frame. The node fact is omitted when absent, so every record without one
marshals to the bytes it always did. A record under the host frame or
`--target` is unchanged apart from its pipeline version, unless one of the
module's own declarations without a body carried `//export`.

A `0.12.0` TinyGo-frame record lacks the two edge kinds and the handler fact,
and has no export directive on TinyGo's own packages, so it is not served for a
`0.13.0` request. Records are keyed `(module, version, pipeline_version)`:
`0.12.0` rows stay and become unreachable. Cost is one re-extraction per
coordinate on its next `callgraph` or `local` run. No released build wrote
`0.12.0`.

## Call graph record: pipeline `0.11.0` → `0.12.0`

**Derivation change; no record shape change, no store migration.** Under a
TinyGo frame (`--tinygo`), TinyGo's own packages — those whose directory or
files resolve under `$(tinygo env TINYGOROOT)/src`, such as `machine`,
`device/arm`, `runtime` and `internal/task` — are now analysed with bodies:
their functions keep `module ''` and `role: external`, and their call edges,
including calls back into the analysed module, are recorded. They are no longer
listed in the record's `stdlib_packages`. Packages that resolve under Go's own
GOROOT stay standard library. A record under the host frame or `--target` is
unchanged apart from its pipeline version.

A `0.11.0` TinyGo-frame record holds TinyGo's packages as bodiless externals,
so it is not served for a `0.12.0` request. Records are keyed
`(module, version, pipeline_version)`: `0.11.0` rows stay and become
unreachable. Cost is one re-extraction per coordinate on its next `callgraph`
or `local` run.

## Call graph record: pipeline `0.10.0` → `0.11.0`

**Record shape change; store migration 17; no schema-version bump.** A record
now carries the **build frame** it was extracted under, inside its seal: `GOOS`,
`GOARCH` and `GOARM` as the loader's own go command resolved them, and the
TinyGo target, release and build tags when `--tinygo` was declared. The field is
omitted when zero, so every stored record still marshals to the bytes it was
sealed over.

Every call-graph read now selects by frame: the one the invocation declares
with `--target`, `--goos`/`--goarch` or `--tinygo`, or this host's. `local`,
`callgraph` and `callgraph-show` take those flags, and one working tree holds
one record per frame. `reachability --local --json` carries the probe's `frame`
in the same shape (additive).

A `0.10.0` record names no frame, so it cannot be served to a read that names
one, and the bump is what keeps it from being read as this host's. Records are
keyed `(module, version, pipeline_version)`: `0.10.0` rows stay, become
unreachable, and are never served for a `0.11.0` request. Cost is one
re-extraction per coordinate on its next `callgraph` run; run `kanonarion local
.` in each ingested tree whose answers you rely on.

## Call graph record: pipeline `0.9.0` → `0.10.0`

**Derivation change; no record shape change, no schema bump, no store
migration.** Two changes to how a record is derived:

- **A `replace` of the module's own nested module onto an absent directory is
  dropped**, and named in `dropped_replaces` as an out-of-tree drop is.
  `go.opentelemetry.io/otel@v1.44.0` and later replace `…/otel/metric =>
  ./metric` and `…/otel/trace => ./trace`; the zip format leaves both out, so a
  `0.9.0` record of `otel@v1.45.0` is `LoadFailed` with no nodes. At `0.10.0` it
  is `Extracted` with 50,798 nodes and 207,289 edges.
- **A failed load leads with the go command's error on a dependency.** A
  `replace example.com/other => ./other` with `./other` absent read only as
  `could not import example.com/other (invalid package name: "")`; it now leads
  with `replacement directory ./other does not exist`.

Records are keyed `(module, version, pipeline_version)`, so the bump is the
migration: `0.9.0` rows stay, become unreachable, and are never served for a
`0.10.0` request. Cost is one re-extraction per coordinate on its next
`callgraph` run; run `kanonarion local .` in each ingested tree whose answers you
rely on.

## Interface record: pipeline `0.6.0` → `0.7.0`

**Derivation change; no record shape change, no store migration.** Extraction
skips every file and directory whose name begins with `_` or `.`, at any depth,
as the go tool does. A `0.6.0` record of `github.com/go-chi/chi/v5@v5.0.7` holds
16 packages, 14 of them under `_examples/`; at `0.7.0` it holds the 2 that
`go list ./...` names, and `symbol-find` and `interface-diff` no longer answer
from example code. A directory holding only `_`- or `.`-named Go files is no
longer recorded as a package.

Migration: **none.** Reads key on the pipeline version.

## Call graph record: pipeline `0.8.0` → `0.9.0`

**Record shape change; no schema bump, no store migration.** A call-graph
record gains `dependency_packages`, omitted when empty: every import path of
the analysed build that the go command placed in a module other than the
analysed one, sorted. It is inside the record's content hash. Records live in
the sealed blob, so no table changes. Records are keyed `(module, version,
pipeline_version)`, so the bump is the migration: `0.8.0` rows stay, become
unreachable, and are never served for a `0.9.0` request. Cost is one
re-extraction per coordinate on its next `callgraph` run. Ingested working
trees are stranded on the same terms: run `kanonarion local .` in each tree
whose answers you rely on.

**What a `0.8.0` record gets wrong.** A dependency's vulnerability negative
measured in a project is searched over the dependency's own graph only, which
holds none of the project's entry points, so it can neither be disputed nor
confirmed from them. With a `0.9.0` project graph the search joins the
project's graph to the dependency's, kept to the packages listed here.

## Call graph record: pipeline `0.7.0` → `0.8.0`

**Record shape change; no schema bump, no store migration.** A call-graph node
gains `export_directive`, omitted when absent, so a node without one marshals to
the bytes it always did. Nodes live in the sealed record blob, not in a column,
so no table changes. Records are keyed `(module, version, pipeline_version)`, so
the bump is the migration: `0.7.0` rows stay, become unreachable, and are never
served for a `0.8.0` request. Cost is one re-extraction per coordinate on its
next `callgraph` run. Ingested working trees are stranded on the same terms: run
`kanonarion local .` in each tree whose answers you rely on.

**What the field holds.** The directive a package-level function's doc comment
carries — `kind` is `wasmexport`, `export` (`//export`, and TinyGo's
`//go:export`) or `interrupt` (TinyGo's `//go:interrupt`) — and the exported
`name`, absent for an interrupt. A directive on a method, or one with no name,
records nothing and is logged as `callgraph_export_directive_unattributed`. A
record carrying an unknown kind, an export with no name or an interrupt with one
is refused on write and on read.

**What a `0.7.0` record gets wrong.** A function the WebAssembly host, C code or
the hardware calls is not an entry point. A route rooted at it classifies
`internal`, and the read-time negative search does not root at it, so a
vulnerable symbol reached only through it is not reported as disputed. Re-extract
to correct it.

## `audit`, `context` and `latest` --json: the per-module envelope

**Breaking output-shape change; no store migration, no record or pipeline bump.**
Nothing stored changes.

Each command answered with a bare JSON array of module rows. An array has nowhere
to put a fact about the RUN, so the facts printed on stderr — which dependency
scope resolved the rows, how many modules, the flag that narrows it, and for
`context` which build the vulnerability answers were read in — reached a `--json`
consumer nowhere.

**The new shape.** One JSON object at every form and count, rows in `modules`:

```
{ "dependency_scope": {...}|null, "module_count": N, "narrow_with": "--exclude-tests",
  "rooting": {...}|null,          // context only
  "modules": [ ...the rows, unchanged... ] }
```

The rows themselves are unchanged.

## The standard library gets a call graph: no migration and no bump

**No store migration, no schema-version bump, no pipeline bump.** The call-graph
ledger gains a third `analysis_source` value and both the call-graph record and
the vulnerability finding gain one `omitempty` field each, absent from every
record already written — so every stored record re-marshals to the bytes it was
sealed over and keeps its content hash verifiable. The three canonical-shape
goldens are untouched, which is the evidence.

**What is new.**

- `callgraph_records.analysis_source` may read `toolchain-source`: a graph built
  from an installed toolchain's own `$GOROOT/src`, which is neither a published
  zip nor a mutable checkout. The record's `artefact_identity` names the
  published `go<VERSION>.src.tar.gz` the standard library's chain of custody
  holds; `worktree_digest` names the source tree the analysis actually read, and
  is what tells two such records apart.
- `callgraph_records` gains `stdlib_packages`: the standard-library closure of
  the build the graph was taken of, as the go command resolved it. It is what a
  read needs to know which standard-library code a binary CONTAINS, which a call
  graph alone cannot say.
- A vulnerability finding gains `affected_packages`: the import paths the
  advisory names its symbols in. An advisory lists symbols per package and the
  flat symbol list lost which; one coordinate can hold many packages, and
  `stdlib` holds 362.

**What an old record reads as.** An absent `stdlib_packages` is "the closure was
not recorded", never "this build links no standard library". A read that joins a
build's graph to the standard library's refuses rather than guessing, and names
the re-analysis. An absent `affected_packages` leaves a search unscoped, exactly
as it was.

**No re-scan is owed to keep answering.** Re-extraction is what adds the two
fields, and the surfaces that use them say so where they are missing.

## Licence record: pipeline `1.3.0` → `1.4.0`

**No shape change; not hash-transparent.** Where a module carries several root
licence files, the choice between an election (`A OR B`) and separate grants
(`A AND B`) was read off the file names, and any name carrying a licence-file
stem counted: `LICENSE-`, `LICENCE-`, `COPYING-`, the reversed `<NAME>-LICENSE`,
or a bare shorthand such as `APLv2`.

A suffix does not have to name a licence. `LICENSE-SQLITE_VEC` and
`LICENSE-THIRD-PARTY` name the component the file covers, and the record then
offered an election neither module grants.

The name is now tested against the identifier the detector matched **in that
file**, through an alias table (`APACHE`, `APACHE-2`, `APLv2` → `Apache-2.0`;
`BSD`, `BSD3` → `BSD-3-Clause`; `GPLv3` → `GPL-3.0`; `GO` → `BSD-3-Clause`;
otherwise the identifier itself). The election is emitted only when at least one
root file names its own licence and no stem-carrying file names something else.
A plain `LICENSE`, `COPYING`, `COPYRIGHT` or `UNLICENSE` beside a named file
stays neutral. Everything else takes the separate-grants reading: `A AND B`,
per-arm `arm_grants`, and merged obligations labelled an upper bound.

**Reads that change.** For a module whose name-based election is withdrawn,
`expression` moves from `A OR B` to `A AND B`, `expression_basis` from
`election: one file per licence (…)` to `split: one file per licence, none
naming a choice`, `arm_grants` and `obligations_reading` appear, and
`elective_obligations` and `license_electable_arms` disappear. `license`,
`license-list`, `license-diff`, `audit`, `context`, `sbom`, `notice` and
`license-compat` all follow the record.

Migration: **none.** Reads key on the pipeline version. Records are keyed
(module, version, pipeline_version), so the 1.3.0 rows stay readable as what the
earlier generation concluded; re-derivation is a re-extraction, because the file
names live only in the module zip.

## Fetch store: module `fetch`, migration 10 - which repository the VCS check cloned

`FactRecord` gains `vcs_url_binding`, and the `fetch_records` table gains a
column of the same name:

```sql
ALTER TABLE fetch_records ADD COLUMN vcs_url_binding TEXT NOT NULL DEFAULT ''
```

**What it records.** VCS cross-verification reproduces a module's zip from a git
checkout, so it is only as strong as the claim that the repository it cloned is
the module's upstream. Two things can settle that claim. Most module paths name
their own repository, so the coordinate fixes what gets cloned. A vanity path
does not - `go.uber.org/zap` lives at `github.com/uber-go/zap`, and no rule
derives the second from the first - so its clone URL can only come from the
`Origin` block the untrusted module proxy serves. Both reached the same
`Verified` status and the record could not say which. The field says which:
`coordinate-derived` or `proxy-named`.

The comparison is exact, is made when the module is fetched, and is sealed into
the record. It is never re-derived on read.

**No pipeline-version bump and no purge.** The field is `omitempty`, so a record
written before it existed produces byte-identical canonical JSON and still
verifies its content hash. Nothing is re-derived and no stored record is
invalidated. Store `v84` -> `v85`.

**A record written before the column existed reads as `''`**, meaning "the
binding was not recorded". That is deliberately not a guess: the stored `git_url`
plus the module path would allow one, and a guess would be wrong twice over - the
function that derives a URL from a module path is live code, so a sealed record's
meaning would move whenever it is edited, and a `git_url` is recorded even on a
run that skipped cross-verification, so the guess would attribute a binding to a
leg that never ran.

**Cost of the additive field, stated rather than discovered.** An OLDER
kanonarion build cannot verify a record written by this one: it drops the unknown
field when it re-marshals, so the recomputed hash differs. The store reports that
correctly as a record written by a different canonical shape - never as a tamper.
This is the ordinary consequence of an additive field, not a defect.

**`verification-coverage` splits `cross_verified` three ways** to match:
`cross_verified_module_path_url`, `cross_verified_proxy_named_url` and
`cross_verified_binding_unrecorded`. The three sum to `cross_verified`, which is
unchanged, so a gate reading it keeps working. Each module's row in `modules[]`
carries `vcs_url_binding`. No verification status moves - this is an attribution,
not a downgrade.

## A route hop says how control reached it: no migration and no bump

Each hop of a stored reachability route — `findings[].reachable.routes[][]` on a
`VulnerabilityRecord` — gains a `dispatch` object saying how control reached that
hop: a direct call, an interface dispatch (with the interface crossed, the module
supplying the implementation that ran, and how many concrete types satisfy it), a
reflection edge, a framework-bound edge, an unresolved one, a function value
taken rather than called, the route's own entry point, or a stated refusal
carrying the reason the call graph could not corroborate the hop.

The values are READ off the call-graph edge that reaches the hop — its own
confidence and reflect-origin fields — in the call graph of the module the CALL
SITE is in, which is the caller's module and not the hop's own.

**No migration, no purge, no pipeline bump, no schema-version bump.** `dispatch`
is `omitzero` and absent from every route already written, so stored hashes still
verify: measured on a working store, 38 generations of one coordinate reaching
back a month all verify unchanged under the new build.

**It is computed at scan time and sealed with the record**, unlike the derived
soundness rung and route-root classification, which are computed at read time and
change no bytes. A route is inside the content hash, so annotating at read time
would either mutate a sealed record or produce two renderings of one stored route
that disagree.

**Cost: a route already in the store stays unannotated until its finding is
re-scanned.** Nothing is superseded and nothing stops being served — an
unannotated hop reads as "this route does not say", which every surface states
rather than rendering as a direct call.

**An OLDER build cannot verify a record written by this one.** That is the
ordinary consequence of an additive field under a canonical-shape seal, in the
direction the hash-transparency rule does not cover, and the store already names
it: such a record is reported as "written by a different canonical shape", never
as a tamper.

## Coverage gaps say what they are a statement about: no migration and no bump

Three record shapes gain an axis that already existed on one of them, spelled the
same way in all three (`internal/failurecause`: `module`, `environment`, or
unstated):

- `VulnerabilityRecord` gains `failure_cause`. A `ScanFailed` caused by a
  govulncheck too old to parse the project is `environment`; one caused by the
  module is `module`.
- `StageResult`, inside an `ExtractionRun`, gains `cause`. A call-graph child
  killed for making no progress, killed at the wall-clock ceiling, or whose write
  lost the store lock is `environment`.
- `CallGraphRecord`'s existing `failure_cause` is unchanged on the wire; its Go
  type is now an alias of the shared one so the three cannot drift apart.

**No migration, no purge, no pipeline bump, no schema-version bump.** Both new
fields are `omitempty`/`omitzero` and absent from every record already written,
so stored hashes still verify. An absent cause reads as "not stated" and is never
read as the module's fault.

The distinction is what a reader acts on. "This environment could not analyse it"
is repaired by changing something on this host and running again; "this module
cannot be analysed" is not. Before the axis reached the scan and the stage, a
module dropped because a subprocess was killed on a wall clock, or because its
write lost a lock, was indistinguishable from one that genuinely does not build.

## The extraction run states itself while it is still running: no migration and no bump

`ExtractionRunStatus` gains `in_progress`, and the run record is now written
before the first module is touched and re-written every 30 seconds, not only when
the run ends.

**No migration and no schema-version bump.** The value is appended to the
enumeration, so every stored `overall_status` keeps the number it had, and the
canonical form has always carried the status as an integer. `extraction_runs`
already upserted on `id`, so a run re-stating itself writes to the row it
already owns.

A run carrying `in_progress` once its process is gone did not finish. Its
`completed_at` is the zero instant and `extract show` renders that as "never (the
run did not finish)" rather than a date in year one. `PerModuleResults` holds what
it had completed, and every entry there is as true as it would have been in a
sealed run. The exit code is `3` — the same one a cancelled run earns, because it
says the same thing to a caller: the run did not reach every module.

Persisting only on completion meant the failure with the worst consequence
recorded nothing about itself. A 172-module walk ended by the operating system at
module 132 wrote 141 call-graph records and no run at all, so `extract list` ran
straight past it and the 40 modules never attempted were indistinguishable from
modules that do not exist.

`StageResult.cause`, documented above as additive, now actually reaches the
store: the canonical form did not carry it, so a run printed the axis and then
dropped it, and `extract show` on a stored run could say a module failed without
saying whether running again would repair it. The field is `omitzero` and is
absent from every stage that states no cause, so every stored run still verifies.

## Call-graph status `OutOfMemory` gets a producer: no migration and no bump

`CallGraphStatusOutOfMemory` has existed since the type did, with nothing writing
it. It is now stated by the extraction stage, in the parent, about a child the
operating system ended for a reason neither of the parent's own deadlines
explains. Its documented meaning changes with it: it never described "terminated
cleanly at a configured budget", because a process the kernel ends writes nothing
and no such budget exists.

**No migration and no bump.** It is an existing value of an existing field
reaching records for the first time; no record changes shape, and the value was
already mapped to exit `2` and to `failurecause.Environment`.

## Call graph records: why a generation exists, no migration and no bump

A `CallGraphRecord` gains `derived_by`: which reuse gate governed the run that
appended the generation (`worktree` or `ledger`) and whether that run asked the
gate (`consulted`) or forced past it (`bypassed`).

**No migration, no purge, no pipeline bump, no schema-version bump.**
`derived_by` is `omitzero` and absent from every earlier record, so stored hashes
still verify.

`callgraph_records` is append-only and `--force` appending an identical
measurement is correct; what was missing was the record being able to say so. One
coordinate held thirteen generations of one analysis — same digest, same 13,861
nodes and 186,221 edges — with nothing separating a deliberate re-measurement
from a reuse gate that failed to fire.

## Interface record: pipeline `0.5.0` → `0.6.0`

**Record shape change; no store migration.** The bump is also a repair: a
coordinate whose `0.5.0` generations disagree about the API is not served, and
re-extracting at `0.5.0` only appends another disagreeing generation.

Extraction walked `testdata` subtrees as packages, and handed `go/doc` every
in-frame file of a directory even when two declared the same identifier —
resolved in map iteration order, so each run could differ.
`golang.org/x/tools@v0.49.0` is held nine times at `0.5.0` with nine distinct
APIs from one zip.

Two changes:

- **`testdata` subtrees are no longer packages.** The go tool ignores them, so
  what they hold is not part of any module's API. `golang.org/x/tools` drops
  from 471 packages to 214, all 257 under a `testdata` path.
- **A duplicate identifier in one directory is resolved deterministically**
  rather than by map order.

Migration: **none.** Reads key on the pipeline version.

## Interface record: pipeline `0.4.0` → `0.5.0`

**Record shape change; no store migration.** The bump is also the only repair
available for coordinates the defect had already spoiled.

Extraction parsed every non-test `.go` file in a package directory and evaluated
no build constraints, so a package with mutually exclusive build-tag variants
handed `go/doc` several declarations of one symbol — resolved in map iteration
order. Two extractions of one zip could disagree, and the winner described no
build that exists. Extraction now evaluates build constraints with `go/build`.

Three fields follow into the record:

- **`build_frame`** — the configuration measured (`goos`, `goarch`,
  `cgo_enabled`). An API measured at linux/amd64 and one at windows/386 are
  different facts and must not collide on one coordinate.
- **`out_of_frame`** — marks a package directory whose files are all for other
  configurations.
- **`variant_symbols`** — symbols that differ across configurations.

Migration: **none.** Reads key on the pipeline version, so `0.4.0` records are
not served.

## Interface record: pipeline `0.3.0` → `0.4.0`

**Record shape change; no store migration.** Interface records are keyed
`(module_path, module_version, pipeline_version)`, so the bump is the migration:
`0.3.0` rows stay and are never served for a `0.4.0` request. Cost is one
re-extraction per module on its next `interface` run — 472 records at the time,
each answering not-found until re-extracted, naming the command that produces it.

Two extraction reads changed:

- **A constant group carries its declared type to every member.** A spec with no
  expression list repeats the previous spec's type — what makes an `iota`
  enumeration work. Reading each spec alone left every member but the first with
  no type: 9 of 11 constants on `github.com/golang-jwt/jwt/v4@v4.5.1`.
- A constant's type is the whole of its signature in `interface-diff`, so a
  `0.3.0` record cannot see a grouped constant's type change and a `0.4.0` can.

## Vulnerability record: pipeline `v24` → `v25`

**Content change on three fields; not hash-transparent.**

On a finding whose matched advisory entry names no symbols for the module path:

- `affected_symbols` is now empty. It previously held whatever the `govulncheck`
  trace terminated at, which the advisory never named. Those symbols are still
  available as the last hop of each route under `reachable.routes`.
- `reachable.is_reachable` and `reachable.confidence` now read `false` /
  `Unknown` instead of `true` / `High`.
- The routes are unchanged.

Migration: **none, and no purge.** Reads key on the pipeline version, so `v24`
rows are simply not served for a `v25` question. The three fields sit inside the
hashed canonical shape, so they cannot be corrected in place — re-sealing would
stamp a `v24` record with a conclusion that generation did not reach.

**Cost: every stored vulnerability record is superseded until re-scanned.**


## Vulnerability record: pipeline `v23` → `v24`

**No shape change; not hash-transparent.** One record was built from two advisory
databases and named only one.

`govulncheck` was handed the pinned snapshot, while the coordinate-match route
queried `https://vuln.go.dev` live. An advisory published after the snapshot
therefore entered the record, stamped not-reachable at high confidence by an
analysis that never saw it. Both routes now read the pinned snapshot, and a scan
that cannot read it fails rather than falling back to the live database.

Migration: **none, and no purge.** Reads key on the pipeline version, and the
change lives inside the serialised record rather than in a column. It could not
be a migration in any case: which findings came from the live service was never
recorded.

**Consumer impact.** A scan whose snapshot lags live reports fewer findings, and
only the ones its stated database can produce. A scan whose snapshot agrees with
live is unchanged.

## Licence records: what each licence covers, no migration and no bump

**No migration, no schema-version bump, no pipeline bump.** A licence record now
says what each identified licence GOVERNS — the module's own code, documentation
it ships, or third-party material it carries — and a licence that does not govern
the code no longer enters the expression, holds the primary, or contributes
obligations.

Coverage is derived from `LicenseFiles` at extraction and on every
deserialisation, never stored, and outside the canonical shape the hash covers.
All 1,828 stored records still pass `VerifyContentHash`.

**No re-extraction needed.** The licence surfaces compose the same reading over a
record already in the ledger, so existing records answer correctly today. Of
1,828 records, 19 carry a conjunction and **4 change identity**; the other 1,809
do not move.

**Reads that change.** `license --json` gains `coverage` on every `license_files`
entry, always emitted. `effective_set`, `package_licenses` and `content_hash` are
unchanged for every record. `license-list --limit 0 --json` pays a decode per
record for the identity — 0.03s to 0.08s over 1,828 records.

**What is corrected is the identity, never what gets looked at.** `notice` still
reproduces every licence text in the archive, and `license-compat` still
evaluates every identifier in it.

## Licence record: pipeline `1.2.0` → `1.3.0`

**No shape change; not hash-transparent.** The expression was inferred from a
confidence delta between two text matches; it is now read from the licence file's
prose.

A compound file is read down an ordered ladder:

- **election** — a disjunctive `SPDX-License-Identifier:` line, or wording such
  as "under the terms of either licence";
- **split** — the file names what each grant covers. Checked **before** bundling,
  because a split names several copyright holders and would otherwise look like
  a bundle;
- **bundled grant** — a later text behind its own dated copyright notice or a
  `Files: <glob>` stanza. The module's own grant is the one that comes **first**
  in the file, not the one with the largest span;
- **unstated** — every grant applies, and the record says the reading was
  conservative.

Migration: **none.** Reads key on the pipeline version.

## Vulnerability record: pipeline `v22` → `v23`

**No shape change; not hash-transparent.** A finding's fixed version could name a
release later than the one that actually carried the fix.

`govulncheck` emits a finding message per level — module, package, and symbol
where it can trace a call. The parse kept only the symbol level, so an advisory it
could not trace to a symbol reached the record by coordinate match instead,
carrying that route's fixed version: the advisory's single highest, across all
branches. On a backported advisory that named an unreleased toolchain when a point
release already had the fix.

`fixedForVersion` now selects the fixed bound of the interval containing the
version in hand. A version inside an interval with no fixed bound reports no fix
rather than borrowing another branch's, and a non-SEMVER range selects nothing.

A **dual-module advisory** — listed under both `stdlib` and `golang.org/x/net`
with different ranges — answers each coordinate from its own block, and is stored
as two records. They are not merged.

Migration: **none, and no purge.** Reads key on the pipeline version.

## Vulnerability record: pipeline `v19` → `v20`

**Additive in shape, not hash-transparent.**
`VulnerabilityFinding.references` was on the sealed shape from the start and no
producer ever wrote it — 0 of 2,548 stored records carried one. It is now
populated with the advisory's own links.

The field was `[]string` and is now a list of objects:
`[{"type": "FIX", "url": "https://..."}]`. The type separates a `FIX` commit from
a `WEB` mention, which a flattened URL list loses.

Both producing routes populate it from an advisory each already had in hand, so
no scan does extra work.

Migration: **none.** Reads key on the pipeline version.

## Vulnerability record: pipeline `v14` → `v15`

**Additive.** Two changes to `VulnerabilityRecord`'s stored shape, both of which
alter the canonical bytes it hashes over, hence the pipeline bump:

- `coverage_status` (`Analysed` / `Unscannable` / `Failed`) and
  `findings_status` (`Affected` / `Clean`) join the collapsed `overall_status`,
  whose four values answered two different questions. `overall_status` keeps its
  existing values, so a consumer that reads only the summary word is unaffected;
  a consumer that wants a findings fact must read `findings_status`. See
  [`docs/cli/vuln.md`](../cli/vuln.md) for the mapping.
- `database_snapshot.content_hash` is now populated. It was already part of the
  record's shape and empty on every record ever written.

Migration for existing stores: **none required by the consumer.** Store
migration 11 back-fills the axis columns from `overall_status`; the projection is exact, so no answer changes.
Records at `v14` and earlier are kept and still answer queries — their blobs
carry no axes, and readers derive them from `overall_status` on read. New scans
write `v15`.

## Vulnerability record: pipeline `v15` → `v16`

**Additive, and hash-transparent.** `VulnerabilityFinding` gains `withdrawn_at`,
the OSV top-level `withdrawn` timestamp, so a retracted advisory stops being
reported as a finding against the module it names.

The field carries `omitzero`, so it is absent from the encoding exactly when it is
zero, and a `v15` record's hash recomputes identically under this generation. The
bump records that what a record *states* changed, not the bytes: `overall_status`
and `findings_status` gain a fifth/third value, `Withdrawn`, for a module whose
every matched advisory has been retracted. A mixture stays `Affected` — one live advisory
decides the axis, and the retracted ones remain visible per finding.

Migration for existing stores: **none.** No store migration and no purge; existing
records verify unchanged. Their `withdrawn_at` is absent, which reads as "the
generation that wrote this never asked", not as "confirmed live" — re-scan to get a
retraction answer for a coordinate scanned before `v16`. New scans write `v16`.

Consumer impact: `audit --json` gains `vuln_withdrawn` (`vuln_findings` keeps its
existing meaning, retracted advisories included), `context` gains
`findings[].withdrawn_at`, `reachability` gains a `withdrawn` state with
`withdrawn_at`, `vuln-scan-diff` gains a `WithdrawnFindings` bucket, and a
CycloneDX SBOM marks a retracted advisory `analysis.state: false_positive` with no
`ratings` block.

## Staleness ledger: new store module `staleness`, migration 1

Creates `staleness_records`: what a module proxy said about a module **path** —
the latest version there, its publication time, the newer-major probe result, and
the time of the lookup. Store `v71` -> `v72`.

Additive: a new table, no existing record shape changes.

It owns a **new module series** rather than joining `fetch`. A fetch record is a
sealed custody fact about a version that was acquired; a staleness row is a
mutable, expiring cache of an upstream claim about a path. Different keys,
lifetimes and truth conditions.

Rows carry **no content hash and no pipeline version** — there is nothing in them
to verify. What qualifies a row is `looked_up_at`, and every consumer states it.

## Staleness ledger: module `staleness`, migration 2

Adds four columns to `staleness_records` for a `+incompatible` pin whose OWN
major was republished at `/vN`. Store `v78` -> `v79`.

Additive: no record shape change, no pipeline bump — this table carries neither
a content hash nor a pipeline version.

A republication is a different fact from a newer major line: the major NUMBER is
unchanged and only the path moved. Sharing the `newer_major_*` columns reported
it as a major upgrade, and a pin with both — `github.com/go-chi/chi@v3.3.4+incompatible`
has `/v3@v3.3.5` and `/v5@v5.3.1` — could hold only the higher.

| Column | Meaning |
|---|---|
| `republication_asked` | `1` when the question was put. Only for a `+incompatible` pin on a bare path, so `0` means "does not apply", not "asked, no". |
| `republication_path` | The `/vN` path that resolved. Empty with `asked = 1` is a recorded negative. |
| `republication_version` | The newest version at that path. |

## Staleness ledger: module `staleness`, migration 3

Adds two columns to `staleness_records` for a module's own **deprecation
notice** — the `// Deprecated:` comment on its `go.mod` `module` directive.
Store `v79` -> `v80`.

Additive: no record shape change, no pipeline bump.

It is a fourth fact, not a variant of the others: the successor a notice names is
often at a path the `/vN` walk cannot reach (`google.golang.org/protobuf`
succeeds `github.com/golang/protobuf`), while a module with a newer major is
usually not deprecated.

| Column | Meaning |
|---|---|
| `deprecation_checked` | `1` when the question was ANSWERED. `0` means "not established", not "not deprecated". |
| `deprecation_notice` | The notice verbatim. Empty with `checked = 1` is a recorded negative. |

## Walk store: module `walk`, migration 6

Adds `walks.project_dir`: the working-tree directory a walk rooted at a local
project was taken from. A scan by walk id reads it back to reach the same
analysis surface the original run did — notably a project's `vendor/` tree.
Store `v72` -> `v73`.

Additive: no record shape change, no pipeline bump, no purge.

The column sits **outside** the walk's sealed shape, so it is neither hashed nor
serialised into the blob. The path is machine-local, and admitting it to the hash
would make two walks of one project from two checkouts two different walks.

**No back-fill:** existing rows default to empty, which is correct — a walk taken
before this does not record where it ran.

## Walk store: module `walk`, migration 7

Adds `walks.identity_hash`: a name for the ANALYSIS a walk performed, as opposed
to `content_hash`, which seals the RECORD. Store `v73` -> `v74`.

Additive: no record shape change, no pipeline bump.

Both are needed. `content_hash` covers everything the record says, including the
walk id and the timestamps — so two runs of an unchanged checkout produced two
content hashes and two walk ids, and every record keyed on a walk id (licences,
vulnerability answers, SBOMs) became unreachable from the next run.

`identity_hash` covers the target, scope, depth, ecosystem, both pipeline
versions, the policy, the build environment, the resolved graph and each node's
status. It excludes the walk id, the timestamps, per-node `duration_ms` and
`from_cache`, the operator, and the composed fetch record.

## Call graph record: pipeline `0.4.1` → `0.5.0`

**Behaviour change in what gets analysed; no record shape change, no schema bump,
no store migration.** Records are keyed `(module, version, pipeline_version)`, so
the bump is the migration: `0.4.1` rows stay, become unreachable, and are never
served for a `0.5.0` request. Cost is one re-extraction per coordinate on its
next `callgraph` run.

The analyser no longer takes its function set from the SSA library's
`AllFunctions`, and closes the set itself. The library derives most of that set by
enumerating runtime types, which is not reproducible: it de-duplicates types by
identity while walking them under two spellings, so meeting an alias first
consumes the entry its named twin needed and the pointer-receiver method wrapper
is never derived. Five consecutive enumerations of one program returned five
different sets.

The effect is always in one direction: a graph could be missing a wrapper and the
interface call sites it would have resolved.

## Call graph record: pipeline `0.3.0` → `0.4.1`

**Behaviour change in what gets loaded; no record shape change, no schema bump,
no store migration.** Records are keyed `(module, version, pipeline_version)`, so
the bump is the migration: `0.3.0` rows stay, become unreachable, and are never
served for a `0.4.1` request. Cost is one re-extraction per coordinate.

Four changes to what the loader is pointed at, each of which can turn an empty
graph into a real one:

- **Package membership follows the module path the analysed tree DECLARES**, not
  the coordinate it was published under. A fork republished at a new path that
  never rewrote its `module` directive matched none of its own packages.
- **The load no longer requires the artefact to ship a `go.sum`** covering its
  own module graph. A module analysed alone is a main module for the first time,
  and its published zip was never required to carry one.
- **A synthesised `go.mod` pins `go 1.17` rather than `go 1.16`**, so the module
  graph is pruned to what the build reads.
- **A load that resolves nothing records which of those it was.** Old records
  said only `no packages successfully loaded`.

The version skips `0.4.0`, consumed by an intermediate measurement.

## Vendor record: schema `4` → `5`, pipeline `0.3.0` → `0.4.0`

**Record shape change and a finding-set change; no store migration.** Vendor
records are keyed `(project_module_path, pipeline_version)` and `GetVendorRecord`
selects on the current one, so the bump is the migration: `0.3.0` rows stay
where they are, become unreachable, and are never served for a `0.4.0` request.
The cost is one re-scan per project on its next `vendor` run.

Each `VendoredModule` records the **replacement coordinate**
(`replacement_path` / `replacement_version`) `vendor/modules.txt` names for it,
and the **number of files compared** against the verified zip; the record
carries the total. The content hash covers all three.

The behaviour that forced the bump: a module is resolved through
`vendor/modules.txt`'s replace clause before the `go.sum` lookup, so a replaced
module is verified against the **replacement's** `h1` — the coordinate the build
resolves, and the only one `go.sum` attests. A `0.3.0` record reports every
replaced module as having no `go.sum` entry. That is not merely less than a
`0.4.0` record says, it is the opposite of what `go.sum` holds, so the two must
not be served for one another.

`expected_hash` on a replaced module is now the replacement's checksum, and is
absent for a filesystem replacement (`=> ../fork`), which publishes no module
and so has no checksum anywhere. A filesystem replacement is reported
`unverified` naming the path, never verified against the original coordinate's
retained `go.sum` line.

## Vendor record: schema `3` → `4`, pipeline `0.2.0` → `0.3.0`

**Record shape change and a finding-set change; no store migration.** Vendor
records are keyed `(project_module_path, pipeline_version)`, so the bump is the
migration: `0.2.0` rows stay where they are and are never served for a `0.3.0`
request.

Two changes. Each `VendoredModule` records the **package count** from
`vendor/modules.txt` — the package lines under its heading — and the record
carries a **scope statement** naming every module in the tree the report does
not describe, with the reason. The content hash covers the package count, so an
unchanged tree hashes differently from its `0.2.0` record.

The behaviour that forced the bump: a module `modules.txt` lists with no package
under it no longer reports `missing_from_vendor`. No package of the build
imports it, so `go mod vendor` correctly vendors no directory — the old finding
described the toolchain's normal output as drift.

## SBOM: pipeline `0.5.0` → `0.6.0`

**Document bytes change; no store migration.** SBOM records are cached on
`(walk id, scan run id, format, pipeline version)`, so the bump is what stops a
`0.5.0` document being served for a `0.6.0` request. A document generated over a
project-rooted walk whose project carries a `vendor/` tree now carries the
vendor scope annotation. The SBOM record is hashed over the document bytes, not
over a canonical struct, so there is no sealed shape to migrate.

## Walk store: module `walk`, migration 8

Adds `walks.goos` and `walks.goarch`: the target platform a walk resolved for.
Store `v74` -> `v75`.

Additive: no record shape change, no pipeline bump, no purge. The value already
lived in the sealed blob as the graph's `BuildEnv`, so these columns are a
projection and every stored walk still verifies against its written hash.

**Back-fill: every row.** Decompresses each stored walk once and copies the frame
out of its own record. Leaving the columns empty would make every stored walk
permanently invisible to the platform-filtered lookups they exist for.

## Walk store: module `walk`, migration 9

Adds `walks.go_version`: the Go toolchain that resolved the walk, as
`go env GOVERSION` reported it in the project's directory. Store `v80` -> `v81`.

Additive: no purge, no pipeline bump, no record shape change. The value already
lived in the sealed blob as the graph's `BuildEnv`, so the column is a projection
of it and every stored walk still verifies against its written hash.

Walk selection needs it because two walks of one project, scope and platform can
differ in the toolchain that resolved them, and the toolchain pins the stdlib
node. Falling through to recency answered about whichever Go release was newest —
and since a newer patch release clears toolchain advisories, that error ran
towards reporting the toolchain clean.

**Back-fill: every row.** Decompresses each stored walk once and copies the
toolchain out of its own record. A row whose record carries no build environment
back-fills to the empty string; a row this build cannot decode is skipped rather
than failing the migration.

Note: walk migrations 4 and 5 are `DELETE FROM walks`. This one deliberately is
not — the blob already holds the value, so back-filling it is the point.

## Walk store: module `walk`, migration 10

**No column changes.** Re-derives `walks.failure_count` from every stored row's
own record. Store `v85` -> `v86`.

The column counted every node whose status was not "succeeded". One of the four
node statuses is `local_replace`: a require redirected to a local filesystem path
by a `replace` directive, with no remote artefact to fetch. The walk is not
partial because of these nodes — the domain says so where the status is declared
— so counting them told the operator that a dependency of their own project had
failed. A 396-node walk of a project with one local `replace` listed `1 failed`.

The rule now names the two statuses that are failures (`fetch_failed`,
`internal_panic`) and is computed in one place, which both the printed line and
this column read.

**Back-fill: every row.** Rows written under the old rule keep answering
`walk-list` with a count their own record does not support, so the column is
re-derived rather than left to be corrected one re-walk at a time. Decompresses
each stored walk once and recounts from its per-node results; a row this build
cannot decode is skipped rather than failing the migration.

Additive: no purge, no pipeline bump, no record shape change. The blob is read,
never rewritten, and every stored walk still verifies against its written hash.

## Walk store: module `walk`, migration 11

**No column changes.** Re-derives `walks.node_count` from every stored row's own
record. Store `v86` -> `v87`.

The column counted the walk's per-node results, while every other surface that
prints the word "nodes" for a walk — the line `walk` writes, and `walk-list
--walk-id` — counts the graph's nodes. The two are the same number only when the
walk fetched something for every node it resolved. They differ wherever a walk
leaves a node unfetched on purpose: a `--shallow` walk records one result and
resolves the target's whole require set, so a 5-node graph listed as `nodes=1`;
a walk bounded by a `max_depth` policy now does the same for the requirements
the bound stops it from following.

The rule now reads the graph, so the listing and the walk line state one number.

**Back-fill: every row.** Rows written under the old rule keep answering
`walk-list` with a node count smaller than their own record's graph, so the
column is re-derived rather than left to be corrected one re-walk at a time.
Decompresses each stored walk once and counts its graph nodes; a row this build
cannot decode is skipped rather than failing the migration.

Additive: no purge, no pipeline bump, no record shape change. The blob is read,
never rewritten, and every stored walk still verifies against its written hash.

## Walk store: module `walk`, migration 12

Adds `walks.tinygo_target` and `walks.tinygo_version`: the TinyGo target and
TinyGo release a walk declared with `--tinygo`, and extends the platform index
with `tinygo_target`. Store `v87` -> `v88`.

Additive: no purge, no pipeline bump, no record shape change for any stored
walk. The values live in the sealed blob as the graph's `BuildEnv`, beside
`goarm` and the target's build tags; those fields are omitted when empty, so
every walk written before them marshals and hashes exactly as it did.

A walk-reading command declaring `--tinygo <target>` selects only walks whose
`tinygo_target` matches, and one declaring `--target`, `--goos`/`--goarch` or
nothing selects only walks whose `tinygo_target` is empty.

**No back-fill.** No stored walk carries the fields, and the empty string is the
recorded value "not a TinyGo walk".

## Walk record: a TinyGo walk records who supplies the standard library — no migration and no bump (2026-10-18)

**No store migration, no schema-version bump, no pipeline bump.** A walk taken
with `--tinygo` gains one node, `github.com/tinygo-org/tinygo@v<release>`
(resolution source `tinygo`), carrying the standard packages TinyGo supplies,
and the `stdlib` node gains `packages`, the ones Go supplies. Both live in the
sealed blob and are omitted when empty, so every other walk marshals and hashes
exactly as before.

A TinyGo walk's identity hash changes once, because a node is added: the first
`--tinygo` walk of each project after upgrading is a cache miss and is taken
again. Nothing is purged; the earlier TinyGo walk stays in the store and still
verifies.

## Walk record: an analysed project root records no directory — no migration and no bump (2026-10-19)

**No store migration, no schema-version bump, no pipeline bump.** A walk taken
with `--analyse-root` no longer records the project directory on its root node
(`local_path`), and the fetch record of a directory read from disk no longer
names its absolute path: it reads `analysed from the working tree` for the
project root and `local directory <path as go.mod writes it>` for a local
replace target. The sealed walk and the `fetch_records` row carry no
machine-specific path.

An `--analyse-root` walk's identity hash changes once: the first such walk of
each project after upgrading is a cache miss and is taken again, and from then
on two checkouts of one tree are one walk. Nothing is purged; an earlier walk
that carries `local_path` on its root stays in the store and still verifies.
A local replace written as an absolute path is now read from that path under
`--analyse-local`, where it used to fail and stay unanalysed, so such a walk's
identity also changes once.

## Walk record: modules read from disk have their own identity — no migration and no bump (2026-10-19)

**No store migration, no schema-version bump, no pipeline bump, no purge.** A
local-path replacement is now a node at `<path>@local` (resolution source
`local_replace`, `original_coordinate` the require it replaces) and is read from
disk on every `--gomod` walk; a `go.work` member other than the walk's root is a
node at `<path>@local` with the new resolution source `local_workspace_member`.
Their fetch records are written at `<path>@local` under the `local-0.1.0`
generation, which a published coordinate never shares.

A project with a local replacement or a workspace member walks to a new
identity once, because the node's coordinate changed: the first walk after
upgrading is a cache miss, and later walks of an unchanged tree reuse it. A
project with neither walks to the same identity as before.

A store used by an earlier build may hold a `local-0.1.0` fetch record under a
published coordinate, written by `--analyse-local`. It stays in the ledger. The
composed read of that published coordinate leaves it out, so it no longer
reads as a divergence, and `verification-coverage` lists it as
`local generation, superseded by identity`. The licence, interface, call-graph,
example and native records an earlier build derived from that directory are
left out of the published coordinate's reads in the same way: they stay in the
store, `--history` marks them `superseded by identity`, and `native-list
--all-generations` lists them with that mark. Where they were the only records,
a read of the coordinate says "the store holds N generation(s) of <coord>, all
derived from a directory read under this published coordinate and superseded by
identity" and names the command that measures the published module; that
command, or the next `extract` of a walk that includes it, does.

## Call graph store: module `callgraph`, migration 12

Adds `callgraph_edges.kind`: whether an edge is a call, or a REFERENCE to a
function value — the shape of `r.Get("/confirm", h.Confirm)`, where nothing is
invoked and a value is handed to a router. Store `v75` -> `v76`.

Additive: no purge, no pipeline bump, no schema-version bump.

**Back-filled to `''`, which is the truth rather than a default.** Nothing before
this extracted a reference edge, so every stored edge IS a call, and the zero
value of `EdgeKind` is `call`. There is no unrecorded third state.

## Call graph store: module `callgraph`, migration 13

Adds `callgraph_records.analysis_root`: the absolute, symlink-free directory a
worktree analysis ran in. Store `v76` -> `v77`.

Additive: no back-fill, no purge, no pipeline bump, no schema-version bump.
`analysis_root` is `omitempty` on the canonical record, so stored hashes are
unaffected.

The worktree digest identifies the tree's CONTENT, which is the wrong key for
"answer me from the tree I am standing in" — a tree with one uncommitted edit
matches no stored content state. One local coordinate held eighteen generations
across sixteen digests: one working tree at sixteen content states. The root
survives edits.

**No back-fill:** `''` is the true value for every existing row, because no
earlier record states where its tree was.

## Call graph store: module `callgraph`, migration 14

Adds `callgraph_records.worktree_scan_digest`: a digest of the working tree a run
was HANDED, taken by scanning it before the analysis ran. Store `v77` -> `v78`.

Additive: no back-fill, no purge, no pipeline bump, no schema-version bump.

It is a second digest because `worktree_digest` covers the files the loader
resolved and is only knowable after the load — an exact identity of what was
analysed, and useless for deciding whether to analyse at all. This one is a
directory walk (every `.go` file under the root plus `go.mod` and `go.sum`), so a
run can ask "is this the tree my record was taken of?" beforehand. The two carry
different scheme prefixes and nothing compares them; this one is always
`scanned-sha256:`.

It is taken **before** the analysis: stamping the end state would let the next run
reuse a graph of a tree that never existed.

**No back-fill:** `''` is the true value for every existing row.

## Call graph store: module `callgraph`, migration 15

Adds `callgraph_records.analyser`: the `golang.org/x/tools` version that
type-checked the module and built the SSA, with how the store came to state it.
Store `v82` -> `v83`.

Additive: no purge, no pipeline bump, no schema-version bump. The value sits
outside the seal, so every stored `content_hash` is unchanged. Nothing ranks,
caches or reuses on it — it is read, printed and compared, and that is all.

The stored value is `observed:v0.49.0` or `inferred:v0.47.0`, never a bare
version. Empty means the row states none.

**Back-fill: every row, and every value it writes is `inferred:`.** No record ever
captured the analyser, so the pass attributes `extracted_at` against this
repository's `go.mod` pin history (`v0.47.0` from 2026-07-05, `v0.49.0` from
2026-08-15). That is weak evidence and is marked as such. Three rules:

- a row whose `extracted_at` cannot be parsed is left empty, not failed;
- a row extracted before the pin history begins is left empty;
- a row already stating an analyser is never re-attributed.

**Reads that change.** `callgraph-show` names the analyser on every record and on
every generation under `--history`. Where the generations composed for one
coordinate state more than one analyser version, the composed read says so. It
does not change which generation wins.


## Call graph store: module `callgraph`, migration 16

Adds `callgraph_records.foreign_modules_built` — the modules other than the
analysed one whose packages that record built with bodies, each with its resolved
version. Store `v83` -> `v84`.

Additive: no purge, no pipeline bump, no schema-version bump. The field is
`omitzero` in the canonical encoding, so stored `content_hash` values stay
verifiable.

**Back-fill: every row.** The value is already inside each record, so the pass
decompresses and unmarshals each blob to copy it out — one decode per row,
offline, once. A row whose record predates the field back-fills to empty, meaning
the analysis named no foreign module. **A row that cannot be decoded fails the
migration rather than being skipped.**

**Reads that change.** `callgraph-show` prints a `foreign modules built:` line
when the set is non-empty, and `--json` carries the same field. `callers`,
`callees`, their transitive forms and `implementers` qualify their `answer:` line
when part of the answer comes from those modules' nodes.

## Call graph store: module `callgraph`, migration 17

Adds `callgraph_records.goos`, `goarch`, `goarm`, `tinygo_target` and
`tinygo_version` — the build frame a record was extracted under — and the index
`callgraph_records_frame_idx` on `(module_path, module_version,
pipeline_version, goos, goarch, goarm, tinygo_target)`. Store `v88` -> `v89`.

The columns are the denormalised copy of the record's sealed `frame`, written in
the same statement as the blob, so every read selects its frame from columns
without decoding a generation.

**No back-fill.** Every existing row is at pipeline `0.10.0` or earlier, which
records no frame and is never served at `0.11.0`. Its empty columns mean
"unrecorded", and a read never takes them for this host's frame.


## Call graph records: the wrapper hop, no migration and no bump

The analyser now records the outgoing edges of the synthetic wrapper a method
value goes through, so an invocation path reaches the method that runs rather
than stopping on the wrapper.

**No migration, no purge, no bump.** The recovered hop is a `CallEdge` like any
other, in columns that already exist.

**What an old record can get wrong.** A method invoked only through a method
value is a node with ZERO in-edges in a record whose `ReferenceScope` is
`Analysed`, so `callers` answers `RESOLVED-ABSENT` — a measured "nothing calls
this" — for a method every request runs. Re-extract to correct it.

## Call graph record: pipeline `0.6.0` → `0.7.0`

**Behaviour change in what a position states; no record shape change, no schema
bump, no store migration.** Records are keyed `(module, version,
pipeline_version)`, so the bump is the migration: `0.6.0` rows stay, become
unreachable, and are never served for a `0.7.0` request. Cost is one
re-extraction per coordinate on its next `callgraph` run, and no flag is needed
because no record exists at the new version.

Ingested working trees are stranded on the same terms and are not re-derived by
`callgraph`: run `kanonarion local .` in each tree whose `callers`, `callees`,
`implementers` or `usage` answers you rely on.

**A node position no longer names the host that ran the analysis.** Four cases,
and a reader can tell them apart by looking:

| The file is | It reads as | Example |
|-------------|-------------|---------|
| the analysed module's own source | relative to the module root | `lib/hooks.go` |
| a dependency's source | relative to the module cache | `github.com/spf13/pflag@v1.0.10/flag.go` |
| the standard library | relative to `GOROOT` | `src/fmt/print.go` |
| generated into the Go build cache | **nothing — the node carries no position** | |

The build cache is the case that forced the bump. A symbol generated by cgo is
declared in a file the toolchain writes into a content-addressed cache, and the
record stored that path. It names a place only the analysing host had, under a
directory whose name changes whenever the entry is rebuilt. Two analyses of
`github.com/mattn/go-sqlite3@v1.14.12` differing in nothing but `GOCACHE`
recorded 99 nodes at different files — same cache entry, same line, different
cache root — and composed to `exit 10`, `call_graph disagrees`. At most one of
such a pair can be true and neither is checkable by anyone else.

The other three cases named the host in the same way and were invisible because
the leading separator was stripped, so an absolute path read as a relative one:
180 of `github.com/spf13/cobra@v1.10.2`'s 226 distinct files. A path that no root
contains now stays visibly absolute rather than being disguised.

Measured on one store before the change: 275 of the 597 coordinates at `0.6.0`
carry a non-external build-cache position, four had already recorded divergence,
and six refused outright.

**Without the bump this fix would break working coordinates.** A re-derivation
lands beside the old generation at the same completeness, and composition —
correctly — reports two graphs of one artefact as non-determinism in the
analyser. Measured: `cobra@v1.10.2`, which contains no cgo at all, goes to
`exit 10` on nothing but its two synthetic `.test` mains. The bump is what tells
the ledger the analyser changed, and it also recovers the six coordinates that
are unreadable today.

Node and edge counts are unchanged by the position change itself, but a graph
whose cgo call sites lose their positions collapses edges that differed only in
the position they carried: `go-sqlite3@v1.14.12` goes from 17223 to 17141 edges.

## Call graph record: pipeline `0.5.0` → `0.6.0`

**Behaviour change in what gets analysed, plus one additive record field; no
schema bump, no store migration.** Records are keyed `(module, version,
pipeline_version)`, so the bump is the migration: `0.5.0` rows stay, become
unreachable, and are never served for a `0.6.0` request. Cost is one
re-extraction per coordinate on its next `callgraph` run — and unlike a `--force`
re-run, no flag is needed, because no record exists at the new version.

Ingested working trees are stranded on the same terms and are not re-derived by
`callgraph`: run `kanonarion local .` in each tree whose `callers`, `callees`,
`implementers` or `usage` answers you rely on.

Two changes, one misattribution.

**A published module's `replace` directives pointing outside the extracted tree
are dropped before the load.** A module published from a monorepo names its
sibling checkouts, `=> ../credentials/`. No consumer's build has ever applied
them — the go command ignores a `replace` in any module that is not the main
module — but the analysis is the one build in which the extracted module IS the
main module, and a zip holds one module, so every one of them dangled. Measured
on this store: 43 coordinates. `github.com/aws/aws-sdk-go-v2/config@v1.32.25`
went from `Partial`, 86 nodes, **zero** exported-API nodes, to `Extracted`, 1342
nodes.

A `replace` pointing INSIDE the tree — a nested module the zip carries — and one
naming a module version are both left exactly as published.

**A module the load could not obtain is the environment, and is named.** Where a
dependency is absent from this host's module cache, the go command records its
own "module lookup disabled by `GOPROXY=off`" on the DEPENDENCY it failed to
obtain; the analysed module's own package gets only the type-checker's
consequence, `could not import X (invalid package name: "")`. The record was
classified from the latter and filed against the module. The load's whole
dependency graph is now read for that sentence — which is also the only reading
that catches a TEST-ONLY dependency, since the metadata load runs with tests off
— and the record states cause `environment` and names the module and version its
own `go.mod` requires.

**Record shape.** `CallGraphRecord` gains `dropped_replaces`, omitted from the
canonical encoding when empty, so every stored record marshals to exactly the
bytes it was sealed over and keeps its stored content hash verifiable. An absent
list is not an unrecorded third state: nothing dropped a directive before the
field existed. It is INSIDE the seal and inside `GraphDigest`, because dropping a
directive changes which dependency versions the build resolves.

**Why the bump, when the field alone did not need one.** A stored `0.5.0` record
of an affected coordinate says the module's own root package does not type-check
and states cause `module`, which makes it CACHEABLE — so `callgraph` serves it
back and nothing re-derives it. Forcing past that lands the corrected graph beside
the old one at the same completeness, and composition then correctly reports two
graphs of one artefact as non-determinism in the analyser: measured, **39 of 124
re-derived coordinates refused to compose at all** (exit 10). The bump is what
tells the ledger the analyser changed rather than wavered.

**What an old record can get wrong.** It claims a fetched dependency's own
sources do not compile, and carries no public API for it, so `usage` reports
`public_api_count: 0` and asserts absence over a population that was never
enumerated.

## Vulnerability records: canonical collection order, no migration and no bump

A `VulnerabilityRecord` is put into canonical order at the moment it is sealed:
the collections whose order carries no meaning — `findings`, and inside each
finding `affected_symbols`, `aliases`, `references` and `reachable.routes` — are
sorted before the content hash is taken.

The hops inside one route are **not** sorted: a route is a call stack and its
order is the fact it states.

**No migration, no purge, no bump.**

What it fixes: two `vuln-scan --force` runs of one walk against one snapshot
produced different records for the same coordinate. Over a 128-module walk, 6 of
128 differed between passes, every difference a reordering of the same values.
After the change, 0 of 128.

## SBOM: pipeline `0.9.0` → `0.10.0`

**Document bytes change; no store migration.** The bump makes stored `0.9.0`
documents unreachable through the cache, and a request regenerates. An
identified C library that a cgo module ships inside its own zip is now a
`pkg:generic` component, with the declaration it was read from and a `dependsOn`
edge from the Go module that ships it. A walk with no identified native
component produces the same bytes at both versions.

## SBOM: pipeline `0.8.0` → `0.9.0`

**Document bytes change; no store migration.** The bump makes stored `0.8.0`
documents unreachable through the cache. External references were assembled
from the module path — a `vcs` URL and a `proxy.golang.org` distribution URL on
every component, the subject's `@v/local.zip` included — and nothing measured
them. A component now carries a `vcs` reference only where the fetch ledger
holds one.

## SBOM: pipeline `0.7.0` → `0.8.0`

**Document bytes change; no store migration.** SBOM records are cached on
`(walk id, scan run id, format, pipeline version)`, so the bump is what stops a
`0.7.0` document being served for a `0.8.0` request. The SBOM record is hashed
over the document bytes, not over a canonical struct, so there is no sealed
shape to migrate and nothing is purged: the stored `0.7.0` documents stay
readable and simply stop being reachable, and a request regenerates.

The behaviour that forced the bump: the stdlib `anchor_limitation` property was
one fixed sentence whatever the measurement reached, so an offline document
claimed anchors its own verification detail denied. It was derived from the
status from then on, and `0.11.0` removed it. Copies already shipped are not
corrected by the bump.

## FIPS record: pipeline `0.2.0` → `0.3.0`

**Finding-set change; no store migration.** FIPS records are keyed
`(project_module_path, pipeline_fingerprint)`, so the bump is the migration:
`0.2.0` rows stay where they are and are never served for a `0.3.0` request.

The `module` of a finding read from a file under `vendor/` is now the module
`vendor/modules.txt` lists for that directory, resolved by longest-prefix match
so a nested major-version module (`github.com/minio/minio-go/v7` beneath
`github.com/minio/minio-go`) reports itself rather than its parent. `0.2.0` took
the first two segments of the vendored path, which is a module path for almost
no module: a `0.2.0` record on a vendored project names `github.com/IBM`,
`golang.org/x` and `cloud.google.com/go`, none of which is a module anyone can
upgrade, pin or exempt. A vendored path no listed module owns now reports
`(unresolved)` instead of a plausible-looking invention.

Only `module` moves. The finding kinds, packages, source paths and lines are
unchanged, and the content hash covers `module`, so an unchanged tree hashes
differently from its `0.2.0` record.

**The stored `0.2.0` findings misname their module.** The bump makes them
unreachable through the cache; it does not correct a report already pasted
somewhere from one.

## GODEBUG record: pipeline `0.1.0` → `0.2.0`

**Finding-set change; no store migration.** GODEBUG records are keyed
`(project_module_path, pipeline_fingerprint)`, so the bump is the migration:
`0.1.0` rows stay where they are and are never served for a `0.2.0` request.

The same change the FIPS record took, in the context that carried the same
heuristic. The `module` of a `//go:debug` directive found under `vendor/` is now
the module `vendor/modules.txt` lists for that directory, resolved by
longest-prefix match so a nested major-version module
(`github.com/minio/minio-go/v7` beneath `github.com/minio/minio-go`) reports
itself rather than its parent. `0.1.0` took the first two segments of the
vendored path. A vendored path no listed module owns now reports `(unresolved)`.

The `applied` flag is unchanged in meaning and in value: it comes from whether
the path lies under `vendor/` at all, which the old split also answered
correctly, and a directive under a directory nothing claims is still
`applied: false`. Only `module` moves, and the content hash covers it.

Both contexts now read that mapping through one rule
(`vendortree/domain.VendoredModuleIndex`) and one parser of `modules.txt`. Two
implementations of "which listed module owns this path" were free to disagree
about one file, which is how a fixed two-segment split survived in two scanners
at once.

## Native component record: new store module `native`, migration 1

Creates `native_records`, a new table and record type: what a module's artefact
compiles into a binary as native code — the presence answer, the identified
components with the declaration that established each, and every native source
file the build compiles, with size and digest. Store `v81` -> `v82`.

Additive: no existing record shape changes, so no pipeline version moves
anywhere, and nothing is purged or back-filled.

It owns a **new module series** rather than joining `license` or `fetch`, so
adding a recipe never forces a migration in an unrelated context.

The **artefact identity is a key column**, alongside the coordinate and the
pipeline fingerprint: a native record is a claim about specific bytes, and two
records naming different artefacts for one pinned version is a contradiction the
store must be able to see.

## Native record shape change: pipeline version 0.1.0 -> 0.2.0, no migration

`native` records gain a `linked_libraries` collection and a fourth `presence`
value, `linked_not_shipped`. **No migration and no DDL** — the store's migration
count is unchanged. This entry exists because a shape changed without a migration
running.

No DDL is needed: `presence` is an unconstrained `TEXT` column, and the
collection lives inside the serialised blob.

**The pipeline version moves anyway**, because re-measuring an unchanged artefact
now produces a different record. Rows at `0.1.0+recipes.1` are simply never read
at `0.2.0+recipes.1` — not migrated, rewritten or deleted. They stay as the
record of what was measured then.

What it fixes: a module that declares cgo, compiles no native source of its own
and links an external native library used to answer `absent`.

## Native pkg-config operand: pipeline version 0.2.0 -> 0.3.0, no migration

`#cgo pkg-config:` is now read as a fourth operand form alongside `-l<name>`,
`-framework <name>` and `.a` archive paths. **No shape change, no DDL, no
migration** — the record shape, field set and content-hash formula are as `0.2.0`
left them.

**The pipeline version moves because the measurement changed.** Without the bump
an affected row is served as a cache hit and keeps its old answer forever:

| coordinate | held at 0.2.0 | re-measurement |
|---|---|---|
| `github.com/terminalstatic/go-xsd-validate@v0.1.6` | `absent` | `linked_not_shipped`, naming `libxml-2.0` |
| `go.mongodb.org/mongo-driver/v2@v2.6.0` | `present_unidentified` | `present_unidentified`, with `libmongocrypt` |

Rows are not migrated, rewritten or deleted; the fingerprint moves and they stop
being read.

## Walk record: pipeline `1.10.0` → `1.11.0`, no migration

**Record shape changes; no DDL and no store migration.** A project walk whose
build list the Go toolchain could not compute now records the toolchain's own
reason on the graph as `build_list_unavailable`, and the walk's overall status is
`partial` rather than `succeeded` — the module set is the go.mod require
directives, not the set that compiles.

The new key is `omitempty`, so a walk whose build list resolved marshals exactly
as it did at `1.10.0` and still verifies against its written hash. Walks that
took the fallback are the ones that change: they are sealed as `succeeded` at
`1.10.0`, and the bump is what stops one being served as a complete answer.

The status rule widened with it: **any** graph marked `Partial` now makes the
walk partial, with `shallow` the one exemption (the closure the operator asked
for, and the walk line says `depth=shallow`). A reason absent from that exemption
list degrades, so a reason added later fails safe. Measured as unchanged by the
widening: `fetch_failed`, `parse_failed` and `depth_bounded` already produced
failed node results and were partial before it; `cancelled` already produced a
cancelled walk. The one live path it moves is `build_list_approximate` — a
`pkg/kanonarion` driver run without root analysis, whose module set is the
internal resolver's approximation of the build.

**The pipeline version moves because the answer changed**, not only its shape.
Rows at `1.10.0` are not migrated, rewritten or deleted; they stay as the record
of what was reported then, and are re-resolved rather than read.

## Purging a table other rows point at

A migration that deletes rows must state what happens to the rows that reference
them. The reference is by convention, not by foreign key, so nothing in SQLite
stops a purge leaving a dangling one.

It has already happened: `walk` migration 5 purged `walks` and `walk_scan_runs`
rows kept naming the deleted walks — 16 of 127 runs. Their findings survived
while the statement of what was scanned did not.

A migration that purges `walks` chooses one, in the migration comment:

- **Purge together** — delete the dependent `walk_scan_runs` and
  `walk_scan_run_modules` rows. Correct when the dependents are regenerable.
- **Orphan with the reason recorded** — keep them and say why they are stranded.
  Correct when the dependents are evidence in their own right, as findings are.

The read side does not depend on the choice: every surface serving a scan run
derives whether its walk is still present and states `inputs unresolvable` when
it is not.

Note that a purge of `walks` also destroys reuse the store has already paid for,
since `walks.identity_hash` is the key scan reuse looks a walk up by.

## Audit log (`audit.jsonl`)

Append-only JSONL; **no schema migration is ever required to add an event type.**
Every line carries an `event_type` discriminator. The fact-record line keeps its
historical flat layout with `event_type: "fact_record_written"` added
additively; all other events use the generic `{event_type, timestamp, payload}`
envelope. Recognised event types are the closed set in `internal/audit`.

Event types added since `callgraph_extracted`, none needing a migration:

| Event type | One per |
|---|---|
| `interface_extracted` | persisted interface generation |
| `examples_extracted` | persisted examples generation |
| `extraction_run_completed` | extraction run over a walk, on every outcome |
| `stdlib_custody_recorded` | persisted standard-library custody measurement |
| `sbom_generated` | persisted SBOM record |
| `sbom_served` | stored SBOM document handed back from the cache |
| `advisory_snapshot_recorded` | persisted advisory database snapshot |
| `vuln_scan_served` | stored walk scan run handed back instead of measured |
| `native_components_recorded` | persisted native-component measurement of one module artefact |

Each is emitted only where the write happened, so a cache hit appends nothing.
`sbom_served` and `vuln_scan_served` are the deliberate exceptions: they witness
an asking rather than a write.

**This file and the event-vocabulary docs are updated in the same commit as the
change they describe.** A reader checking whether a write is witnessed cannot
tell an omission from an absence.
