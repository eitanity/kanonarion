# `kanonarion vuln-scan` - Vulnerability scanning

## Synopsis

```
kanonarion vuln <module>@<version> [flags]
kanonarion vuln-scan [walk-id] [flags]
kanonarion vuln-scan-list [walk-id] [flags]
kanonarion vuln-scan-show <run-id> [flags]
kanonarion vuln-show <module>@<version> [flags]
kanonarion vuln-by-id <finding-id> [flags]
kanonarion vuln-advisory-list [flags]
kanonarion vuln-advisory-show <id> [flags]
kanonarion vuln-snapshot-list [flags]
kanonarion vuln-snapshot-show <source> <version> [flags]
```

## Description

The `vuln` commands scan Go modules against the Go vulnerability database
(`vuln.go.dev`) and query the results.

Scanning works on a walk: give it a walk ID and every module in that walk is
scanned. Results go into the local store and can be read back offline.

The database is fetched once and kept as a snapshot blob. Later scans reuse it,
so they are fast and need no network. Pinning the snapshot is what makes a
repeat scan reproducible.

**The snapshot is verified before use.** Its hash is taken when the blob is
fetched and checked before any scan reads it. A blob that no longer matches is
refused as an integrity failure (exit 10) rather than reported as missing —
missing would trigger a silent re-fetch and overwrite the evidence.

**An empty advisory database fails the scan.** `govulncheck` reports
`No vulnerabilities found.` and exits 0 against one, so scanning against an empty
database would mark every module `Clean` having consulted nothing. The scan
refuses instead, naming the snapshot and the count.

**The `Advisories` line says how many advisories the scan consulted**, on `vuln`
and `vuln-scan-show`. It is what tells a clean answer over six thousand
advisories apart from a clean answer over three. It catches an *empty* database,
not a truncated one: a database that lost most of itself still parses, and
nothing in it says how many entries it should have had.

The module must be fetched first (`kanonarion walk` or `kanonarion fetch`).

### The scan covers Go code, and says where it does not

A cgo module can compile a whole C library into your binary from source its own
published zip ships — `github.com/mattn/go-sqlite3` carries the entire SQLite
amalgamation. `govulncheck` does not look at that C, and kanonarion has no
non-Go advisory source to check it against. So the scan's verdict for such a
module covers its Go code and nothing else.

Until now that gap was silent: a module shipping SQLite and a module with no C
in it both read `Clean`, and no reader could tell them apart. Every read now
states which of **five** situations a module is in, on the text surface and as
a `native_coverage` field in `--json`:

| `state` | what it means |
|---|---|
| `not_examined` | no native record is held — **nobody looked**. Not an absence. Run `kanonarion native <module>@<version>` |
| `absent` | measured: the module compiles no native source of its own and links nothing external |
| `linked_not_shipped` | it links an external native library the host provides; no version can be read from these bytes |
| `present_unidentified` | it compiles native source in and no recipe names the library, so no component could be named |
| `present_identified` | it compiles a **named** library in — the component is stated, and its advisories were **not** searched |

`unsearched_components` beside it is the number a machine acts on: how many
identified native components in this module were never checked against any
advisory database. It is zero in every state but `present_identified`.

**This states a gap; it never creates a finding.** No `overall_status`, no
`findings_status` and no finding changes because of it. The statement is derived
at read time from the module's own native record, so **no scan pipeline version
is owed** and no stored record is rewritten — a vulnerability record's content
hash covers what the scan measured, and the scan did not measure this.

Surfaces that carry it:

- **`vuln` and `vuln-show`** — a `Native code:` block under the record, and
  `native_coverage` in `--json`.
- **`vuln-scan` and `vuln-scan-show`** — a coverage line stating how many of the
  walk's modules were examined at all, then a roll-up naming the modules whose
  native components were not searched and the modules whose native source could
  not be identified, and `native_coverage` in `--json`. Modules nobody examined
  are a count, not a list.

The coverage line prints whatever the answer, including the two shapes with no
roll-up beneath them. A scan that examined **no** module for native code has no
exception to name, and the sentence saying so is exactly what a reader writing a
release statement needs:

```
native code: 0 of 128 module(s) examined for native code compiled into or linked
into the binary; 0 with an identified component, 0 with native source no recipe
names, 0 linking an external library it does not ship
  a module holding no native record was not looked at; that is not a finding of
  no native code — run: kanonarion native <module>@<version>, or list what is
  held: kanonarion native-list
  Kanonarion has no non-Go advisory source, so no advisories were searched for
  any of it
```

Matching a native component against an upstream advisory database is a separate
question, with its own cost: it needs a non-Go advisory source, a version
comparator that is not semver, and an identity scheme. It is deliberately not
begun. What is offered here is the truthful statement kanonarion can make today.

#### Scanning under a TinyGo frame

`vuln-scan --gomod ./go.mod --tinygo <target>` scans the walk taken with the
same `--tinygo <target>`. Before govulncheck runs, kanonarion lists the
packages that build under the TinyGo frame (`go list -deps -json ./...` with
TinyGo's `GOROOT`, platform and tags) and checks whether any of them compiles C:

- **No package compiles C** (for example `wasip1`): govulncheck analyses the
  build from source with the target's tags, as for any other scan. The mode is
  `source`.
- **A package compiles C** (every Cortex-M board, such as `pico`, has
  `device/arm`): the host C compiler cannot build TinyGo's C, so govulncheck
  cannot load the packages. It runs at module level instead
  (`govulncheck -scan module`), matching advisories against the module
  versions only. The mode is `module`, and the scan log names the first three
  packages that decided it.

A module-level scan examines no package or symbol. Its findings say which
advisories match the modules in the build, but not whether your code reaches
them, so every finding reads `reachability_state: not_determined`, with
`soundness: unconfirmed` and the reason "govulncheck ran at module level because
the TinyGo closure compiles C that the host toolchain cannot load; no package or
symbol was examined, so reachability is not established". It is never reported
as `not_reachable`.

The mode is recorded on each finding as the `fidelity` of its derivation:

```console
$ kanonarion vuln-show golang.org/x/text@v0.3.7 --gomod ./go.mod --tinygo pico
...
      reachability: not_determined — an analysis ran and could not decide; it recorded its answer at Unknown confidence
      derived:  by govulncheck, fidelity module, rooted at target-rooted:example.com/wvuln@local
      soundness: unconfirmed — govulncheck ran at module level because the TinyGo closure compiles C that the host toolchain cannot load; no package or symbol was examined, so reachability is not established
$ kanonarion vuln-show golang.org/x/text@v0.3.7 --gomod ./go.mod --tinygo wasip1
...
      derived:  by govulncheck, fidelity source, rooted at target-rooted:example.com/wvuln@local
```

In `--json` the same value is `reachable.derived_by.fidelity`: `source`,
`binary` or `module`.

`reachability <module>@<version> --vuln <id> --gomod ./go.mod --tinygo <target>`
answers such a finding as `not_determined` (exit 0), with the same soundness
reason and `remedy: none this build can run`: kanonarion cannot yet extract a
call graph under a TinyGo frame, so no command settles it.

If the package listing itself fails, the scan is recorded as `ScanFailed` with
the `go list` error and the declared `--tinygo` target named. `--binary-pre-pass`
is refused under `--tinygo`: `go build` cannot produce the TinyGo binary, and a
test binary built for the host would describe a different build.

**Standard-library advisories under TinyGo.** The walk records which standard
packages TinyGo supplies and which Go supplies (see
[Declaring a TinyGo target](walk.md#declaring-a-tinygo-target---tinygo)). Go's
advisories describe Go's code, so each `stdlib` finding is judged by the
packages it names (`affected_packages`):

| the advisory names | the finding |
|---|---|
| only packages Go supplies | judged as in any other build |
| only packages TinyGo supplies | not established: `not_established: true`, `reachability_state: not_determined`, `soundness: unconfirmed`, `tinygo_note` "TinyGo supplies os; Go's affected range describes Go's code" |
| both | judged on Go's packages; `tinygo_note` names TinyGo's |
| no package | not established, `tinygo_note` "the advisory names no package, so it cannot be told whether Go or TinyGo supplies the code" |

A finding that is not established is never counted as affected and never as
clean. A module whose findings are all of that kind reads `Inconclusive`, is
listed under `Not established under the TinyGo frame`, and the summary line
says `Inconclusive (N module(s) not established)` instead of `Clean`. The run
records the same: `findings_status` and `overall_status` read `Inconclusive`
when no module is affected and one is Inconclusive, and `counts.inconclusive`
names how many. A run with an affected module stays `Affected`. The split is
applied the same way when the project directory is gone and the scan falls back
to scanning each module in isolation. The
`github.com/tinygo-org/tinygo` node is not scanned as a module and is not counted
in the module totals.

The toolchain block states TinyGo beside Go. It is never a clear and never a
cover:

```
toolchain:
  go1.27.2: none of the 34 toolchain advisories in vuln.go.dev@2026-10-08T22:31:09Z covers it
  tinygo 0.42.0: no advisory source kanonarion reads covers TinyGo; 16 of 39 standard packages in this build are TinyGo's
```

`--json` carries it as `toolchain.tinygo`, in the toolchain section's own shape
with `status: unjudged`.

After the native-code lines, the coverage block names TinyGo's packages:

```
tinygo code: 16 of 39 standard-library package(s) in this build are TinyGo's code, covered by no advisory source kanonarion reads; 23 are Go's and are judged against Go's advisories
  internal/abi internal/bytealg internal/gclayout internal/itoa internal/poll internal/reflectlite internal/task os reflect runtime runtime/interrupt runtime/volatile sync syscall tinygo unicode/utf8
```

`--json` carries it as `native_coverage.tinygo` (`version`, `target`,
`standard_packages`, `tinygo_packages`, `go_packages`).

`vuln-scan <walk-id>` refuses a walk recorded under a TinyGo frame (exit `20`),
before anything runs, and names the command that scans it:

```console
$ kanonarion vuln-scan 01M5487W409X025Z1QAE6KA7MV
error: execute root command: vuln-scan <walk-id> cannot scan a walk recorded under tinygo/pico (linux/arm): a TinyGo frame reaches the scan only through the manifest; run vuln-scan --gomod /path/to/project/go.mod --tinygo pico
```

### Coverage decides the exit code

`vuln-scan` exits on what it established, not on what it found:

| Exit | Coverage | Meaning |
|---|---|---|
| 0 | `Complete` | every module was analysed, findings or not |
| 1 | partial | some modules were not analysed |
| 2 | none | nothing was analysed; the run established nothing |
| 3 | - | the run was interrupted (see [Interrupting a run](conventions.md#interrupting-a-run)) |

Findings do not change the exit code. Whether a finding should fail a build is a
policy question, and `audit` answers it.

**If the walk's own target will not load**, the run scans each module in
isolation instead, a weaker answer about each module built alone. The run records
the refusal under `target-load-failed` with the toolchain's error and counts
that, not the isolated result. Records from the other frame still stand.

**On a project scope** (`--gomod`, `--tool`, `--project`) partial coverage always
means something went unanalysed. A `version not in project build` reason there
means the scan was not project-rooted: usually a walk-id scan whose project
directory is gone, which falls back to isolation and names the directory in its log.


### Prerequisites

`vuln-scan` invokes `govulncheck` as a subprocess. It must be present in `$PATH`:

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
```

If it is not found, `vuln-scan` names the install command.

**The Go release that built it decides which projects it can read.** govulncheck
type-checks with the `go/types` compiled into it, so a binary built with go1.26
cannot parse go1.27 source; neither the `go` on `PATH` nor `GOTOOLCHAIN` changes
this, only rebuilding the tool does.

kanonarion reads the tool's build version when it resolves the binary, so a scan
that fails this way names the tool rather than the project's files:

```
reason: govulncheck cannot read this project's source: /home/op/.local/bin/govulncheck
was built with go1.26.5 and the project requires go1.27. govulncheck type-checks the
source with the go/types compiled into it, so the go on PATH and GOTOOLCHAIN cannot
change this - only rebuilding the tool can. Rebuild it with:
GOTOOLCHAIN=go1.27.1 GOBIN=/home/op/.local/bin go install golang.org/x/vuln/cmd/govulncheck@latest
```

The record carries `failure_cause: environment` beside its `ScanFailed`: this box
cannot analyse it, which rebuilding the tool and scanning again repairs. The
`GOTOOLCHAIN` named is a release already unpacked on this host where there is
one, so the rebuild needs no upgrade to the installed Go.

### Air-gapped scanning

Under `GOPROXY=off` - read as the go command reads it, so `go env -w
GOPROXY=off` counts, and so does `--goproxy off` on `audit` and `inspect` -
the advisory snapshot is **not downloaded**:

- A store that already holds a snapshot **scans normally**: the run is judged
  against the stored snapshot, and both routes into a record (the `govulncheck`
  analysis and the advisory match by coordinate) read it offline.
- `--fresh` refuses. Refreshing means reading the published generation, which
  is the network.
- A store with **no** snapshot refuses, naming the remedy: drop `--fresh`, pin
  one with `--snapshot-source`/`--snapshot-version`, or carry in a store that
  holds one. `vuln-snapshot-list` shows what the store has.

A host that reaches an internal mirror of `vuln.go.dev` but not the internet
sets [`vulndb.url`](config.md#key-paths) and leaves `GOPROXY` on.

The scan itself is already offline - `govulncheck` is run with `GOPROXY=off`
against the verified module cache, which is unchanged. See
[`fetch`: what else `GOPROXY=off` withdraws](fetch.md#what-else-goproxyoff-withdraws).

## Commands

### `vuln`

Show the vulnerability record for a module. Shorthand for `vuln-show` that
automatically finds the most recent scan result without requiring a walk ID.

```
kanonarion vuln <module>@<version> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root (or `KANONARION_STORE` env var) |
| `--json` | `false` | Emit record as JSON |

**Example:**

```
$ kanonarion vuln github.com/gin-gonic/gin@v1.6.2
github.com/gin-gonic/gin@v1.6.2 - Affected
  Scanned:  2024-01-15T10:30:00Z
  Snapshot: vuln.go.dev@20240115000000
  GO-2020-0001 (CVE-2020-28483): HTTP request smuggling
      affected: < v1.7.7
      fix:      fixed in v1.7.7
      fix refs: https://github.com/gin-gonic/gin/pull/2237, https://github.com/gin-gonic/gin/commit/a71af9c144f9579f6dbe945341c1df37aaf09c0d
```

---

### `vuln-scan`

Scan all modules in a walk for known vulnerabilities. Modules are scanned
concurrently using a bounded worker pool (default: `min(NumCPU, 4)` workers)
to keep memory pressure from simultaneous `govulncheck` subprocesses bounded.

Before the worker pool starts, kanonarion pre-populates a shared `GOMODCACHE`
from the blob store. Because every module in a walk is already stored locally as
a content-addressed blob, govulncheck workers resolve the selected module zips
against local disk rather than downloading them. When the walk's graph contains
a pre-pruning (go < 1.17) dependency, the toolchain must also read the `go.mod`
of the *superseded* intermediate versions minimal version selection compares
(e.g. a `go-logr/stdr@v1.2.2` requirement on `logr@v1.2.2` when the walk selected
a higher `logr@v1.4.3`). kanonarion fetches those intermediate versions and
writes their `go.mod` (only - a superseded version is never compiled, so its zip
is never needed) into the cache alongside the selected build list, so the module
graph rebuilds entirely offline. Each of those `go.mod` files is checked against
the checksum database's `go.mod` hash, as [`fetch`](fetch.md) describes. This extra work is skipped for a fully pruned
graph, which never reads a superseded `go.mod`.

The scan then runs pinned to that cache (`GOPROXY=off`, see the resolution note
below): the analysis is faithful to the project's verified toolchain rather than
reaching to the network for versions the project never builds.

**`--binary-pre-pass`**

Compiles a test binary per module and reads its symbol table, then runs the
slower source analysis only on modules that look affected. The build sets
`CGO_ENABLED=0`, so a module needing cgo fails the fast path and falls through
to source mode. It loses the speed-up, not its answer. Source-mode and project
scans are unaffected. It is refused under `--tinygo`; see
[Scanning under a TinyGo frame](#scanning-under-a-tinygo-frame).

**The toolchain axis**

Beside the result, on **stderr**, every scan states what the advisory database
says about the Go toolchain the walk was built by:

```
toolchain:
  go1.26.5: none of the 30 toolchain advisories in vuln.go.dev@2026-07-27T20:14:16Z covers it
```

```
toolchain:
  go1.26.2 is covered by 3 advisories in vuln.go.dev@2026-07-27T20:14:16Z: GO-2026-4978 (fixed in 1.26.3), GO-2026-4979 (fixed in 1.26.3), GO-2026-4984 (fixed in 1.26.3)
  this is the build toolchain, not a dependency of the artefact: it is reported as its own axis and is counted in no module roll-up
```

The database keys the toolchain (`cmd/go`, the compiler, the linker) separately
from `stdlib`, and the two sets are disjoint; this line is the only place a
toolchain advisory appears. The fix named is the one on **this toolchain's own release branch** — an
advisory backported to two release lines has two fixes, and only one of them is
a move forward.

The judgment is derived at report time from the stored snapshot and the walk's
recorded build toolchain (`go env GOVERSION`): nothing is fetched, nothing is
recorded, and it is derived identically on a reused run and a fresh one.
`--stdlib-from-gomod` pins the stdlib node to the `go.mod` directive but does not
change this line, which always reports the toolchain that ran.

When no judgment can be made the line says so rather than being omitted — a
missing line reads as a clear:

```
toolchain:
  go1.26.5 was not judged against the advisory database's toolchain key: the snapshot's module index carries no toolchain key
```

The other reasons are `the walk recorded no build toolchain version`, `the
recorded toolchain version is not comparable to the database's version ranges`
(a release-candidate or development toolchain), and `no advisory database
snapshot is stored`.

Under `--json` the same judgment is a key of the document, `toolchain`, beside
the run's own keys:

```json
{
  "id": "vscan-…",
  "toolchain": {
    "judged": false,
    "status": "unjudged",
    "version": "",
    "snapshot": {"source": "vuln.go.dev", "version": "2026-07-27T20:14:16Z"},
    "reason": "the walk recorded no build toolchain version",
    "advisories_judged": 0,
    "covering": [],
    "withdrawn_covering": [],
    "statement": "toolchain:\n  (unrecorded) was not judged against …"
  }
}
```

`status` is the judgment's own word — `clear`, `affected`, `withdrawn` or
`unjudged` — `covering` and `withdrawn_covering` name the advisory ids, and
`statement` is the sentence stderr shows, carried verbatim. The key is present on
every run, including the unjudged one: an omitted key and a `null` both read as
"nothing to report", which is the one thing a toolchain that could not be judged
does not mean.

The axis never changes the exit code and is counted in no roll-up. The SBOM is
untouched by it.

**On-demand callgraph extraction with `--reachability`**

When `--reachability` is enabled, kanonarion checks the callgraph store before
running reachability analysis for each module that has `StatusAffected` findings
with symbol-level detail (`AffectedSymbols` non-empty). If no callgraph record
exists, it automatically spawns `kanonarion callgraph <module@version>` as a
child process (same binary) to populate the store on demand. This limits
expensive SSA work to the modules that actually need it.

- At most `--callgraph-workers` (default `1`) subprocesses run concurrently.
  SSA builds are memory-heavy; keep this value low.
- The subprocess is bounded by the progress it reports: it is stopped when 10 minutes
  pass with no `callgraph progress:` line, not after a fixed span of work. A
  wall-clock ceiling (default 2 h, `--callgraph-timeout`) remains as a backstop.
  See [extract](extract.md#how-long-a-subprocess-may-run).
- If the subprocess fails or is killed, the finding's `Reachable` is left as
  `null` and a `reachability_note` is set describing the failure, naming which
  deadline ended it or that the record's write lost the store lock. The overall
  status (`StatusAffected`) is not changed - the uncertainty is traceable.
- `--force` re-runs callgraph extraction even when a cached record exists.
- Modules with no findings, or only findings without `AffectedSymbols`, never
  trigger a subprocess.

A module govulncheck could not analyse (coverage `Unscannable`) gets the same
step when its advisory names symbols. The call-graph search reads the module's
graph, not the build that failed, so its findings can carry a reachability
answer. The record stays `Unscannable`, and the answer's `derived_by` names
`callgraph-bfs`, the graph's completeness as `fidelity` and its
`graph_pipeline`. A graph below `BUILT_WITH_BODIES` gives an `unconfirmed`
negative, never a confident one. With no graph and a failed extraction,
`reachable` stays `null` and `reachability_note` says why. A record from a
diverged project build (`project-build-diverged`) does not take this step: it
is filed in the project's frame, and the module's own graph answers only the
isolated question.

**Reuse of an existing run**

When a scan run of the same walk against the same advisory snapshot already
exists, its result is served and `govulncheck` does not run:

```
vulnerability scan: reused run vscan-01KZ0DJEV5XKAV1PSN1JM47D37-1785646889502117346 of 2026-08-02T05:01:35Z against snapshot vuln.go.dev@2026-07-27T20:14:16Z; nothing was re-scanned, and its 4 reachability answers came from the source that run read, which this run did not re-read (--force to re-measure)
```

The line names the run whose answers you are reading and when it was made. The
findings, roll-ups, exit code and `--json` document are the ones **that run**
produced, rebuilt from the records it wrote, and `audit` states the same line.

Which advisories apply is fixed by the resolved module versions, so reuse is
sound there. Reachability is computed from source, which is not a condition
below, so the line states what those answers rest on and does not claim the
source is unchanged — nothing re-read it. Absent when none were answered. Under
`--json` the same fact is `reachability_basis`: the answer count, and
`source_read_by_this_run`.

A stored run is served only when the walk, the advisory snapshot (source,
version and seal) and the scan pipeline version all match, **and** the stored
run's coverage is complete — a partial or failed run is never served. The
snapshot's retrieval time is not compared: two downloads of one generation with
one seal are one advisory database. A run judged against an older stored
snapshot is also served when the newest stored snapshot lists identical
advisories for every module in the walk; the line then names both snapshots and
the module count, and `--json` carries it as `reuse.current_against`. `--force` re-measures. `--fresh` refreshes the advisory database and re-measures
only when the refresh changes an advisory listed for a module in this walk.

For a walk of a project, one further condition applies: the project directory
must still require the module versions the walk resolved. A stored run of a
project walk is an analysis of that directory, so once the directory has moved it
is not served, and the command re-derives — reaching the metadata-only
degradation described under "no longer builds the walk" below.  The
comparison is one `go.mod` read, and an agreeing directory still reuses.

Two `--force` runs of one walk against one advisory snapshot write two records
per module and both say the same thing. The lists inside a record — the findings,
and a finding's affected symbols, aliases, references and reachability routes —
are written in one fixed order, so the only fields that move between the two are
`scanned_at` and the `content_hash` that covers it. The hops WITHIN one reachability route
are never reordered — a route is a call stack, printed entry point first.

**Refreshing the advisory database (`--fresh`)**

Two cheap checks stand between the flag and the multi-megabyte database body:
the generation `vuln.go.dev` publishes (standalone `index/db.json`, one small
request), and — when that has moved on — the standalone `index/modules.json`
(~60 KB compressed), compared against the stored snapshot's own copy and
restricted to the modules this walk holds, `stdlib` among them. It states what it
found on stderr before the scan decision:

```
advisory database: checked vuln.go.dev and found it unchanged at 2026-07-27T20:14:16Z; nothing was downloaded and the stored snapshot was kept
advisory database: vuln.go.dev advanced 2026-07-27T20:14:16Z -> 2026-08-01T09:00:00Z; the advisories listed for all 322 modules in this walk are identical between the two, so the run judged against 2026-07-27T20:14:16Z remains current for this walk; nothing was downloaded
advisory database: vuln.go.dev advanced 2026-07-27T20:14:16Z -> 2026-08-01T09:00:00Z and the advisories changed for a module in this walk; downloaded the new database
advisory database: vuln.go.dev advanced 2026-07-27T20:14:16Z -> 2026-08-01T09:00:00Z, but the advisories could not be compared (<error>); downloaded the new database
advisory database: vuln.go.dev published generation unreadable (<error>); downloaded the database, now at 2026-07-27T20:14:16Z
```

The last two are the fail-closed cases: when a cheap check cannot be made the
body is downloaded anyway, so a refresh never turns into a cache hit on a network
error. A reused run always names the snapshot it was actually judged against; the
claim that it remains current is a separate statement carrying the number of
modules the comparison covered.

**Assurance log**

Each scan run appends events to the append-only audit log
(`{store-root}/audit.jsonl`): one `vuln_scan_completed` for the run (walk id,
scan-run id, snapshot source/version, overall status, and the
`affected`/`clean`/`unscannable`/`failed` module-count breakdown), plus one
`vuln_finding_observed` per finding (module, version, vulnerability id, overall
status). This anchors *when* a module was first observed affected in the
append-only assurance log, and it is the reader for that question:
`first_scanned_at` on a record is anchored per advisory snapshot, so it resets
whenever a new snapshot rolls (see **When the record was validated** under
`vuln-show`).
`vuln-scan-rescan` emits the same events for its fresh run.

A run that **downloads and stores an advisory database snapshot** appends one
`advisory_snapshot_recorded` event for it: the database it came from, that
database's own generation of itself, when this store retrieved it, the content
hash of the persisted bytes, and the route that acquired it — `walk_scan`,
`module_scan` (a single-module scan resolving its own snapshot),
`advisory_refresh` (`--fresh`) or `walk_rescan`. "What did we know and when"
turns on when an advisory set arrived, and the arrival is the fact this states.

It witnesses the persist and its route only. The advisories the snapshot holds,
how many there are and any module's standing against them are not in the
payload: those are the snapshot's and the scan records' claims, and the content
hash is what reaches them. A run that reuses a stored snapshot appends nothing —
reuse is not an acquisition, and dating an earlier arrival to this run would
report something that never happened. That includes a `--fresh` refresh that
found the stored generation still current: nothing was transferred, so nothing
is appended.

```
kanonarion vuln-scan [flags]
kanonarion vuln-scan [walk-id] [flags]
kanonarion vuln-scan --module <module>@<version> [flags]
kanonarion vuln-scan --gomod ./go.mod [flags]
kanonarion vuln-scan --tool [--gomod ./go.mod] [flags]
kanonarion vuln-scan --project [--gomod ./go.mod] [flags]
```

`--gomod`, `--tool`, and `--project` select the project's dependency **scope** and
scan the latest succeeded project walk for that scope (one record produced by
`walk --gomod [--tool|--project]`). The scope is consistent with every other
go.mod command - default `code`, `--tool` the tooling supply chain, `--project`
the complete set; see [`walk` Scopes](walk.md#scopes-code-tool-complete). With no
walk-id and no `--module`, `--gomod` defaults to `./go.mod`. A scope scan is
mutually exclusive with a positional walk-id and with `--module`.
`--exclude-tests` is **refused by name**: a scope scan re-walks when the manifest
has drifted, and a walk record names its scope but not its test axis. See
[Test scope](walk.md#test-scope---exclude-tests).

**The walk must match the declared target.** Selection filters on `--target`,
which defaults to this host's platform and is never taken from the environment,
because build constraints select which files compile and reachability follows
those files. A store holding walks for several platforms therefore never answers
a scan from another platform's walk; when the declared target has no matching
walk the scan refuses and names the remedy:

```
no succeeded code project walk for example.com/myapp on darwin/arm64 — run: kanonarion walk --gomod ./go.mod
```

To scan another platform's walk deliberately, declare that platform —
`kanonarion vuln-scan --target windows/amd64` — or name the walk by ID:
`kanonarion vuln-scan <walk-id>`, which refuses a target because it has already
named the walk. The progress line states the frame the selected walk was
resolved in.

**The walk must still describe this manifest.** The lookup above finds a walk by
the project's module path, which does not change when the `go.mod` does, so
before anything is served the scan re-resolves the scope and compares the module
set against the selected walk's own nodes. Two outcomes, both stated on stderr:

```
manifest re-resolved: 126 module versions, identical to walk 01KZ3VA296P8KTP265M6CDBCHB
```

The build is the one that walk recorded, so the run proceeds exactly as before —
including serving a stored scan run for it.

```
the manifest no longer resolves to walk 01KZ3VA296P8KTP265M6CDBCHB: 1 changed (github.com/golang-jwt/jwt/v4 v4.5.1 -> v4.5.2); it now resolves 126 module versions, that walk recorded 126
re-walking ./go.mod before scanning: no stored run describes this build
```

Drift is never served. The scan walks the manifest as it stands, then scans that
walk. An edit that is later reverted converges back onto the original walk — the
walk machinery reuses an identical analysis by identity — and with it onto that
walk's stored run, so a revert is cheap rather than a re-measurement.
`--force` on a drifted manifest re-walks too, rather than re-measuring a walk
that describes a build you no longer have.

The re-resolution is a `go list` over the scope, so it costs about a second on a
320-module project against the fraction of one a stored answer takes to serve.
The read-only surfaces do not pay it: `vuln-show`/`vuln-list --gomod`, the
build-scoped call-graph and interface queries, and `context --gomod` state in
their notice that the manifest was not re-resolved for the read.

`--module` is **not** filtered this way. A walk rooted at a published
coordinate records no target platform at all — only project walks (`--gomod`)
do — so there is nothing to filter on, and the scan states the frame as
`not-platform-scoped` instead:

```
scanning walk 01KQDBVW092ER1HNXZ60X27CMD rooted at github.com/spf13/cobra@v1.8.1 (frame not-platform-scoped)
```

**The project-scoped views are project-rooted.** A `--gomod`/`--tool`/`--project`
scan (and the project walk behind `audit` and `inspect --gomod`) derives its
status from **one scan of the project's live working tree** - `govulncheck` over
the project's real import graph, with each finding attributed to the module that
owns the vulnerable symbol and every other in-build module analysed-and-clean.
No dependency is scanned in isolation on this path, so the per-module-isolation
and out-of-toolchain behaviour documented below applies **only to a scan with no
project build in hand**, never to a project scan. Because the working tree
mutates between runs, a project scan is recomputed fresh each time and is not
served from the coordinate cache.

**A project scan resolves the way your own `go` command does.** It analyses your
working tree in place, so it changes nothing about resolution: your
`GOTOOLCHAIN`, `GOPROXY`, `GOSUMDB` and `go.work` are all left as you have them,
and the build measured is the build you compile. A workspace in scope is
honoured — its `use` and `replace` directives decide the module graph, exactly as
they do for `go build`. (The two vendored branches are the exception, and they
say so: `--no-vendor` on a project that has a `vendor/` tree forces `-mod=mod`,
which the Go toolchain refuses in workspace mode, and a vendored analysis is
asked for *this* project's `vendor/` tree rather than a workspace's. Both
therefore run with the workspace disabled.)

**A positional walk id is project-rooted when the walk is.** A project walk
records the directory it was taken from, so `kanonarion vuln-scan <walk-id>`
reads that back and scans exactly as `--gomod` does over the same walk — one
pass over the project's build, the standard library analysed from it, no
dependency re-resolved alone. One walk gets one coverage answer however the
command was spelled, and either command's run is reusable by the other. A walk
rooted at a published coordinate (`--module`, or its id) has no project build to
be rooted at and keeps the per-module route.

If the recorded directory has moved or is no longer readable, the run does not
fail and does not scan some other tree: it degrades to the per-module route and
says so, naming the directory and the stat error. Such a run reports the
coverage that route leaves — the standard library metadata-only, plus any module
whose isolated build re-resolves a version the project never selected — so its
coverage is `Partial` and it exits non-zero. Re-run it from the checkout
(`--gomod`) or re-walk to record the current directory.

**If the directory is still there but no longer builds the walk, the run records
no reachability.** Before attributing an analysis of the directory to the walk's
coordinates — and before serving a stored run of it — the scan compares the
directory's `go.mod` requirements against the versions the walk resolved. If any module both name is required at a different
version, that directory is a different build and its analysis is not evidence
about this walk, so the run does not analyse it. It still matches every
coordinate against the advisory database — you keep the "this walk is pinned to a
vulnerable version" answer, at the versions the walk pinned — and records **no
reachability answer at all**: those findings carry no reachable/not-reachable
answer, the module's coverage is `Unscannable` with reason
`project-build-diverged`, and the reason names the directory and every module
version the two disagree on (`path walked -> required`). The run's coverage is
therefore `Partial` and it exits non-zero.

A module the directory requires and the walk does not carry is not a divergence
(that is a narrower walk of the same tree). A module the walk carries that the
`go.mod` does not require is not compared; in a pruned module (`go >= 1.17`)
those are the modules contributing no imported package.

The remedy is one command: `kanonarion walk --gomod <project-dir>/go.mod` records
the current resolution, and scanning that walk gives a reachability answer again.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root (or `KANONARION_STORE` env var) |
| `--module` | _(none)_ | Look up the latest walk for `<module@version>` and scan it (not platform-filtered; such walks record no platform) |
| `--target` | _(this host's platform)_ | Build target as `GOOS/GOARCH`, e.g. `wasip1/wasm`. Selects the project walk a scope scan reads, and is the platform govulncheck analyses for. Refused beside a positional walk id or `--module`, which already name the walk. Unknown pairs are refused against `go tool dist list`. `--goos`/`--goarch` set the two halves separately. See [Declaring the build target](walk.md#declaring-the-build-target---target). |
| `--tinygo` | _(none)_ | TinyGo target, e.g. `pico` or `wasip1`, as the `tinygo` command on `PATH` defines it. Mutually exclusive with `--target`, `--goos` and `--goarch`. A closure that compiles C is scanned at module level; see [Scanning under a TinyGo frame](#scanning-under-a-tinygo-frame) and [Declaring a TinyGo target](walk.md#declaring-a-tinygo-target---tinygo). |
| `--gomod` | `./go.mod` | Scan the latest project walk for this `go.mod`'s scope (default scope `code`) on this platform |
| `--tool` | `false` | Scan the tooling supply chain (the latest tool-scoped project walk). Mutually exclusive with `--project` |
| `--project` | `false` | Scan the complete set (the latest complete-scope project walk). Mutually exclusive with `--tool` |
| `--force` | `false` | Force re-scan even if results exist; also re-runs on-demand callgraph extraction |
| `--fresh` | `false` | Refresh the vulnerability advisory database: read the published generation and module index, and download a new snapshot only if an advisory listed for a module in this walk has changed |
| `--reachability` | `false` | Enable call-graph reachability analysis; spawns `kanonarion callgraph` on demand for modules with findings but no cached callgraph |
| `--callgraph-workers` | `1` | Maximum number of concurrent on-demand callgraph subprocesses (SSA builds are memory-heavy; keep low) |
| `--go-binary` | _(from `PATH`)_ | Path to the `go` binary if not on `PATH` (used by on-demand callgraph extraction) |
| `--binary-pre-pass` | `false` | Fast binary-mode pre-pass; source mode only for affected modules. Applies to a walk-id scan; refused by name with `--module` and with a `--gomod`/`--tool`/`--project` scope scan, neither of which carries it into the scan, and with `--tinygo` |
| `--no-vendor` | `false` | Analyse the fetched artefacts even when the project is vendored. By default a project carrying `vendor/modules.txt` is analysed from `vendor/`, the source it actually compiles. Refused by name with `--module`, which scans a walk rooted at a published coordinate and has no project tree to vendor |
| `--operator` | `$USER` | Operator name recorded in the scan run |
| `--no-progress` | `false` | Suppress stderr progress output (the throttled heartbeat and any per-module progress lines); results and warnings are unaffected |
| `--log-level` | `warn` | Log level: `debug`, `info`, `warn`, `error` |

**Examples:**

```
$ kanonarion vuln-scan 01KQDBVW092ER1HNXZ60X27CMD
Scanning walk 01KQDBVW092ER1HNXZ60X27CMD...
  [1/3] github.com/gin-gonic/gin@v1.6.2 - Affected
      GO-2020-0001 (CVE-2020-28483), fixed in v1.7.7: HTTP request smuggling
  [2/3] github.com/spf13/cobra@v1.8.1 - Clean
  [3/3] golang.org/x/net@v0.0.0-20210405180319-a5a99cb37ef4 - Affected
      GO-2022-0969 (CVE-2022-27664): HTTP/2 server DoS
Scan completed: Complete, Affected (2)  Run ID: vscan-01KQDBVW092ER1HNXZ60X27CMD-1786116020645803117
```

The run id is `vscan-<walk id>-<start time in Unix nanoseconds>`. Runs recorded
by earlier releases end in whole seconds instead and keep that id.

The completion line reports two independent axes, because a run answers two
different questions: **coverage** — was every module in the build list analysed?
(`Complete`, or `Partial coverage (N of T unanalysed)` / `Failed coverage (…)`) —
and **findings** — did the analysis find vulnerabilities? (`Affected (N)` or
`Clean`). They are independent: a run can be `Partial coverage (…), Clean` or
`Complete, Affected (7)`, and a run that both left modules unanalysed and found
vulnerabilities names both, so neither fact hides the other:

```
Scan completed: Partial coverage (112 of 285 unanalysed), Affected (7)  Run ID: …
```

The stored run also carries a single collapsed `overall_status`
(`AllClean` / `Affected` / `Partial` / `ScanFailed`) for consumers that display
only a summary word; because one word cannot carry both axes, no consumer should
derive a findings fact from it — read `findings_status` instead.

#### The same two axes on a per-module record

Each `VulnerabilityRecord` carries the same split, for the same reason. Its
`overall_status` is one word over five values that answer two different
questions:

| `overall_status` | `coverage_status` | `findings_status` |
|---|---|---|
| `Clean` | `Analysed` | `Clean` |
| `Affected` | `Analysed` | `Affected` |
| `Withdrawn` | `Analysed` | `Withdrawn` |
| `Unscannable` | `Unscannable` | `Clean` |
| `ScanFailed` | `Failed` | `Clean` |

Read the two axes, not the collapsed word. `findings_status: Clean` on a record
whose `coverage_status` is not `Analysed` means "no finding is being reported",
not "there is nothing here" — only `Analysed` + `Clean` is an all-clear. The
diagnostic detail for a coverage failure is unchanged and sits beside the axes:
`unscan_reason` / `unscannable_reason` for `Unscannable`, `error_detail` for
`Failed`.

The axes can also state a pair the collapsed word has no value for: an advisory
matched, but coverage failed, so whether it applies was never established
(`coverage_status: Failed` with `findings_status: Affected`). On a single status
that became `Clean`, which reads as an all-clear. `overall_status` still
collapses it to the coverage word — coverage outranks findings in the summary,
as it does for a whole run — while the findings axis keeps the finding.

This is what lets `vuln-by-id` rank honestly when one coordinate has several
records. A record that reports the finding wins first; among those that report
none, one that was analysed beats one that could not be, however recent the
latter is. Ranking on the collapsed word put "we could not look" and "we looked
and it was clean" in one bucket, where the newer scan won — answering a security
question with a scan that never completed.

Records written before the split carry the axes back-filled by a store
migration, and readers recover them from `overall_status` when absent; the
projection is exact in both directions, so no record loses information.

#### Withdrawn advisories

`Withdrawn` is the third value on the findings axis, and it is not a flavour of
`Clean`. `Clean` says no advisory ever applied; `Withdrawn` says one did and was
retracted upstream, and the retraction date travels on the finding itself as
`withdrawn_at` (the OSV top-level `withdrawn` timestamp).

The rule for a finding set:

- no advisory matched — `Clean`.
- at least one matched advisory is live — `Affected`. One live advisory decides it
  however many retracted ones sit beside it; those stay on the record with their
  own dates.
- every matched advisory is retracted — `Withdrawn`.

A finding whose advisory enrichment failed carries no date and is therefore treated
as live. That is the conservative direction on purpose: a lookup that could not read
the advisory has not established a retraction.

A withdrawn module is reported, never omitted. It is listed apart from the affected
set, so a reader scanning for what to act on sees the affected modules alone, while a
reader asking why a module stopped being listed finds it named with its date rather
than having to notice an absence:

```
Findings (4 affected):
  ...
Withdrawn advisories (1, not counted as findings):
  go.etcd.io/bbolt@v1.4.3
    GO-2026-4923: retracted upstream 2026-04-08T13:33:56Z — WITHDRAWN: out-of-range-index in go.etcd.io/bbolt
```

Note that upstream signals a retraction *twice*: in the top-level `withdrawn`
timestamp, and by prefixing the advisory summary with `WITHDRAWN: `. Only the
timestamp is a fact a consumer can route on; the prefix is prose that kanonarion
passes through. It carries no fix or reachability line, because neither applies to an
advisory that no longer stands — and reachability is not the lever here: a retracted
advisory is excluded on the strength of its retraction, not on nothing calling it.
`reachability` answers such a query with its own `withdrawn` state rather than
computing a call graph for it.

```
$ kanonarion vuln-scan --module github.com/gin-gonic/gin@v1.6.2
```

---

### `vuln-scan-list`

List walk scan runs. When called without arguments, lists all scan runs across all walks. Pass an optional `[walk-id]` to filter to a specific walk.

```
kanonarion vuln-scan-list [walk-id] [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--limit` | `20` | Maximum number of results (0 = unlimited) |
| `--offset` | `0` | Skip this many results before listing |

When the limit bites, the listing says so on both output paths and names the
invocation that lifts it, per [Truncated listings](conventions.md#truncated-listings).

Under `--json` the command answers with one object carrying `records` and the
paging state, not a bare array, and writes nothing to stderr — see [Listing
documents](conventions.md#listing-documents).

A zero result distinguishes "that walk has no scan run" from "nothing has been
scanned", per [Zero-result listings](conventions.md#zero-result-listings).

**Examples:**

```
$ kanonarion vuln-scan-list
01KQDBVW092ER1HNXZ60X27CME  walk=01KQDBVW092ER1HNXZ60X27CMD  status=Affected      2024-01-15T10:30:00Z
01KQDBVW092ER1HNXZ60X27CMF  walk=01KQDBVW092ER1HNXZ60X27CMA  status=Clean         2024-01-14T09:00:00Z

$ kanonarion vuln-scan-list 01KQDBVW092ER1HNXZ60X27CMD
01KQDBVW092ER1HNXZ60X27CME  walk=01KQDBVW092ER1HNXZ60X27CMD  status=Affected      2024-01-15T10:30:00Z
```

**Runs whose inputs no longer resolve.** A scan run names the walk it analysed,
and the two are separate rows: a walk can be removed while the run and its
per-module findings stay. Such a run is still listed - it is the only record
those scans happened - but the walk reference is stated as unresolvable rather
than printed as though it resolves:

```
$ kanonarion vuln-scan-list --limit 0
vscan-01KYBTWG8TW0KY1ME26KXZTH6X-1784956207339475210  walk=01KYBTWG8TW0KY1ME26KXZTH6X  status=Affected      2026-07-25T05:12:12Z  inputs unresolvable: walk absent from this store
```

The findings stand; what cannot be recovered is *what was scanned* - which
modules, at which versions, from which project root. Under `--json` the entry
gains an `inputs_unresolvable` field naming the missing walk; the field is absent
on a run whose walk resolves, so an existing consumer sees no change. The same
statement appears on `vuln-scan-show` (on the `Walk ID:` line),
`vuln-scan-history` (once, above the table) and `vuln-scan-diff` (on the `Walk:` line).

The check is a live lookup against the walks table on every read, so it
classifies any run stranded in future as well as the ones already in the store,
and it is one indexed read per listing.

A stranded run is never served by scan reuse: `vuln-scan` reuses a stored run
only when the walk it analysed is still readable, so a re-scan is performed
instead.

---

### `vuln-scan-show`

Show details of a specific walk scan run.

```
kanonarion vuln-scan-show <run-id> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--json` | `false` | Emit record as JSON |

**Example:**

```
$ kanonarion vuln-scan-show 01KQDBVW092ER1HNXZ60X27CME
ID:          01KQDBVW092ER1HNXZ60X27CME
Walk ID:     01KQDBVW092ER1HNXZ60X27CMD
Status:      Affected
Operator:    alice
Started:     2024-01-15T10:29:55Z
Completed:   2024-01-15T10:30:02Z
Snapshot:    vuln.go.dev@20240115000000
Advisories:  6027 in the snapshot scanned against
Modules:     3
build:
  linux/amd64 under go1.26.6
Reachability of 61 finding(s):
  reachable        28
  not reachable     0 — a search ran at a fidelity that can support a negative and found no route
  undecided        33 — a recorded negative no search stands behind; none of these is a clean negative
    inferred       31 — no search ran; the negative reads a source-fidelity analysis's silence
    unsearchable    2 — the advisory names no symbol for this module path, so no search was ever possible
...

Affected modules (2):
  golang.org/x/crypto@v0.31.0
    GO-2025-3487 [not reachable in call graph — inferred]
    GO-2025-0001 [reachable]
  ...
```

Each finding is listed on its own line under its module, with the same
reachability label `vuln-scan` prints for it. A withdrawn advisory carries its
retraction date instead of a label.

#### The build the run's answers are about

`build:` names the platform and Go toolchain the walk this run scanned was
resolved under — the toolchain that pins the `stdlib` node the run reported on.
A walk that recorded none says so and never reports the reader's own. Where the
project the walk was taken from is still present and `go env GOVERSION` there no
longer resolves the recorded toolchain, a second line names both versions.
`--json` carries the same fact as a `build` object of `goos`, `goarch` and
`go_version`; a TinyGo walk adds `goarm`, `tinygo_target`, `tinygo_version` and
`tinygo_tags`, which are absent on every other walk.

**Why this matters:** the findings you are reading include the standard
library's, and which standard library that is comes from the toolchain named
here. Scan under one toolchain and ship under another and the stdlib findings
belong to a build you do not release — clean here, not necessarily clean in
production. The second line exists so that mismatch is visible rather than
inferred.

#### The reachability split

`Reachability of N finding(s)` is the run's findings in the three buckets a
release decision turns on. It covers the findings in the affected modules;
withdrawn advisories are excluded wherever they sit, matching the
"not counted as findings" heading below.

| Bucket | Meaning |
|---|---|
| `reachable` | A route exists. The route itself is in `--json` and in `vuln-show`. |
| `not reachable` | A negative on the `confirmed` rung, and nothing else. This is the only clean negative. |
| `undecided` | Every remaining negative, broken down by the rung it earned. |

The undecided breakdown lists each rung the run holds, with what that rung means
— see [soundness](reachability.md). `disputed` always gets its own line: it is a
*contradicted* negative, where a search found the path the record denies, and it
is never tallied beside `inferred`.

The split is not derivable from `is_reachable` alone. A negative may be recorded
with no search behind it, and counting negatives would report those as clean.
A run with no findings prints no block at all. A complete scan whose findings are
all undecided is not a pass: coverage and reachability are separate axes.

Deriving the split costs the text path nothing — every field it reads is already
on the findings — and it does not trigger the route-root classification the text
path deliberately skips. Per-finding routes and roots stay in `--json` and in
`vuln-show`.

When the walk this run analysed is no longer in the store, the reference says so
on the line it is rendered on, and `--json` gains an `inputs_unresolvable` field:

```
Walk ID:     01KQDBVW092ER1HNXZ60X27CMD (inputs unresolvable: walk absent from this store)
```

#### A run this build cannot read in full

A scan run stores the identities of the records it was built from, so a run
recorded under an older scan pipeline names records this build does not serve.
Those modules are listed under their own heading, with what the store still
holds behind each, and a notice under the report names both generations:

```
Modules:     283
Superseded scan records (279): the store holds these modules at pipeline v26 and this build reads pipeline v27, so none of them is served
  cel.dev/expr@v0.25.1 (1 record(s), 0 finding(s) at pipeline v26)
  ...

notice: 279 of 283 module(s) this run names are recorded at pipeline v26, holding 366
        record(s) and 57 finding(s) this build does not serve: it reads pipeline v27 and
        the store holds them at pipeline v26. A superseded record is not served, so this
        answer is empty for want of a scan at this generation — they have been
        vuln-scanned, and this is a stale cache, not a coverage gap. Re-scanning does
        not repair this run: a run names the records it was built from, so a new scan
        writes new records beside these and leaves this run reading as it does.
        Scan the walk again for a current answer:
          kanonarion vuln-scan 01KZ6TG0NS1B8TYTV5YXCC6T3W --reachability
```

Re-scanning the walk does not change how this run renders. It produces a **new**
run, at the current generation; the old one keeps naming the records it named.

The exit code is `4` whenever any module the run counted produced no record this
build serves — including the plain coverage gap below, whose modules the store
does not hold at the run's generation either:

```
No scan record (1): the run reports a status for these modules but no record backs it
```

The report is printed in full before the refusal; the header, the module count,
the `Withdrawn advisories` section and every other section are unaffected.

Every module line is the record the run itself named, looked up by the content
hash the run pinned. A later scan of the same module — under a newer pipeline,
against a newer snapshot, or rooted at another project — is a different record
and is never shown in this run's body, so a run recorded under an older pipeline
reports all of its modules as superseded and exits `4` even where the coordinate
has since been scanned again.

`--json` carries the same facts as fields:

| Field | Meaning |
|---|---|
| `pipeline_version` | the generation the run was recorded under |
| `reads_pipeline_version` | the generation this build serves |
| `superseded` | whether the two differ; emitted on every run, `false` included |
| `superseded_records` | per module: `coordinate`, `pipeline_version`, and the `records` and `findings` the store holds there. Absent when there are none |
| `missing_records` | modules the store holds at no generation at all |

A module is in `superseded_records` or in `missing_records`, never both: the
first is held and declined, the second is not there.

The text form lists finding ids per module and publishes no reachability
answer. `--json` does: each finding carries the derived `reachability_state`,
the stored `reachable` bit beside it, the derived `soundness` and
`soundness_reason` that say how thorough the search behind a negative was, and
`route_root` — null where the finding records no route — saying where the route
begins and how far below an entry point that is.
See
[reachability](reachability.md#a-negative-states-how-sound-the-search-behind-it-was)
for the rungs.

A run id that is not there exits `4` and the message says how many runs were
searched, so a mistyped id over a stocked store cannot be read as an unscanned
one. The corpus is every run in the store: a run id is not keyed on a walk, so
the walk you were looking at is not what excluded it.

```
no scan run matched run id "vscan-NOPE" — the value is compared for exact equality against the run id of
all 15 scan run(s) in the store (e.g. vscan-01KQDBVW092ER1HNXZ60X27CMD-1786116020645803117); to list every scan
run: kanonarion vuln-scan-list --limit 0
```

---

### `vuln-show`

Show the vulnerability record for a specific module.

```
kanonarion vuln-show <module>@<version> [flags]
```

A stored record answers "what did this advisory do in **this** build", so the
answer depends on which build you mean:

- `--walk-id <id>` answers in the frame of that walk's scans, restricted to the
  records that walk covered. A `notice:` line names the walk and its frame. The
  walk's build frame is also the frame the call graphs behind the answer (the
  route root, the negative search, the call sites) are read in.
- `--gomod <path>` does the same for the newest succeeded **code-scope** project
  walk of that `go.mod`, resolved for **this platform**. The path is required and
  may be written either way round (`--gomod ./go.mod` or `--gomod=./go.mod`).
  Mutually exclusive with `--walk-id`.

  `vuln-show` has no scope flag, so the code scope is the question it can ask:
  the modules the project's own code builds against. A module that is only in the
  tooling closure is **not** answered from a `--tool` walk that happens to be in
  the store — the read refuses and names the walk that would answer it:

  ```
  error: execute root command: no succeeded code project walk for example.com/myapp on linux/amd64, though the store holds 2 succeeded walk(s) of it (complete on linux/amd64, tool on linux/amd64); a walk of another scope or platform is a different build, so it does not answer here — run: kanonarion walk --gomod ./go.mod
  ```

  Where the project has no walk at all the refusal says that instead, so the two
  are not confused. The toolchain is **not** part of this selection: two walks
  under two toolchains link different standard libraries, and among the walks of
  one scope and platform recency still decides which answers. The notice names
  the toolchain it landed on whenever the candidates disagreed.
- With neither, the record that answers a **consumer's** question about the
  module is returned: one produced by an analysis rooted at a project that
  consumes it, if the store holds one.

If the store holds the coordinate in more than one consumer's build — two
projects scanned into one store — the unanchored form **refuses** (exit 20),
names every frame it found, and names the flags that select one. It does not
serve the newest: the newest scan of a shared dependency belongs to whichever
project was scanned last.

```
$ kanonarion vuln-show github.com/pkg/errors@v0.9.1
error: execute root command: the store holds github.com/pkg/errors@v0.9.1 in 6 consumer frames, and this question names none:
  target-rooted:code.eitanity.com/kanonarion@local
  target-rooted:github.com/AustralianCyberSecurityCentre/azul-bedrock/v13@local
  target-rooted:github.com/cortezaproject/corteza/server@local
  target-rooted:github.com/grafana/loki/v3@local
  target-rooted:github.com/guacsec/guac@local
  target-rooted:ragflow@local
name the build you mean: kanonarion vuln-show github.com/pkg/errors@v0.9.1 --walk-id <walk of that build>, or kanonarion vuln-show github.com/pkg/errors@v0.9.1 --gomod <path/to/go.mod>
kanonarion vuln-show github.com/pkg/errors@v0.9.1 --history lists every stored record and the frame it was measured in
```

A pinned walk that covered the module but holds no record in its own frame is
refused too (exit 4), naming the frames its records were measured in. It never
answers from a neighbouring frame, and the walk named in the answer is always
the walk you pinned.

A coordinate the store holds **only at a superseded pipeline version** is
refused with its own message (exit 4), naming each generation held and how many
records and findings sit in it:

```
$ kanonarion vuln-show golang.org/x/crypto@v0.31.0
error: execute root command: no vulnerability record for golang.org/x/crypto@v0.31.0 that this build serves: it reads pipeline v27 and the store holds this coordinate at pipeline v26 (16 record(s), 252 finding(s)). A superseded record is not served, so this answer is empty for want of a scan at this generation — the module has been vuln-scanned, and this is a stale cache, not a coverage gap. Re-scan it — the walk that measured it most recently, of the 3 that hold it:
  kanonarion vuln-scan 01M0VG1267S1XDJGDFZTVRPM84 --reachability
```

The command named is the one that resolves for the records held. `vuln-scan
--module` looks up a walk **rooted at** the coordinate, which a module measured
as somebody else's dependency has none of, so the remedy names that walk by id
instead — and says how many other walks hold the coordinate, when more than one
does. Where a walk **is** rooted at the coordinate the remedy keeps the
`--module` form:

```
  kanonarion vuln-scan --module github.com/spf13/cobra@v1.8.1 --reachability
```

Where no walk is rooted at the coordinate and its records name none either, the
refusal names no command at all rather than one that cannot resolve.

This is a different statement from `no vulnerability record for <coord> — run:
kanonarion vuln-scan …`, which means the store holds the coordinate at
no pipeline version at all. A pipeline bump darkens every record written before
it until a re-scan, so after one the first message is the ordinary answer and
the second is the exception.

`--history` does not refuse here. It reads across generations by design and
lists the darkened records, marking each `[superseded]` and stating under the
listing how many of the rows a current scan would not produce. The point-in-time
reads and the history listing ask different questions: one is *what holds now*,
which a superseded record may not answer, and the other is *what has ever been
recorded*, which the bump does not change.

That selection is not "newest wins", and the difference is load-bearing. An
isolated scan builds the module as its own main module, so it records call-graph
completeness `BUILT_WITH_BODIES`; an analysis rooted at a consuming project
searched a call graph kanonarion did not build, so it records none. Ranking the
two against each other on completeness let an older isolated *not reachable*
outrank a newer consumer-rooted record carrying the route to the vulnerable
symbol — so `vuln-show` and `reachability` printed opposite headlines from one
store. The frame is picked first; the ladder decides only within it.

The isolated answer is not discarded. When the store holds one, it is printed
below the record, labelled, under `Isolated frame` — the two frames disagreeing
is itself information:

```
  Isolated frame (a different question — the module built alone, not the build that consumes it), scanned 2026-07-31T17:49:28Z:
    GO-2025-3553: not_reachable [confidence: High, soundness: inferred, by: govulncheck]
```

#### The reachability answer is a word, not a boolean

Every finding carries `reachability_state` — in the text form on its own
`reachability:` line, and in `--json` beside `reachable`. It is **always
present**, whatever the value, and takes one of seven words:

| State | What it says |
|---|---|
| `reachable` | The analysis found a path from an entry point of this build to the vulnerable symbol. The route is in `--json`. |
| `not_reachable` | The analysis reported no path. `soundness` says how thorough that search was. |
| `package_level_only` | The advisory matches this coordinate but names **no symbol** in it, so symbol-level reachability was never determinable. Neither reachable nor not reachable: nothing showed the vulnerable code running, and no re-scan can change that. |
| `withdrawn` | The advisory was retracted upstream. Answered ahead of reachability, because there is nothing here to reach. |
| `not_determined` | An analysis ran and declined to decide; it recorded its answer at `Unknown` confidence. |
| `not_computed` | Reachability was requested and could not be produced. `reachability_note` carries the cause. |
| `not_analysed` | No reachability analysis was asked for this finding. |

`reachable.is_reachable` beside it is the **stored bit**, and it is not the
answer. The bit has two positions and the question has more: a
`package_level_only` finding may carry the bit reading either way, because a
project-rooted analysis reports a symbolic trace for the advisory as a whole
while the entry matching *this* module path names no symbols. Read
`reachability_state`; the bit stays on the wire because it is the field the
record seals.

The state is derived at read time from what the record already carries, on the
same terms as `soundness` — nothing is stored, no record's content hash changes,
and every record already in the store answers with it. The same key and the same
words appear on `vuln-show --json`, `vuln-show --history`, `vuln-by-id --json`,
`vuln-scan-show --json`, `vuln-scan-diff --json` and `context`, and
`reachability --json` publishes them under that same key.

Every negative carries the rung behind it on both surfaces. In text it is
appended to the finding's label — `[not reachable — inferred]`. In `--json` each
finding carries `soundness` and `soundness_reason` beside `reachable`; the same
two keys appear on `--history`, on `vuln-by-id --json` and on
`vuln-scan-show --json`, so an answer can be compared across surfaces. Both are
derived at read time from the analyser the stored answer names and that
analyser's own fidelity — nothing is stored, and no record's content hash
changes.

A routed finding also carries `route_root` in `--json`, beside `soundness`: the
same object, with the same field names, that
[`reachability --json`](reachability.md#root-classification) publishes — `kind`,
`reason`, `node_id`, `remedy`, `closure_rooted` where it applies, and the
`entry_point_ancestry` block that says how far below the nearest entry point the
route begins, how weak the weakest edge on that path is, and whether a hop was a
registration rather than a call. The text form has printed all of it under
`root:` since the classification existed; `--json` states it under one key so a
consumer need not parse prose.

Each hop of a stored route also carries a `dispatch` block saying how control
reached it — a direct call, an interface dispatch naming the interface crossed
and the module supplying the implementation, a reflection edge, or a stated
refusal with the reason the call graph could not corroborate it. See
[`reachability`](reachability.md#how-control-reached-each-hop) for the full
vocabulary. Unlike `route_root` it is computed at SCAN time and sealed with the
record, because a route is inside the content hash: **routes already in the store
stay unannotated until their finding is re-scanned** with `vuln-scan --force`. A
hop that says nothing is never a direct call.

`route_root` is **null**, never absent, on a finding that records no route:
there is no root to classify, and an advisory that names no symbols for the
module path explains that absence already. The key missing entirely is a
different statement — that the producer does not derive the root at all — and it
is what `vuln-scan-diff --json` emits, because a diff delta carries a coordinate
and no analysis frame, and the frame is what decides whether a route is
closure-rooted. The classification is derived at read time from the call-graph
ledger, so it improves as the graph does and no re-scan is owed for it.

`Analysis frame:` on the record itself always names the frame the served answer
was reached in. The same selection backs the `vulnerabilities` section of
`context` and `inspect`, which report it as `frame`.

`Toolchain:` names the Go toolchain that compiled the module for the scan, as
`go env GOVERSION` of the process govulncheck was driven in. Which files build
constraints selected, which stdlib was linked and which symbols the analysis
could reach are all the toolchain's, so what a record states is stated about
that build. Records written before it was recorded read
`Toolchain: not recorded`. Two records for one coordinate naming different
toolchains are reported as a conflict only when they were scanned against the
**same advisory-database snapshot** and reached **different answers**. A
snapshot is the same when its source and version match and, where both records
carry the database's content hash, the hashes match too. When it was retrieved
does not matter: two downloads of one database version are one snapshot. The
snapshot compared is the one of the record that would be served. Records on
other snapshots never conflict: they were checked against different advisory
sets, so a difference between them is not the toolchain's. Within the snapshot,
each toolchain is represented by the record it would serve, so the result does
not depend on the order records are read. Two toolchains that reached the same
status, the same findings and the same reachability produced the same answer and
compose. A record naming no toolchain never conflicts with one that does, and
neither does a scan that failed or could not analyse the module and reported no
advisory: it makes no claim about the module. One that did report an advisory
still takes part. The
refusal names the build to answer for instead: `--walk-id` with the walk of the
newest disagreeing record, and `--gomod ./go.mod` run from the project. A
re-scan does not clear it, because the record it writes is added beside the
other toolchain's, which stays. The refusal is for unpinned reads only. A scan
after a Go upgrade completes, and a read pinned with `--walk-id` or `--gomod`
reads only the records that walk's scans wrote, so it answers.
`vuln-by-id` lists, for such a coordinate, the answer of the newest
toolchain. Under `--json` the field is `toolchain`,
emitted on every record, empty when not recorded.

Use `--history` to list every stored scan record across all walks, snapshots
and pipeline generations, ordered newest first. This is the primary way to
determine whether a finding was present in an earlier scan or absent because
the vulnerability database snapshot predated it.

Each row names the generation that wrote it. A row from a pipeline version this
build no longer serves is marked `[superseded]`, and a notice under the listing
counts them: those rows are history, not the answer a scan would give today. In
`--json` the same state is the `superseded` boolean on each record, beside the
`pipeline_version` it was written under. The same field appears on
`vuln-by-id --json`, the other read that spans generations.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--walk-id` | _(none)_ | Answer in the frame of this walk's scans |
| `--gomod <path>` | _(none)_ | Answer in the frame of the latest **code-scope** project walk for this go.mod on this platform. Takes a path, e.g. `--gomod ./go.mod`. Refuses, naming the scopes the store does hold, rather than answering from a walk of another scope or platform. The notice names the walk's scope and frame, and states that the go.mod was not re-resolved for the read, so an edit made since that walk is not reflected |
| `--target <GOOS/GOARCH>` | _(this host's platform)_ | Select the walk taken for this build target, e.g. `--target windows/amd64`. Applies to the `--gomod` route; refused by name on `--walk-id`, which names a walk that already recorded its platform. A refusal raised under a declared target prints a remedy carrying it. See [Declaring the build target](walk.md#declaring-the-build-target---target) |
| `--goos` / `--goarch` | _(this host's)_ | The two halves of `--target`, for a caller holding them separately. Both are required, and neither combines with `--target` |
| `--tinygo <target>` | _(none)_ | Select the walk taken with `--tinygo <target>`, e.g. `--tinygo pico`; the `tinygo` command on `PATH` defines the target. Mutually exclusive with `--target`, `--goos` and `--goarch`. See [Declaring a TinyGo target](walk.md#declaring-a-tinygo-target---tinygo) |
| `--history` | `false` | List all scan records across walks, snapshots and pipeline generations, marking superseded rows |
| `--json` | `false` | Emit record as JSON |

Each finding answers the two questions a finding exists to answer - *will a
version bump fix it?* and *which symbol is at risk?* - directly in the output:

| Line | Meaning |
|---|---|
| `WITHDRAWN:` | The advisory was retracted upstream on the date given, and is **not a finding against this module**. Printed ahead of the range and the fix, because it changes what the rest of the entry means |
| `affected:` | The version range the advisory applies to (e.g. `>= v1.7.3`) |
| `fix:` | `fixed in <version>` when a patch exists, or **`no fix available`** when none does - the no-fix state is rendered explicitly, never left blank. An advisory backported across several release branches states one fix per branch; the version named is the fix for the branch the module's own version is on, not the newest of them, so a module on a supported older branch is not pointed at a release candidate |
| `symbols:` | The at-risk symbols named by the advisory, surfaced even for metadata-only (Unscannable) modules govulncheck could not analyse |
| `fix refs:` | The advisory's own `FIX` links - the commit or CL that remediates the vulnerability. Printed only when the advisory publishes one |

**When the record was validated**

Two stamps, answering two questions:

| Line | Meaning |
|---|---|
| `First validated:` | When this coordinate was first validated **against this advisory snapshot, at this pipeline version**. `--json` carries it as `first_scanned_at` |
| `Last validated:` | The run that most recently re-established the same finding. `--json` carries it as `scanned_at` |

`first_scanned_at` is anchored per (module, version, pipeline version, snapshot),
so **a new advisory snapshot starts a new anchor** and the stamp legitimately
moves forward even when nothing about the module changed and the pipeline version
did not move. It is not "when did we first become aware", and reading it that way
gives an answer later than the truth.

The question it does not answer is answered by the assurance ledger, which spans
snapshots and generations:

```
$ kanonarion store ledger --event-type vuln_finding_observed --module github.com/golang-jwt/jwt@v3.2.2+incompatible
2026-08-14T01:16:55.907225128Z  vuln_finding_observed  module=github.com/golang-jwt/jwt overall_status=Affected version=v3.2.2+incompatible vuln_id=GO-2025-3553
```

The text output prints that command under `First validated:`, and `--json` carries
the same statement on `first_scanned_at_anchor` beside the stamp. The key
`first_scanned_at` itself does not change: the value under it is correct for the
question it answers, and renaming it would break consumers to fix a wording
problem.

**Advisory references**

A finding carries every reference the advisory publishes, as a `{type, url}`
pair: `ADVISORY`, `WEB`, `FIX`, `REPORT`, `ARTICLE` and any other type the
upstream document uses. The type is kept because it is what separates a `FIX`
commit - remediation you can apply - from a page that merely discusses the
vulnerability.

The text output prints only the `FIX` links, on the `fix refs:` line. `--json`
emits the whole list under `references` on each finding.

An **empty** `references` list means no advisory was read for that finding, not
that the advisory publishes none. Two circumstances produce it:

- the advisory fetch failed and the finding degraded to its bare ID and fixed
  version (the run logs `advisory enrichment failed`);
- the scan stream carried findings for an advisory whose own advisory message
  never arrived.

Records written before references were recorded also carry none; they answer at
an older pipeline version and are replaced by a re-scan.

**Examples:**

```
$ kanonarion vuln-show github.com/gorilla/csrf@v1.7.3
github.com/gorilla/csrf@v1.7.3 - Affected
  Walk:            01KWA68CG1PT0R1PTT1X75HFAW
  First validated: 2026-06-29T17:19:15Z  (against this snapshot at pipeline v27, not first awareness)
                   first observation: kanonarion store ledger --event-type vuln_finding_observed --module github.com/gorilla/csrf@v1.7.3
  Last validated:  2026-06-29T17:19:15Z
  Snapshot:        vuln.go.dev@2026-06-16T23:55:18Z
  Advisories:      6027 in the snapshot scanned against
  GO-2025-3884 (CVE-2025-47909): Improper validation of TrustedOrigins allows CSRF attacks in github.com/gorilla/csrf
      affected: >= v1.7.3
      fix:      no fix available
      symbols:  TrustedOrigins

$ kanonarion vuln-show github.com/gin-gonic/gin@v1.6.2
github.com/gin-gonic/gin@v1.6.2 - Affected
  Walk:     01KQDBVW092ER1HNXZ60X27CMD
  Scanned:  2024-01-15T10:30:00Z
  Snapshot: vuln.go.dev@20240115000000
  GO-2020-0001 (CVE-2020-28483): HTTP request smuggling
      affected: < v1.7.7
      fix:      fixed in v1.7.7

$ kanonarion vuln-show go.etcd.io/bbolt@v1.4.3
go.etcd.io/bbolt@v1.4.3 — Withdrawn
  Walk:            01KYKDXSM74WQ9FBSN7WX0S97P
  First validated: 2026-07-28T06:06:20Z  (against this snapshot at pipeline v27, not first awareness)
                   first observation: kanonarion store ledger --event-type vuln_finding_observed --module go.etcd.io/bbolt@v1.4.3
  Last validated:  2026-07-28T06:06:20Z
  Snapshot:        vuln.go.dev@2026-07-27T16:28:49Z
  Advisories:      6027 in the snapshot scanned against
  GO-2026-4923 (CVE-2026-33817, GHSA-6jwv-w5xf-7j27): WITHDRAWN: out-of-range-index in go.etcd.io/bbolt
      WITHDRAWN: advisory retracted upstream 2026-04-08T13:33:56Z — not a finding against this module
      fix:      no fix available
      reachability: withdrawn — the advisory was retracted upstream, so there is nothing here to reach

$ kanonarion vuln-show www.velocidex.com/golang/velociraptor@v0.76.6
www.velocidex.com/golang/velociraptor@v0.76.6 - Unscannable (generated-assets-missing)
  Walk:     01KV3N2T20MWT7MPJPW4YAQM2F
  Scanned:  2026-06-16T08:51:03Z
  Snapshot: vuln.go.dev@2026-06-02T21:39:47Z
  Reason:   source analysis unavailable: missing generated or embedded assets (module requires a code-generation step not present in the module zip); results are metadata-only; govulncheck established no reachability

$ kanonarion vuln-show github.com/gin-gonic/gin@v1.6.2 --history
github.com/gin-gonic/gin@v1.6.2 - 3 scan record(s)

  2024-03-01T08:00:00Z  walk=01KQDBVW092ER1HNXZ60X27CMD  snap=20240301000000  frame=target-rooted  pipeline=v27                 Affected  GO-2020-0001  GO-2024-0042
  2024-02-01T08:00:00Z  walk=01KQABC123...               snap=20240201000000  frame=target-rooted  pipeline=v24 [superseded]    Affected  GO-2020-0001
  2024-01-01T08:00:00Z  walk=01KQXYZ789...               snap=20240101000000  frame=target-rooted  pipeline=v24 [superseded]    Clean     no findings

notice: 2 of 3 record(s) were produced by superseded scan logic (this build reads pipeline v27).
        They are the history this coordinate has, and they are not what a current scan would
        answer — the point-in-time reads serve none of them.
        Re-scan to add a current record — the walk that measured it most recently, of the 3 that
        hold it:
          kanonarion vuln-scan 01KQDBVW092ER1HNXZ60X27CMD --reachability
```

The last row above shows the module was clean on 2024-01-01 because
`GO-2020-0001` was not yet in the `20240101000000` snapshot - not because
the module was unaffected.

When `OverallStatus` is `Unscannable`, the JSON record includes an `unscan_reason`
field with a machine-readable cause code alongside the human-readable `unscannable_reason`:

| `unscan_reason` | Cause |
|---|---|
| `generated-assets-missing` | Module zip is missing source files produced by a code-generation step |
| `go-work-monorepo` | Module references sibling modules via `go.work` not present in the zip |
| `workspace-mode` | The Go toolchain entered workspace mode during an isolated scan (a `go.work` shipped in the module zip or inherited from the environment); the scanner sets `GOWORK=off`, so this indicates a misconfigured scan environment rather than a module that fails to build |
| `relative-replace-directive` | Module uses a `replace` directive pointing to a sibling directory |
| `windows-only` | Module only builds on Windows |
| `c-headers-missing` | Module requires C system headers not available on the scanning host |
| `missing-go-sum` | `go.sum` entry absent; module cannot be resolved without network access |
| `version-not-in-toolchain` | Scanned in isolation the module re-selects a dependency version the project's build list never resolved; the scan is pinned to the verified store (`GOPROXY=off`), so that out-of-toolchain version is deliberately absent rather than fetched from the network |
| `incomplete-scan-cache` | An offline resolution failed on a version the walk graph itself records (a node, or a superseded requirement on one of its edges). Unlike `version-not-in-toolchain` this is a fault: the version was one kanonarion undertook to supply to the hermetic cache. `error_detail` names the version |
| `package-declarations-missing` | A package's declarations are absent because every file that would declare them is excluded by build constraints — most often a host Go toolchain newer than the range the module supports. Nothing is missing from the zip, so there is no code-generation step to run |
| `build-incompatible` | Build fails for an unrecognised reason |
| `oom-killed` | `govulncheck` was killed by the OS (likely OOM); retryable on a host with more memory |
| `no-go-mod` | Fetched module zip does not contain a `go.mod` file and none could be synthesised — a property of the published artefact |
| `project-no-go-mod` | The project directory supplied for a project-rooted scan contains no `go.mod`, so there is no main module to root the analysis at — an operator-side input fault, not a property of any artefact |
| `project-dir-unavailable` | The project directory supplied for a project-rooted scan could not be stat'ed (missing or unreadable) — an operator-side input fault; the scan never got far enough to check for a `go.mod` |
| `project-build-diverged` | The project directory the walk was taken from is still readable but requires different versions of modules the walk resolved, so no analysis of it was attributed to this walk. Advisories were matched by coordinate against the versions the walk pinned; reachability was not established. `unscannable_reason` names the directory and each disagreement as `path walked -> required` |
| `local-replace` | Node is a local filesystem replacement recorded at the published coordinate by a walk taken before local replacements were read from disk, so there is no source to scan; `unscannable_reason` retains the local path. A replacement at `<path>@local` is scanned through the project build like the root |

On the **coordinate-keyed path** (`--module`, and a positional walk-id whose walk
is not a project walk or whose recorded directory is gone) each module is
scanned in isolation as its own main module. (A project scan -
`--gomod`/`--tool`/`--project`, `audit`, `inspect --gomod`, and a positional
walk-id naming a project walk whose directory is still there - does not: it is
project-rooted, so none of the isolation, out-of-toolchain, or dropped-replace
behaviour in this section applies to it.) Before invoking
`govulncheck`, kanonarion drops any **filesystem (local-path) replace
directives** from the extracted `go.mod` - a published multi-module member such
as `go.opentelemetry.io/otel/trace` ships development-time replaces (for example
`replace go.opentelemetry.io/otel => ../`) that point outside the module zip.
The Go toolchain ignores a dependency's replaces, so dropping them reproduces a
consumer's view and lets the required sibling resolve from the module cache
instead of failing the build. Module-to-module (versioned) replaces are kept -
they name a resolvable coordinate.

Dropping the replace exposes a second problem for such members: their published
`go.sum` has no entry for the sibling, because a local `replace ... => ../`
needs no checksum. Running read-only, the toolchain would then error with
`missing-go-sum` on the now cache-resolved sibling. When a `GOMODCACHE` is
pre-populated, kanonarion therefore runs the toolchain with `-mod=mod` (compute
and write the absent `go.sum` entries into the disposable extract directory from
the cached zips), `GOSUMDB=off` (skip the checksum database, unreachable offline
and redundant once the fetch-verified cache is trusted), and **`GOPROXY=off`**.

Pinning `GOPROXY=off` is a fidelity choice, not just an optimisation. The cache
is the project's verified toolchain: the exact versions its build list resolved.
A network fallback would let a module scanned in isolation re-run minimal version
selection as its own main module and pull in a dependency version the project
never builds - analysing a graph that does not represent the toolchain. The
intermediate `go.mod` files minimal version selection reads for a pre-pruning
dependency are pre-populated into the cache (above), so an *in-toolchain* scan
resolves fully offline. A module whose isolated build requires an
out-of-toolchain version fails here deliberately, surfaced as an honest
`Unscannable` (`version-not-in-toolchain`) rather than papered over with a
network fetch of a version the project never selected.

The same environment pins the Go toolchain, so no scan child can download one.
When the module - or anything in its closure - asks for a newer Go than the
installed toolchain, the scan looks for one already unpacked on this machine,
first in `~/sdk` and then in the module cache, and runs its children under it.
Nothing is fetched: the toolchain has to be on disk already. The decision is
taken once per scan, so every child of it measures under the same Go, and the
record names the version that actually ran. With nothing new enough on disk the
scan refuses, and the reason on the record names kanonarion as the pinner, the
version required, and the command that installs it. The vendored surface keeps
its own regime and is unaffected.

At the default log level this reads as the expected metadata-only outcome, not
a failure. The govulncheck adapter records its non-zero exit and stderr at
`debug` and hands the error up; severity is then decided once, by reason, in the
layer that classifies it: an out-of-toolchain module logs at `info` (expected -
its isolated build simply needs a version outside the project toolchain), a
genuine build incompatibility that still falls back to metadata logs at `warn`,
and a hard scanner fault logs at `error`. Nothing is dumped as a warning per
out-of-toolchain module. Run with `--log-level debug` to see the raw
`govulncheck` stderr behind an `Unscannable` status.

### If you also run govulncheck

kanonarion runs `govulncheck` underneath and the reachability answers agree, but
the counts differ in two places: kanonarion reports withdrawn advisories that
govulncheck omits, and where an advisory names no symbol for a module path
govulncheck reports it called while kanonarion reports `package_level_only`.
Compare per (advisory, module) — one advisory can be called in one module and
package-level only in another.


### Which bytes were analysed

A module version has more than one copy on disk: the zip kanonarion fetched and
holds in its blob store, and — for a vendored project — the tree under `vendor/`
that the project actually compiles. They can differ, and detecting exactly that
divergence is what the tool is for, so every vulnerability record names the
surface its findings were reached from.

**Why this matters:** a clean answer over the fetched zip says nothing about a
`vendor/` tree that differs from it, and the vendored tree is what your build
compiles. Read the surface before you act on the answer — otherwise you are
trusting a measurement of bytes you do not ship.

| `analysis_surface` | Meaning |
|------|---------|
| `vendored` | The build was analysed from the project's `vendor/` tree under `-mod=vendor`. The bytes measured are the bytes the project compiles |
| `fetched` | The build was resolved from artefacts kanonarion fetched — the blob-store-populated module cache, or the host cache under `--from-modcache` |

A vendored project is detected automatically: `vendor/modules.txt` alongside the
target `go.mod` is the signal, and no flag is needed to opt in. The whole build
is then analysed in one pass from `vendor/`, which means no dependency is
resolved on its own — so a dependency shipping no `go.mod` (every dependency
published before Go modules) needs no synthesised one, and MVS is not re-run, so
no version can be out of the toolchain. Both of those coverage gaps are
artefacts of isolated resolution and cannot arise on this path.

`--no-vendor` forces the fetched surface for comparison. It is a real override
rather than an absence of preference: the Go toolchain defaults to `-mod=vendor`
whenever `vendor/modules.txt` is present, so the fetch path has to be requested
explicitly, and the run then records `fetched`. Running both surfaces over one
project is how a divergence between the vendored tree and the published
artefacts becomes visible.

A module reached through a `replace` directive is vendored under its **original**
module path, with the replacement named only on the `modules.txt` comment line
(`# original v1.2.1 => replacement v1.2.4`), while the walk's resolved build list
keys on the replacement coordinate. The coordinate is resolved through that
mapping before its presence in the tree is judged, so a replaced dependency is
analysed like any other.

A module in the walk's build list that `vendor/` holds no files for is recorded
`Unscannable` with reason `absent-from-vendor`, never quietly fetched and
scanned in its place. Substituting a fetched artefact for an absent vendored one
would report findings about bytes the project does not build, under a status a
reader would take for the build's — which is the divergence choosing the
vendored surface exists to close. The reason's prose distinguishes the two ways
a module can be absent: listed in `modules.txt` with no files under `vendor/`
(an incomplete vendor tree, the same inconsistency `kanonarion vendor` reports),
or not listed at all (`go mod vendor` pruned it as contributing no imported
package).

Records written before this field existed read as `fetched`: nothing consumed a
vendored tree then, so that is what those bytes mean.

`kanonarion vuln-scan <walk-id>` reaches the vendored surface too. A project walk
records the directory it was taken from, and a scan by walk id - which is given
no directory of its own - reads it back, so the same walk does not answer one way
under `--gomod` and another way under its id. A directory the caller supplies
always wins over the recorded one.

Whether that directory holds `vendor/modules.txt` decides which **source** the
run reads, not whether the project's build is the frame. A project walk with no
vendor tree is still scanned rooted at its own build, on the fetched surface,
and every record says `fetched`. `--no-vendor` likewise selects a surface and
not a frame: the vendored closure is never read, the toolchain is forced onto
`-mod=mod`, and the run is still one pass over the project's build.

The recorded directory is provenance, never an oracle. If it no longer exists or
cannot be stat'ed, the scan does not fail and does not substitute another tree:
it falls back to scanning each module in isolation, on the fetched surface, and
the run log names the directory and the stat error. A moved or deleted checkout
must not make a stored walk unscannable - but the fallback measures less, so
such a run reports `Partial` coverage.

---

### How an `Unscannable` module is displayed

Every reason code has an explicit display treatment; none falls through to a
bare `Unscannable`. The per-module progress line carries a label naming the
cause, and the end-of-run summary prints one section per reason with its count
and its coordinates, so a reason's population is readable without scrolling the
progress stream. `vuln-scan-show` prints the same categories as one line each.

Two families of label appear, and the difference is what the run actually
learned about the module:

- **`Metadata-only (…)`** - the isolated scan could not analyse the source, but
  the module's advisory set was still matched by coordinate. The finding is
  real; govulncheck established no reachability. Under `--reachability` the
  call graph may still answer, and the finding says so.
- **`Not scanned (…)`** - no advisory match was performed at all. A local
  filesystem replace has no fetched source, and a project-rooted scan that could
  not start never reached any module. The two project-directory reasons are a
  *single* fault stamped onto every coordinate in the walk, so their headings say
  so rather than reading as N independent module problems.

Only `version-not-in-toolchain` carries a next-step direction (`kanonarion
reachability --local`), because it is the only reason where the module is
analysable and an operator action changes the outcome. A toolchain or host
limitation gets no direction: none would help. This is why sections are printed
per reason rather than merged.

A reason with no entry in the display table is a test failure
(`TestUnscanDisplays_CoversEveryReason`), not a silent bare status; the runtime
fallback still names the unmapped reason rather than hiding it.

`Unscannable` records with findings indicate that OSV coordinate matching found
advisories even though source-level analysis was not possible. Such findings are
still enriched from the advisory record - `summary`, `affected_range`,
`fixed_in` and `affected_symbols` are all populated - so remediation can be
assessed without leaving the tool. Only `reachable` is absent: reachability
requires the call-graph that source analysis would have produced. An empty
`fixed_in` on an enriched finding is the actionable "no fix exists yet" state,
not missing data.

An analysed record shows the same advisory fields. Where source analysis and
coordinate matching both report one advisory, the finding carries the
`affected_symbols` the analysis saw and its `reachable` answer, plus the
advisory's `affected_range` and `references` — one shape, whichever route
reached it. Records scanned by an earlier build may show `affected_range` empty
on an analysed finding; `fixed_in` on those records still states the remedy, and
a re-scan fills the range.

Coordinate matching on this path evaluates the advisory's **full multi-range
affected set**, not the single collapsed fixed version from the database's
`index/modules.json`. That coarse index lists one (highest) fixed version per
advisory; for an advisory backported across several release branches it names
only the newest branch's fix. Matching against it alone over-reports a version
that was patched on an *older* branch below that highest fix. kanonarion instead
reads each candidate advisory's own `affected[].ranges` `introduced`/`fixed`
event list and flags a coordinate only when its version falls inside a genuine
affected interval. For example the stdlib advisory whose affected set is
`[0, 1.25.12)`, `[1.26.0-0, 1.26.5)`, `[1.27.0-0, 1.27.0-rc.2)` collapses in the
index to `fixed 1.27.0-rc.2`; `go1.26.5` is **not** flagged (the 1.26 branch is
fixed at 1.26.5), matching the full-range answer `govulncheck` produces on the
project-rooted path. The coarse index is still used as a cheap pre-filter - it
only ever over-includes, never wrongly excludes - and when a candidate
advisory's record cannot be fetched the finding falls back to the conservative
index answer rather than being dropped.

---

### A stored record this build cannot verify

A record is sealed by the build that wrote it. A build with a different
canonical shape — an earlier one or a later one — cannot always reproduce that
seal. The bytes are intact and hash to the seal they carry, but this binary
cannot rebuild them. Such a generation is **set aside**: it is left out of the
answer and named by its `content_hash`. Nothing about it is wrong; read it with
the build that wrote it, or upgrade.

A record whose bytes do **not** hash to their own seal has been altered. Every
command that meets one refuses at exit `10`, as before.

A record or scan run whose seal verifies but which is filed under another coordinate, run id or walk id, or under a column value its seal does not state, is refused at exit `10` too, naming the table; a listing such as `vuln-by-id` names it as `unreadable`, and a re-scan refuses rather than append beside it.

#### Commands that answer for one coordinate

`vuln-show`, `reachability --vuln` and `context` answer from the generations this
build can reproduce, and state the ones set aside:

```
$ kanonarion vuln-show example.com/bravo@v2.0.0
set aside vulnerability record example.com/bravo@v2.0.0 (pipeline v27, vuln-db v2026-01-01) content_hash sha256:a2546bf0…: written in a canonical shape this build cannot reproduce; its bytes hash to their own seal, so nothing was altered — read it with the build that wrote it, or upgrade
...the record...
```

The statement goes to stderr on the text path. Under `--json` it is in the
document instead, as `set_aside`; the key is absent when nothing was set aside:

```json
"set_aside": [
  {
    "kind": "vulnerability record",
    "coordinate": "example.com/bravo@v2.0.0",
    "pipeline_version": "v27",
    "database_snapshot": { "source": "govulndb", "version": "v2026-01-01" },
    "content_hash": "sha256:a2546bf0…",
    "reason": "written in a canonical shape this build cannot reproduce; its bytes hash to their own seal, so nothing was altered — read it with the build that wrote it, or upgrade"
  }
]
```

Every `set_aside` entry, in every command's document, states `kind`, so a
document that reads several stores tells its entries apart: `vulnerability
record`, `call graph record`, `licence record`, `example record`, `walk record`,
`extraction run`, `walk scan run` or `stdlib custody measurement`. A record
filed under a module states `coordinate`; the last four state `id` instead.

When **every** generation this build reads for the coordinate was set aside,
there is no record this build can serve. The command exits `4`, names the
generations, and names the re-scan that writes one this build can read.

`context` reports that case as `status: set_aside`, with the statement in `error`.
`audit` reports it as `(set aside)` in the vuln column. A record served beside a
set-aside generation carries the statement in `set_aside` (`context`) or in
`vuln_reason` (`audit`).

#### Scans

`vuln-scan`, `vuln-scan-rescan` and the scan inside `audit` write their records as usual
when a group holds a set-aside generation, and state it on stderr, once per
generation. A served stored run states the generations its report was built
without the same way. A module whose own pinned record was set aside is left out
of that report.

#### Surveys

The surveys list every record they can verify and **name the ones they cannot, in
place**, exiting `0`:

```
$ kanonarion vuln-by-id GO-2026-9001
example.com/charlie@v3.0.0            Affected  vuln-db=v2026-01-01  scanned=2026-02-01T02:00:00Z  pipeline=v27
example.com/alpha@v1.0.0              Affected  vuln-db=v2026-01-01  scanned=2026-02-01T00:00:00Z  pipeline=v27
example.com/bravo@v2.0.0 (pipeline v27, vuln-db v2026-01-01) content_hash sha256:a2546bf0…  status=unreadable  written in a canonical shape this build cannot reproduce; its bytes hash to their own seal, so nothing was altered — read it with the build that wrote it, or upgrade
```

An omitted row and a row reported as unreadable say different things about the
store, and only the second is true of it — so the all-clear (`no modules affected
by <id>`) is **withheld** whenever any row could not be read. `vuln-show
--history` does the same, and counts what it could not verify in its header.

Under `--json` the unreadable row joins the same array the records are in,
carrying `overall_status: "unreadable"` — a value no scan outcome has, so a
consumer filtering on status sees it and cannot mistake it for one:

```json
{
  "coordinate": "example.com/bravo@v2.0.0",
  "pipeline_version": "v27",
  "database_snapshot": { "source": "govulndb", "version": "v2026-01-01" },
  "content_hash": "sha256:a2546bf0…",
  "overall_status": "unreadable",
  "reason": "written in a canonical shape this build cannot reproduce; its bytes hash to their own seal, so nothing was altered — read it with the build that wrote it, or upgrade"
}
```

Every key on it is one a readable record also states, so "which coordinate" is
answered by reading `coordinate` — the same field, in the same place. The row
carries only what the store recovered from the head of the suspect bytes: a
field the head did not yield is **absent** rather than guessed at, so a row that
will not say which module it is has no `coordinate` at all and is still
reported. The text listing composes those same facts into one label, because
prose is the right form there.

`vuln-scan-list` and `vuln-scan-show` report unreadable **scan runs** the same
way.

#### A scan run this build cannot verify

A **scan run** written in a canonical shape this build cannot reproduce is set
aside the same way. A run has no other generation to serve in its place, so:

- `vuln-scan-show` and `vuln-scan-diff` naming it exit `4` with the statement.
- `vuln-scan-list` and `vuln-scan-history` list the other runs and name it: on
  stderr on the text path, in the document's `set_aside` under `--json`, with
  `kind: "walk scan run"` and the run under `id`:

```
set aside walk scan run 01JS0NGARD0000000000000RN1 (pipeline v27) content_hash sha256:9c1e…: written in a canonical shape this build cannot reproduce; its bytes hash to their own seal, so nothing was altered — read it with the build that wrote it, or upgrade
```

- `vuln-scan` does not reuse it, and names it.
- `vuln-scan-rescan` of a local project whose walk records no directory refuses
  at exit `4`, naming it, when no readable run settles the analysis frame
  without it.

A run whose bytes do **not** hash to their own seal is still reported as
`unreadable`, and a command that consumes it refuses at exit `10`.

---

### `vuln-by-id`

Find all modules in the store affected by a specific vulnerability ID (OSV, CVE, or GHSA).

```
kanonarion vuln-by-id <finding-id> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--walk-id` | *(none)* | Restrict results to the modules scanned under this walk; its build frame is the frame each route root is classified in |
| `--timeline` | `false` | List when the advisory's state changed, and why |
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--json` | `false` | Emit records as JSON |

Without `--walk-id` the answer spans every module version, pipeline version
and snapshot ever scanned, including a module version a later build patched
out. `--walk-id` answers for one build; text output then prints a `notice:`
naming the walk.

A `--walk-id` with no stored vulnerability scan run is an error, not an empty
result — an all-clear for a walk that was never scanned would be a claim the
store cannot support. The walk constraint resolves through scan-run membership,
not the `walk_id` provenance column on the record, so a scan two walks share is
reported for both.

**One row per module version.** Within a pipeline version and frame the row is
the record `vuln-show` serves, so a module whose served record no longer reports
the advisory is not listed; `--timeline` still shows it. Across pipeline
versions a record reporting the advisory wins, newest first.

**Every row names its pipeline version**, marked `[superseded]` when this build
does not serve it: `vuln-show` and `reachability` will not answer from such a
row. A `notice:` counts them.

**`--timeline`** lists, per module version and analysis frame, each change of
the advisory's state across the stored records, with one reason: `withdrawn`,
`coverage-lost` (nothing was analysed; not a fix), `reachability-corrected`,
`advisory-added` (the earlier record's stored snapshot lacks it) or
`unattributed`. Two records from different pipeline versions are a
`generation-disagreement`, not a change. `first reported: at or before` means no
earlier analysed record of the same pipeline bounds it.

**Example:**

```
$ kanonarion vuln-by-id GO-2020-0001
github.com/gin-gonic/gin@v1.6.2       Affected     vuln-db=2026-07-24T18:35:55Z   scanned=2026-07-26T06:37:10Z   pipeline=v27
github.com/gin-gonic/gin@v1.7.0       Affected     vuln-db=2026-07-23T18:46:07Z   scanned=2026-07-24T11:07:36Z   pipeline=v24 [superseded]

notice: 1 of 2 row(s) were produced by superseded scan logic (this build reads pipeline v27).
        They are the newest evidence the store holds for those coordinates, and they are not
        what a current scan would answer. Re-scan a coordinate to replace one.

$ kanonarion vuln-by-id CVE-2020-28483
github.com/gin-gonic/gin@v1.6.2       Affected     vuln-db=2026-07-24T18:35:55Z   scanned=2026-07-26T06:37:10Z

$ kanonarion vuln-by-id GO-2020-0001 --walk-id 01KQDBVW092ER1HNXZ60X27CMD
notice: results restricted to the modules scanned under walk "01KQDBVW092ER1HNXZ60X27CMD"
github.com/gin-gonic/gin@v1.7.0       Affected     vuln-db=2026-07-23T18:46:07Z   scanned=2026-07-24T11:07:36Z
```

The text rows carry a status, not a reachability answer. `--json` emits the
whole record for each row, so it does carry one — and with it the derived
`soundness` and `soundness_reason` on every finding, which is the only place
this command's answer states how thorough the search behind a negative was. A
routed finding carries `route_root` here too, on the same terms as
[`vuln-show --json`](#vuln-show): each row is classified in its own record's
frame, so two projects' scans of one module are never read against each other's
rooting.

---

### `vuln-advisory-list`

List the advisories in one stored snapshot (the newest by default), newest
publication first.

```
kanonarion vuln-advisory-list [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--module` | *(none)* | Only advisories affecting this module path (exact) |
| `--symbol` | *(none)* | Only advisories naming this function, bare (`Parse`) or package-qualified (`golang.org/x/net/html.Parse`) |
| `--state` | *(none)* | `live` or `withdrawn` |
| `--since` | *(none)* | Only advisories modified at or after this time: RFC3339, or a date read as midnight UTC |
| `--fresh` | `false` | Bring the stored database up to date first |
| `--snapshot-source`, `--snapshot-version` | *(newest)* | Read this stored snapshot; both or neither |
| `--limit`, `--offset` | `20`, `0` | Paging; `--limit 0` lists every match |

```
$ kanonarion vuln-advisory-list --since 2026-12-04
snapshot vuln.go.dev@2026-12-11T21:51:05Z holds 4960 advisories; 132 match (modified at or after 2026-12-04T00:00:00Z)
GO-2026-7043   live       new       no CVE  github.com/blakesmith/ar  names no function
GO-2026-6278   withdrawn  withdrawn no CVE  github.com/gorilla/websocket  34 functions
GO-2026-6964   live       changed   CVE-2026-102943  github.com/dagucloud/dagu  names no function
```

Under `--since` each row says whether the advisory is `new`, `changed` or
`withdrawn` in the window. A snapshot published before `--since` cannot cover
it, and the listing says so and names `--fresh`. `--symbol` states how many of
the advisories it was compared with name no function at all.

Without `--fresh` nothing is fetched. `--fresh` reads the published generation
and downloads the database only when it differs from the newest stored one; it
is refused under `GOPROXY=off` and with a pinned snapshot, and a failed refresh
exits `2` and lists nothing.

`--json` rows carry the aliases, `withdrawn_at`, `review_status`, each module's
`ranges` and `custom_ranges`, and the functions grouped by package with their
`goos`/`goarch`.

### `vuln-advisory-show`

Show one advisory from a stored snapshot by its Go id, CVE or GHSA.

```
kanonarion vuln-advisory-show <id> [--snapshot-source S --snapshot-version V] [flags]
```

```
$ kanonarion vuln-advisory-show CVE-2026-33817
GO-2026-4923  withdrawn 2026-04-08T13:33:56Z
snapshot:   vuln.go.dev@2026-12-11T21:51:05Z
...
```

An id the snapshot does not hold exits `4`, naming the snapshot searched and
`vuln-advisory-list --fresh`. Function names are as the advisory writes them
(`Tx.Check`), so they are not a `callers` argument for a method.

---

### `vuln-snapshot-list`

List all stored vulnerability database snapshots.

```
kanonarion vuln-snapshot-list [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--json` | `false` | Emit records as JSON |

**Example:**

```
$ kanonarion vuln-snapshot-list
vuln.go.dev                    20240115000000       2024-01-15T00:00:00Z sha256:9c1e…
vuln.go.dev                    20240101000000       2024-01-01T00:00:00Z sha256:4b7a…
```

A version re-published with different bytes is two rows; a read by source and
version answers with the later.

This command takes no filter and no `--limit`, so an empty answer has exactly one
cause and says it:

```
$ kanonarion vuln-snapshot-list
the store holds no vulnerability database snapshot at all
  to produce one: kanonarion vuln-scan <walk-id>
```

`vuln-advisory-list --fresh` also stores one.

---

### `vuln-snapshot-show`

Show metadata for a specific vulnerability database snapshot.

```
kanonarion vuln-snapshot-show <source> <version> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--store-root` | `~/.kanonarion` | Path to fact store root |
| `--json` | `false` | Emit record as JSON |

**Example:**

```
$ kanonarion vuln-snapshot-show vuln.go.dev 20240115000000
Source:       vuln.go.dev
Version:      20240115000000
Retrieved at: 2024-01-15T00:00:00Z
Content hash: sha256:abc123...
```

A snapshot that is not there exits `4`, saying how many snapshots were searched:

```
no vulnerability database snapshot matched source and version "vuln.go.dev@20991231000000" — the value is
compared for exact equality against the source and version of all 2 vulnerability database snapshot(s) in
the store (e.g. vuln.go.dev@20240115000000); to list every vulnerability database snapshot: kanonarion
vuln-snapshot-list
```

---

## Workflow

```bash
# 1. Walk the dependency graph
kanonarion walk github.com/gin-gonic/gin@v1.6.2

# 2. Scan for vulnerabilities (fetches and pins the database snapshot)
kanonarion vuln-scan --module github.com/gin-gonic/gin@v1.6.2

# 3. Inspect the scan run
kanonarion vuln-scan-list
kanonarion vuln-scan-show <run-id>

# 4. Drill into a specific module (walk-id optional; defaults to most recent scan)
kanonarion vuln-show github.com/gin-gonic/gin@v1.6.2

# 4a. Check whether a finding was detected in earlier scans
kanonarion vuln-show github.com/gin-gonic/gin@v1.6.2 --history

# 5. Cross-reference a CVE across all scanned modules
kanonarion vuln-by-id CVE-2020-28483

# 6. Inspect stored database snapshots
kanonarion vuln-snapshot-list
```

## Modules resolved under pre-modules semantics

A `+incompatible` coordinate resolves no requirement edges at all, so what this command can show is bounded: reachability under such a coordinate is measured over a call graph built from a module whose own requirements the toolchain never resolved, so a not-reached answer rests on less than the completeness axis alone states. The answer states that and names the coordinates responsible; see [pre-modules modules](conventions.md#modules-resolved-under-pre-modules-semantics).
