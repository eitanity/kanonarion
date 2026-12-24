package kanonarion

import (
	vulnapp "code.eitanity.com/kanonarion/internal/vuln/application"
	vulndomain "code.eitanity.com/kanonarion/internal/vuln/domain"
)

// QueryAdvisoriesUseCase reads the advisories a stored advisory database
// snapshot holds, as `vuln-advisory-list` and `vuln-advisory-show` do. Queries
// holds it as Advisories. It reads the store only.
//
// Stability: query use case (called by consumers); unstable pre-v1. May gain
// methods within a major version.
type QueryAdvisoriesUseCase = vulnapp.QueryAdvisoriesUseCase

// AdvisoryListRequest is the input to ListAdvisories: the snapshot (source and
// version together, or neither for the newest), the filter, and the page.
//
// Stability: request struct (passed by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryListRequest = vulnapp.AdvisoryListRequest

// AdvisoryListResult is one page of a snapshot's advisories, newest
// publication first, with the counts that place it.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryListResult = vulnapp.AdvisoryListResult

// AdvisoryShowResult is the output of ShowAdvisory: the advisory, whether the
// snapshot holds it, and the snapshot searched.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryShowResult = vulnapp.AdvisoryShowResult

// SnapshotNotHeldError is the refusal of a pinned snapshot the store does not
// hold; it names every snapshot the store does hold.
//
// Stability: error type (returned to consumers); unstable pre-v1. Fields may
// be added within a major version.
type SnapshotNotHeldError = vulnapp.SnapshotNotHeldError

// ErrNoAdvisorySnapshot is returned when the store holds no advisory database
// snapshot to read; RefreshAdvisoriesUseCase stores one.
//
// Stability: sentinel error (compared by consumers); unstable pre-v1.
var ErrNoAdvisorySnapshot = vulnapp.ErrNoAdvisorySnapshot

// Advisory is one advisory as a stored snapshot states it, with functions
// grouped under the package that declares them.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields and
// methods may be added within a major version.
type Advisory = vulndomain.Advisory

// AdvisoryModule is one affected module of an Advisory: its ranges, the
// database's custom ranges, and the packages it names.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryModule = vulndomain.AdvisoryModule

// AdvisoryRange is one version range of an AdvisoryModule.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryRange = vulndomain.AdvisoryRange

// AdvisoryEvent is one introduced or fixed boundary of an AdvisoryRange.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryEvent = vulndomain.AdvisoryEvent

// AdvisoryPackage is one package an Advisory names, its functions and the
// platforms it is limited to.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryPackage = vulndomain.AdvisoryPackage

// AdvisoryFilter narrows ListAdvisories; every set field must match exactly.
//
// Stability: request struct (passed by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryFilter = vulndomain.AdvisoryFilter

// AdvisoryState is whether an Advisory is live or withdrawn.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
// Values may be added within a major version.
type AdvisoryState = vulndomain.AdvisoryState

// The AdvisoryState values.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
const (
	// AdvisoryLive is an advisory with no withdrawal time.
	AdvisoryLive = vulndomain.AdvisoryLive
	// AdvisoryWithdrawn is an advisory carrying a withdrawal time.
	AdvisoryWithdrawn = vulndomain.AdvisoryWithdrawn
)

// AdvisoryChange is what Advisory.ChangeSince says happened in a window.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
// Values may be added within a major version.
type AdvisoryChange = vulndomain.AdvisoryChange

// The AdvisoryChange values.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
const (
	// AdvisoryChangeWithdrawn: the withdrawal falls in the window.
	AdvisoryChangeWithdrawn = vulndomain.AdvisoryChangeWithdrawn
	// AdvisoryChangeNew: publication falls in the window.
	AdvisoryChangeNew = vulndomain.AdvisoryChangeNew
	// AdvisoryChangeChanged: only the modification falls in the window.
	AdvisoryChangeChanged = vulndomain.AdvisoryChangeChanged
)

// RefreshAdvisoriesUseCase brings the stored advisory database up to date with
// no walk to scope it, as `vuln-advisory-list --fresh` does: it reads the
// published generation and downloads the body only when it differs from the
// newest stored one. Driver holds it as AdvisoryRefresh.
//
// Stability: driver use case (called by consumers); unstable pre-v1. May gain
// methods within a major version.
type RefreshAdvisoriesUseCase = vulnapp.RefreshAdvisoriesUseCase

// AdvisoryRefresh is the output of RefreshAdvisoriesUseCase.Refresh.
//
// Stability: result type (received by consumers); unstable pre-v1. Fields may
// be added within a major version.
type AdvisoryRefresh = vulnapp.AdvisoryRefresh

// RefreshOutcome names what a refresh did.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
// Values may be added within a major version.
type RefreshOutcome = vulnapp.RefreshOutcome

// The RefreshOutcome values an AdvisoryRefresh carries.
//
// Stability: result enumeration (compared by consumers); unstable pre-v1.
const (
	// RefreshUnchanged: the published generation is the stored one; nothing
	// was downloaded.
	RefreshUnchanged = vulnapp.RefreshUnchanged
	// RefreshDownloaded: the database was downloaded and stored.
	RefreshDownloaded = vulnapp.RefreshDownloaded
	// RefreshIndexUnchanged is a walk-scoped refresh's outcome: a newer
	// generation that changed nothing the walk is judged on. A refresh with no
	// walk never reports it.
	RefreshIndexUnchanged = vulnapp.RefreshIndexUnchanged
)
