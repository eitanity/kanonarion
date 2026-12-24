package domain

import (
	"fmt"

	"code.eitanity.com/kanonarion/internal/coordinate"
)

// PrivateModuleRemedy is the fetch that works for a private module: one run
// from the project that requires it, so its go.sum can verify the bytes.
func PrivateModuleRemedy(coord coordinate.ModuleCoordinate) string {
	return fmt.Sprintf("run 'kanonarion fetch %s --gomod <path to the project's go.mod>' from the project that requires it "+
		"(a private module is verified against its go.sum)", coord)
}

// NotFetchedRemedy names the command that puts coord's artefact in the store,
// for a diagnostic that has just found no fetch record for it.
//
// The remedy is decided by where the module's source is, not by which stage
// asked. A local coordinate names no published version, so the proxy fetch that
// serves every other module can never reach it; the project's own working tree
// enters the store through a root-ingesting walk instead. The standard library
// has no route: `fetch` rejects the coordinate, and a walk records its custody
// chain but no artefact these stages read, so no invocation is named.
//
// isPrivate names the module paths GOPRIVATE/GONOPROXY makes private; the
// domain cannot read the environment, so the caller passes it. Nil means none.
func NotFetchedRemedy(coord coordinate.ModuleCoordinate, isPrivate func(path string) bool) string {
	if coord.IsLocal() {
		return "run 'kanonarion walk --gomod ./go.mod --analyse-root' from the project's tree first"
	}
	if coord.IsStdlib() {
		return "the standard library arrives with the toolchain rather than through the module proxy, " +
			"and this build does not extract this record from it"
	}
	if isPrivate != nil && isPrivate(coord.Path()) {
		return PrivateModuleRemedy(coord)
	}
	return fmt.Sprintf("run 'kanonarion fetch %s' first", coord)
}
