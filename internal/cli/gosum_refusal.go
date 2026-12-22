package cli

import (
	"errors"
	"fmt"
	"strings"

	fetchapp "code.eitanity.com/kanonarion/internal/fetch/application"
	"code.eitanity.com/kanonarion/internal/gotoolchain"
)

// goSumRefusal is the go command refusing a project's checksums before
// kanonarion's own go.sum check could. It is that check's failure and carries
// its sentinel; the go command's own words stay on the chain.
type goSumRefusal struct {
	msg       string
	toolchain error
}

func (e *goSumRefusal) Error() string { return e.msg }

func (e *goSumRefusal) Unwrap() []error {
	return []error{fetchapp.ErrGoSumVerification, e.toolchain}
}

// goSumRefusalFrom reads a go child's stderr as a checksum refusal, nil when it
// is another failure. A missing entry is one only where go.sum is the sole
// anchor, as in kanonarion's own check: --from-modcache, or a private module.
func goSumRefusalFrom(stderr string) error {
	stderr = strings.TrimSpace(stderr)
	f, ok := gotoolchain.ReadChecksumFailure(stderr)
	soleAnchor := soleGoSumAnchor(f)
	if !ok || (f.Missing && soleAnchor == "") {
		return nil
	}
	msg := fmt.Sprintf("%s: %s", fetchapp.ErrGoSumVerification, f.Statement())
	if f.Missing {
		msg += "; " + soleAnchor + " against go.sum alone, so run 'go mod tidy' to add it"
	}
	if f.Mixed || f.Subject == "" {
		// The statement does not cover everything the go command said.
		msg += "\n" + stderr
	}
	return &goSumRefusal{msg: msg, toolchain: errors.New(stderr)}
}

// soleGoSumAnchor says why nothing but go.sum can verify a missing entry's
// module, or "" where the checksum database still can.
func soleGoSumAnchor(f gotoolchain.ChecksumFailure) string {
	if modcacheMode {
		return "--from-modcache verifies"
	}
	for _, path := range f.MissingPaths {
		if variable, private := runCaches.env.NoProxy(path); private {
			return path + " matches " + variable + " and is verified"
		}
	}
	return ""
}

// goSumRefusalOfBuildList is goSumRefusalFrom over the reason a walk recorded
// for having no build list: the failed command, then its stderr.
func goSumRefusalOfBuildList(reason string) error {
	_, stderr, _ := strings.Cut(reason, "\n")
	return goSumRefusalFrom(stderr)
}
