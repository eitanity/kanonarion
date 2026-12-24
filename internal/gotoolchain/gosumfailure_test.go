package gotoolchain

import (
	"reflect"
	"testing"
)

const securityNotice = "\n\nSECURITY ERROR\nThis download does NOT match an earlier download recorded in go.sum.\n"

func TestReadChecksumFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		stderr string
		want   ChecksumFailure
		says   string
	}{
		"zip line": {
			"go: downloading example.com/m v1.0.0\nverifying example.com/m@v1.0.0: checksum mismatch\n\tdownloaded: h1:got=\n\tgo.sum:     h1:want=" + securityNotice,
			ChecksumFailure{Subject: "example.com/m@v1.0.0", Artefact: "zip", Source: "go.sum", Recorded: "h1:want=", Observed: "h1:got="},
			"example.com/m@v1.0.0: go.sum expects zip h1:want= but the go command computed h1:got=",
		},
		"go.mod line, CRLF": {
			"verifying example.com/m@v1.0.0/go.mod: checksum mismatch\r\n\tdownloaded: h1:got=\r\n\tgo.sum:     h1:want=\r\n",
			ChecksumFailure{Subject: "example.com/m@v1.0.0", Artefact: "go.mod", Source: "go.sum", Recorded: "h1:want=", Observed: "h1:got="},
			"example.com/m@v1.0.0: go.sum expects go.mod h1:want= but the go command computed h1:got=",
		},
		"checksum database, zip": {
			"go: example.com/m@v1.0.0: verifying module: checksum mismatch\n\tdownloaded: h1:got=\n\tsum.golang.org: h1:want=" + securityNotice,
			ChecksumFailure{Subject: "example.com/m@v1.0.0", Artefact: "zip", Source: "sum.golang.org", Recorded: "h1:want=", Observed: "h1:got="},
			"example.com/m@v1.0.0: sum.golang.org expects zip h1:want= but the go command computed h1:got=",
		},
		"checksum database, go.mod": {
			"go: example.com/m@v1.0.0: verifying go.mod: checksum mismatch\n\tdownloaded: h1:got=\n\tsum.golang.org: h1:want=" + securityNotice,
			ChecksumFailure{Subject: "example.com/m@v1.0.0", Artefact: "go.mod", Source: "sum.golang.org", Recorded: "h1:want=", Observed: "h1:got="},
			"example.com/m@v1.0.0: sum.golang.org expects go.mod h1:want= but the go command computed h1:got=",
		},
		"details unreadable": {
			"something reworded" + securityNotice,
			ChecksumFailure{},
			"the go command refused a module whose checksum does not match the recorded one",
		},
		"missing, by package": {
			"main.go:3:8: missing go.sum entry for module providing package example.com/m/p (imported by example.com/app); to add:\n\tgo get example.com/app",
			ChecksumFailure{Missing: true, Subject: "the module providing package example.com/m/p", MissingPaths: []string{"example.com/m/p"}},
			"go.sum has no entry for the module providing package example.com/m/p",
		},
		"missing, ambiguous provider": {
			"main.go:3:8: missing go.sum entry needed to verify package example.com/m/p (imported by example.com/app) is provided by exactly one module; to add:\n\tgo get example.com/app",
			ChecksumFailure{Missing: true, Subject: "the module providing package example.com/m/p", MissingPaths: []string{"example.com/m/p"}},
			"go.sum has no entry for the module providing package example.com/m/p",
		},
		"missing, by module, twice": {
			"go: example.com/m@v1.0.0: missing go.sum entry for go.mod file; to add it:\n\tgo mod download example.com/m\ngo: example.com/n@v1.0.0: missing go.sum entry for go.mod file; to add it:\n\tgo mod download example.com/n",
			ChecksumFailure{Missing: true, Subject: "example.com/m@v1.0.0", MissingPaths: []string{"example.com/m", "example.com/n"}},
			"go.sum has no entry for example.com/m@v1.0.0 (and 1 more)",
		},
		"missing, replaced": {
			"go: example.com/m@v1.0.0 (replaced by example.com/fork@v1.1.0): missing go.sum entry for go.mod file; to add it:\n\tgo mod download example.com/fork",
			ChecksumFailure{Missing: true, Subject: "example.com/m@v1.0.0 (replaced by example.com/fork@v1.1.0)", MissingPaths: []string{"example.com/m"}},
			"go.sum has no entry for example.com/m@v1.0.0 (replaced by example.com/fork@v1.1.0)",
		},
		"missing, unnamed, beside another error": {
			"missing go.sum entry\nmain.go:9:1: syntax error",
			ChecksumFailure{Missing: true, Mixed: true},
			"go.sum has no entry for a module this build needs",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := ReadChecksumFailure(tc.stderr)
			if !ok || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ReadChecksumFailure = %+v, %v; want %+v", got, ok, tc.want)
			}
			if s := got.Statement(); s != tc.says {
				t.Errorf("Statement = %q, want %q", s, tc.says)
			}
		})
	}
	for _, other := range []string{
		"",
		"go: errors parsing go.mod:\ngo.mod:7: syntax error",
		"main.go:3:8: no required module provides package example.com/nope; to add it:\n\tgo get example.com/nope",
		"main.go:4:2: undefined: SECURITY ERROR",
	} {
		if f, ok := ReadChecksumFailure(other); ok {
			t.Errorf("ReadChecksumFailure(%q) = %+v, want not a checksum refusal", other, f)
		}
	}
}
