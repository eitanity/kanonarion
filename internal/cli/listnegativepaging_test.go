package cli

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// pagedCommands are the commands that take --limit and --offset, by the path a
// caller types.
var pagedCommands = []string{
	"callgraph-list", "directives list", "examples-list", "extract list",
	"interface-list", "license-list", "native-list", "store ledger",
	"vuln-advisory-list", "vuln-scan-list", "walk-list",
}

// A negative --limit or --offset names no page, so every paged command refuses
// it at exit 20 with one sentence and prints nothing on stdout.
func TestListings_NegativeLimitOrOffsetIsRefused(t *testing.T) {
	root := t.TempDir()
	for _, command := range pagedCommands {
		for _, flag := range []string{"--limit", "--offset"} {
			t.Run(command+" "+flag, func(t *testing.T) {
				args := append(strings.Fields(command), flag, "-1", "--store-root", root)
				if command == "directives list" {
					args = append(args, "--project", "example.com/app")
				}
				stdout, refusal, code := runCLIErr(t, args...)
				if code != ExitConfig {
					t.Errorf("exit = %d, want %d", code, ExitConfig)
				}
				if want := flag + " must not be negative, got -1"; !strings.HasSuffix(refusal, want) {
					t.Errorf("refusal = %q, want it to end %q", refusal, want)
				}
				if stdout != "" {
					t.Errorf("a refused listing wrote to stdout: %q", stdout)
				}
			})
		}
	}
}

// The table above is held to the command tree, so a listing added later cannot
// take either flag without being tested.
func TestListings_NegativePagingTableCoversEveryPagedCommand(t *testing.T) {
	var got []string
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Flags().Lookup("limit") != nil || cmd.Flags().Lookup("offset") != nil {
			got = append(got, strings.TrimPrefix(cmd.CommandPath(), "kanonarion "))
		}
		for _, c := range cmd.Commands() {
			walk(c)
		}
	}
	walk(newRootCmd(io.Discard, io.Discard))
	slices.Sort(got)
	if !slices.Equal(got, pagedCommands) {
		t.Errorf("commands taking --limit or --offset = %q, want %q", got, pagedCommands)
	}
}
