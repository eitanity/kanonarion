package consumer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/pkg/kanonarion"
)

// privateModule is a module nobody fetched; privateRemedy is the clause naming
// the route that can verify it, absent from the plain fetch remedy.
const (
	privateModule  = "corp.example.com/team/lib"
	privateVersion = "v1.2.3"
	privateRemedy  = "--gomod <path to the project's go.mod>' from the project that requires it"
)

// offlineGoEnv clears every private-module variable and the network, so only
// what a case sets is in force and nothing is fetched.
func offlineGoEnv(t *testing.T, goenvFile string) {
	t.Helper()
	for k, v := range map[string]string{
		"GOPROXY": "off", "GOPRIVATE": "", "GONOPROXY": "", "GONOSUMDB": "", "GOENV": goenvFile, "GOFLAGS": "-mod=mod",
	} {
		t.Setenv(k, v)
	}
}

// requiringProject is a working tree whose go.mod requires path@version.
func requiringProject(t *testing.T, path, version string) string {
	t.Helper()
	dir := t.TempDir()
	gomod := "module example.com/proj\n\ngo 1.24\n\nrequire " + path + " " + version + "\n"
	for name, data := range map[string]string{"go.mod": gomod, "main.go": "package main\n\nfunc main() {}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// licenceRemedy runs the driver's local walk and licence stage over a project
// requiring path@version, and returns the stage's error for that module.
func licenceRemedy(t *testing.T, drv *kanonarion.Driver, path, version string) string {
	t.Helper()
	res, err := drv.LocalWalkExtract.Run(t.Context(), kanonarion.LocalWalkExtractRequest{
		Dir: requiringProject(t, path, version), Stages: []string{"license"}, Force: true,
	})
	if err != nil {
		t.Fatalf("LocalWalkExtract.Run: %v", err)
	}
	stage, ok := res.Extraction.PerModuleResults[mustCoord(t, path, version)].Stages["license"]
	if !ok || !strings.Contains(stage.Error, "module not fetched") {
		t.Fatalf("the licence stage of %s@%s = %+v, want a not-fetched failure", path, version, stage)
	}
	return stage.Error
}

// callGraphRemedy builds path@version's call graph in this binary's call-graph
// child and returns the refusal.
func callGraphRemedy(t *testing.T, drv *kanonarion.Driver, path, version string) string {
	t.Helper()
	_, err := drv.CallGraphBuild.Run(t.Context(), kanonarion.CallGraphBuildRequest{Coordinate: mustCoord(t, path, version)})
	if err == nil || !strings.Contains(err.Error(), "module not fetched") {
		t.Fatalf("CallGraphBuild.Run %s@%s = %v, want a not-fetched refusal", path, version, err)
	}
	return err.Error()
}

func openDriver(t *testing.T) *kanonarion.Driver {
	t.Helper()
	drv, cleanup, err := kanonarion.OpenDriver(t.TempDir())
	if err != nil {
		t.Fatalf("OpenDriver: %v", err)
	}
	t.Cleanup(func() { closeStore(t, cleanup) })
	return drv
}

// A module GOPRIVATE or GONOPROXY names, with no fetch record, is sent to the
// fetch that verifies it against the project's go.sum, from a use case the
// driver runs in this process and from one its call-graph child runs; every
// other module keeps the plain fetch.
func TestConsumer_ANotFetchedPrivateModuleNamesTheProjectRoute(t *testing.T) {
	routes := map[string]func(*testing.T, *kanonarion.Driver, string, string) string{
		"licence stage":    licenceRemedy,
		"call-graph child": callGraphRemedy,
	}
	for _, tc := range []struct {
		name, variable, path string
		private              bool
	}{
		{name: "no rule", path: privateModule},
		{name: "GOPRIVATE", variable: "GOPRIVATE", path: privateModule, private: true},
		{name: "GONOPROXY alone", variable: "GONOPROXY", path: privateModule, private: true},
		{name: "a public module", variable: "GOPRIVATE", path: "example.org/pub"},
	} {
		for route, remedy := range routes {
			t.Run(tc.name+"/"+route, func(t *testing.T) {
				offlineGoEnv(t, "off")
				if tc.variable != "" {
					t.Setenv(tc.variable, "corp.example.com/*")
				}
				got := remedy(t, openDriver(t), tc.path, privateVersion)
				if strings.Contains(got, privateRemedy) != tc.private {
					t.Errorf("remedy names the private route = %t, want %t:\n%s", !tc.private, tc.private, got)
				}
				if plain := "run 'kanonarion fetch " + tc.path + "@" + privateVersion + "' first"; !tc.private && !strings.HasSuffix(got, plain) {
					t.Errorf("remedy does not end with the plain fetch %q:\n%s", plain, got)
				}
			})
		}
	}
}

// Two drivers in one process read the Go environment through their own
// caches, and each answers from the env file as it stands: one opened after the
// file changed reads the change, and so does the one that read it first.
func TestConsumer_TwoDriversShareNoGoEnvironment(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "env")
	offlineGoEnv(t, envFile)
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(envFile, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("GOPRIVATE=corp.example.com/*\n")
	first := openDriver(t)
	if got := licenceRemedy(t, first, privateModule, privateVersion); !strings.Contains(got, privateRemedy) {
		t.Fatalf("the env file's GOPRIVATE is not in force:\n%s", got)
	}

	write("")
	second := openDriver(t)
	if got := licenceRemedy(t, second, privateModule, privateVersion); strings.Contains(got, privateRemedy) {
		t.Errorf("the second driver answers from the first driver's read of the env file:\n%s", got)
	}
	if got := licenceRemedy(t, first, privateModule, privateVersion); strings.Contains(got, privateRemedy) {
		t.Errorf("the first driver still answers from the env file as it first read it:\n%s", got)
	}
}
