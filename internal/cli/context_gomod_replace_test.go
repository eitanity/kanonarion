package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"code.eitanity.com/kanonarion/internal/coordinate"
	vulndomain "code.eitanity.com/kanonarion/internal/vuln/domain"
)

// replaceDoc is the part of a context --gomod module document these cases read.
type replaceDoc struct {
	Module struct {
		Path    string         `json:"path"`
		Version string         `json:"version"`
		Replace *moduleReplace `json:"replace"`
	} `json:"module"`
	Dependencies    struct{ Status string } `json:"dependencies"`
	Vulnerabilities struct{ Status string } `json:"vulnerabilities"`
}

// contextGoModRun runs context --gomod in text and --json and returns the text,
// the one module document, and that document with module.replace removed.
func contextGoModRun(t *testing.T, storeRoot, gomod string) (text string, doc replaceDoc, rest string) {
	t.Helper()
	text, stderr, err := runAside("context", "--gomod", gomod, "--store-root", storeRoot)
	if err != nil {
		t.Fatalf("context --gomod: exit %d: %v\n%s", ExitCodeForError(err), err, stderr)
	}
	out, stderr, err := runAside("context", "--gomod", gomod, "--json", "--store-root", storeRoot)
	if err != nil {
		t.Fatalf("context --gomod --json: exit %d: %v\n%s", ExitCodeForError(err), err, stderr)
	}
	var env struct {
		Modules []json.RawMessage `json:"modules"`
	}
	if jerr := json.Unmarshal([]byte(out), &env); jerr != nil || len(env.Modules) != 1 {
		t.Fatalf("want one module document (%v):\n%s", jerr, out)
	}
	if jerr := json.Unmarshal(env.Modules[0], &doc); jerr != nil {
		t.Fatal(jerr)
	}
	var generic map[string]any
	if jerr := json.Unmarshal(env.Modules[0], &generic); jerr != nil {
		t.Fatal(jerr)
	}
	if m, ok := generic["module"].(map[string]any); ok {
		delete(m, "replace")
	}
	b, merr := json.Marshal(generic)
	if merr != nil {
		t.Fatal(merr)
	}
	return text, doc, string(b)
}

// withoutReplaceLine drops the text Replace: line, the one place the require
// entry is meant to appear.
func withoutReplaceLine(text string) string {
	var keep []string
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "Replace:") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// A directory replace is read under <path>@local, where the walk and every
// extraction record it: the heading, every section and every remedy name it,
// and only the Replace line names the require entry.
func TestContextGoMod_DirectoryReplaceReadsTheLocalCoordinate(t *testing.T) {
	requireGoOnPath(t)
	localStr := seedLocalDep.String()
	required := "@" + jsonDocDep.Version()

	t.Run("scanned", func(t *testing.T) {
		root, treeDir, host := upgradeStoreHost(t)
		seedWalkStore(t, root, treeDir, host, localDep([]seedWalkSpec{{
			walkID: seedNewWalkID, runID: seedNewRunID, toolchain: host.toolchain, at: jsonDocAt,
			snapshotV: "v2026-03-01", status: vulndomain.StatusAffected, findingID: jsonDocFindingID,
		}}), false)
		text, doc, rest := contextGoModRun(t, root, filepath.Join(treeDir, "go.mod"))

		if !strings.HasPrefix(text, "==> "+localStr+"\n") {
			t.Errorf("text is not headed by %s:\n%s", localStr, text)
		}
		if want := "Replace:         compiled from ./dep under a go.mod replace directive, not from " + jsonDocDepCoord; !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
		if !strings.Contains(text, "Vulnerabilities: Affected (1 finding(s))") {
			t.Errorf("the vulnerability section does not read the @local record:\n%s", text)
		}
		if doc.Module.Version != coordinate.LocalVersion {
			t.Errorf("module.version = %q, want %q", doc.Module.Version, coordinate.LocalVersion)
		}
		if r := doc.Module.Replace; r == nil || *r != (moduleReplace{RequireModule: jsonDocDep.Path(), RequireVersion: jsonDocDep.Version(), LocalPath: "./dep"}) {
			t.Errorf("module.replace = %+v", r)
		}
		if doc.Vulnerabilities.Status != "Affected" || doc.Dependencies.Status != "succeeded" {
			t.Errorf("sections do not read the @local records: vulnerabilities %q, dependencies %q",
				doc.Vulnerabilities.Status, doc.Dependencies.Status)
		}
		if strings.Contains(withoutReplaceLine(text), required) || strings.Contains(rest, required) {
			t.Errorf("the require entry is named outside the replace statement:\n%s\n%s", text, rest)
		}
	})

	t.Run("walked, not extracted", func(t *testing.T) {
		root, treeDir, host := upgradeStoreHost(t)
		seedWalkStore(t, root, treeDir, host, localDep([]seedWalkSpec{{
			walkID: seedNewWalkID, runID: seedNewRunID, toolchain: host.toolchain, at: jsonDocAt,
			snapshotV: "v2026-03-01", status: vulndomain.StatusClean, noRun: true,
		}}), false)
		text, doc, rest := contextGoModRun(t, root, filepath.Join(treeDir, "go.mod"))

		if doc.Module.Version != coordinate.LocalVersion {
			t.Errorf("module.version = %q, want %q", doc.Module.Version, coordinate.LocalVersion)
		}
		if !strings.Contains(text, "run: kanonarion license "+localStr) {
			t.Errorf("the licence remedy does not name %s:\n%s", localStr, text)
		}
		if strings.Contains(withoutReplaceLine(text), required) || strings.Contains(rest, required) {
			t.Errorf("a remedy names the require entry:\n%s\n%s", text, rest)
		}
	})
}

// The neighbouring shapes keep their coordinates: a versioned replace is read
// under the replacement, and an unreplaced module under its require entry.
func TestContextGoMod_VersionedAndUnreplacedKeepTheirCoordinates(t *testing.T) {
	requireGoOnPath(t)
	root := t.TempDir()
	proxyDir := filepath.Join(root, "proxy")
	publishContextFixtureModule(t, proxyDir, "example.com/fork", "example.com/upstream")
	publishContextFixtureModule(t, proxyDir, "example.com/pub", "example.com/pub")
	t.Setenv("GOPROXY", "file://"+proxyDir)
	t.Setenv("GOMODCACHE", filepath.Join(root, "modcache"))
	t.Setenv("GOFLAGS", "-mod=mod -modcacherw")
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOWORK", "off")

	cases := []struct {
		name, require, replace, importPath string
		heading                            string
		want                               *moduleReplace
	}{
		{name: "versioned replace", require: "example.com/upstream v1.0.0",
			replace: "\nreplace example.com/upstream => example.com/fork v1.0.0\n", importPath: "example.com/upstream",
			heading: "example.com/fork@v1.0.0", want: &moduleReplace{RequireModule: "example.com/upstream", RequireVersion: "v1.0.0"}},
		{name: "no replace", require: "example.com/pub v1.0.0", importPath: "example.com/pub",
			heading: "example.com/pub@v1.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, tree := t.TempDir(), t.TempDir()
			seedWalkStore(t, store, tree, walkBuildEnv{}, nil, true)
			writePrivateFixtureFile(t, filepath.Join(tree, "go.mod"),
				"module "+jsonDocRootPath+"\n\ngo 1.24\n\nrequire "+tc.require+"\n"+tc.replace)
			writePrivateFixtureFile(t, filepath.Join(tree, "root.go"),
				"package root\n\nimport m \""+tc.importPath+"\"\n\n// Hello reaches the dependency.\nfunc Hello() { m.F() }\n")
			text, doc, _ := contextGoModRun(t, store, filepath.Join(tree, "go.mod"))

			if !strings.HasPrefix(text, "==> "+tc.heading+"\n") {
				t.Errorf("text is not headed by %s:\n%s", tc.heading, text)
			}
			if got := doc.Module.Path + "@" + doc.Module.Version; got != tc.heading {
				t.Errorf("module = %s, want %s", got, tc.heading)
			}
			switch {
			case tc.want == nil && doc.Module.Replace != nil:
				t.Errorf("module.replace = %+v, want absent", doc.Module.Replace)
			case tc.want != nil && (doc.Module.Replace == nil || *doc.Module.Replace != *tc.want):
				t.Errorf("module.replace = %+v, want %+v", doc.Module.Replace, tc.want)
			}
			if tc.want == nil && strings.Contains(text, "Replace:") {
				t.Errorf("text states a replace that does not exist:\n%s", text)
			}
		})
	}
}

// publishContextFixtureModule serves v1.0.0 of path from a file proxy, its
// go.mod declaring declared, as a fork declares the module it replaces.
func publishContextFixtureModule(t *testing.T, proxyDir, path, declared string) {
	t.Helper()
	dir := filepath.Join(proxyDir, filepath.FromSlash(path), "@v")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	gomod := "module " + declared + "\n\ngo 1.24\n"
	info, err := json.Marshal(map[string]string{"Version": "v1.0.0", "Time": jsonDocAt.Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	writePrivateFixtureFile(t, filepath.Join(dir, "v1.0.0.mod"), gomod)
	writePrivateFixtureFile(t, filepath.Join(dir, "v1.0.0.info"), string(info))
	writePrivateFixtureFile(t, filepath.Join(dir, "list"), "v1.0.0\n")
	pkg := declared[strings.LastIndex(declared, "/")+1:]
	writePrivateFixtureFile(t, filepath.Join(dir, "v1.0.0.zip"), zipOf(t, path+"@v1.0.0/", map[string]string{
		"go.mod":    gomod,
		pkg + ".go": "package m\n\n// F is called by the fixture project.\nfunc F() {}\n",
	}))
}
