package consumer_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"code.eitanity.com/kanonarion/pkg/kanonarion"
)

// The project the local walk is taken over: an app requiring one private
// module, read only from the module cache, and one public module the fixture
// proxy serves.
const (
	walkPrivate = "corp.example.com/priv"
	walkPublic  = "example.org/pub"
	walkVersion = "v1.0.0"
)

// projectFixture is a project, a module cache holding both its dependencies,
// and a TLS proxy serving only the public one.
type projectFixture struct {
	dir      string
	modcache string
	srv      *httptest.Server
	certFile string
	sums     map[string]downloadedSums

	mu   sync.Mutex
	seen []string // every URL this process asked for, served or refused
}

// downloadedSums is a module's go.sum hashes, as `go mod download -json` reports them.
type downloadedSums struct{ Path, Sum, GoModSum string }

func newProjectFixture(t *testing.T, goSum func(sums map[string]downloadedSums) string) *projectFixture {
	t.Helper()
	files := map[string][]byte{}
	fileProxy := t.TempDir()
	for _, path := range []string{walkPrivate, walkPublic} {
		gomod := "module " + path + "\n\ngo 1.21\n"
		at := "/" + path + "/@v/" + walkVersion
		mod := map[string][]byte{
			at + ".mod":  []byte(gomod),
			at + ".info": []byte(`{"Version":"` + walkVersion + `","Time":"2025-06-01T00:00:00Z"}`),
			at + ".zip": moduleZip(t, path+"@"+walkVersion+"/", [][2]string{{"go.mod", gomod},
				{"lib.go", "// Package lib is a fixture module.\npackage lib\n\n// Hello greets.\nfunc Hello() string { return \"hello\" }\n"}}),
			"/" + path + "/@v/list": []byte(walkVersion + "\n"),
		}
		for name, data := range mod {
			writeFile(t, filepath.Join(fileProxy, filepath.FromSlash(name)), data)
			if path == walkPublic {
				files[name] = data
			}
		}
	}

	f := &projectFixture{modcache: t.TempDir(), sums: map[string]downloadedSums{}}
	t.Cleanup(func() { makeWritable(f.modcache) })
	// Both modules are put in the module cache the way a developer's go command
	// put them there; the walk must then read the private one from it.
	seed := exec.Command("go", "mod", "download", "-json", walkPrivate+"@"+walkVersion, walkPublic+"@"+walkVersion)
	seed.Dir = t.TempDir()
	seed.Env = append(os.Environ(), "GOENV=off", "GOFLAGS=-mod=mod", "GOSUMDB=off", "GOTOOLCHAIN=local",
		"GOPROXY=file://"+filepath.ToSlash(fileProxy), "GOMODCACHE="+f.modcache, "GOPRIVATE=", "GONOPROXY=")
	out, err := seed.Output()
	if err != nil {
		t.Fatalf("seeding the module cache: %v", err)
	}
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var s downloadedSums
		if err := dec.Decode(&s); err != nil {
			t.Fatal(err)
		}
		f.sums[s.Path] = s
	}

	f.dir = t.TempDir()
	writeFile(t, filepath.Join(f.dir, "go.mod"), []byte("module example.com/app\n\ngo 1.21\n\nrequire (\n\t"+
		walkPrivate+" "+walkVersion+"\n\t"+walkPublic+" "+walkVersion+"\n)\n"))
	writeFile(t, filepath.Join(f.dir, "main.go"), []byte("package main\n\nimport (\n\t_ \""+walkPrivate+"\"\n\t_ \""+walkPublic+"\"\n)\n\nfunc main() {}\n"))
	if goSum != nil {
		writeFile(t, filepath.Join(f.dir, "go.sum"), []byte(goSum(f.sums)))
	}

	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.record(r.URL.String())
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body) //nolint:errcheck // a failed write is seen by the client under test
	}))
	t.Cleanup(f.srv.Close)
	f.certFile = filepath.Join(t.TempDir(), "proxy.pem")
	writeFile(t, f.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}))
	return f
}

// fullGoSum is a go.sum holding both modules' lines.
func fullGoSum(sums map[string]downloadedSums) string {
	var b strings.Builder
	for _, path := range []string{walkPrivate, walkPublic} {
		fmt.Fprintf(&b, "%s %s %s\n%s %s/go.mod %s\n", path, walkVersion, sums[path].Sum, path, walkVersion, sums[path].GoModSum)
	}
	return b.String()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *projectFixture) record(u string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, u)
}

// offline points this process and its go children at the fixture proxy and
// the module cache; every other host is refused before a socket opens, and PATH
// holds the go command alone, so no git child reaches a forge. The standard
// library's go.dev anchor is refused too, so its node carries no custody here:
// what is checked is which release it names.
func (f *projectFixture) offline(t *testing.T, gosumdb string) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"PATH":  filepath.Dir(goBin),
		"GOENV": "off", "GOPROXY": f.srv.URL, "SSL_CERT_FILE": f.certFile, "GOSUMDB": gosumdb,
		"GOPRIVATE": walkPrivate, "GONOPROXY": "", "GONOSUMDB": "", "GONOSUMCHECK": "", "GOFLAGS": "",
		"GOMODCACHE": f.modcache, "GOTOOLCHAIN": "local",
	} {
		t.Setenv(k, v)
	}
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("http.DefaultTransport is not an *http.Transport")
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.srv.Certificate())
	allowed := map[string]bool{f.srv.Listener.Addr().String(): true}
	if i := strings.Index(gosumdb, "http://"); i >= 0 {
		u, err := url.Parse(gosumdb[i:])
		if err != nil {
			t.Fatal(err)
		}
		allowed[u.Host] = true
	}
	oldTLS, oldProxy := tr.TLSClientConfig, tr.Proxy
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		if allowed[r.URL.Host] {
			return nil, nil
		}
		f.record(r.URL.String())
		return nil, errors.New("unreachable in this test: only the fixture is")
	}
	t.Cleanup(func() {
		tr.TLSClientConfig, tr.Proxy = oldTLS, oldProxy
		tr.CloseIdleConnections()
	})
}

// namedPrivate is every URL this process asked for that names the private module.
func (f *projectFixture) namedPrivate() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var named []string
	for _, u := range f.seen {
		if strings.Contains(u, "corp.example.com") {
			named = append(named, u)
		}
	}
	return named
}

// liveStdlibVersion is the standard library release the go command on PATH builds with.
func liveStdlibVersion(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOVERSION").Output()
	if err != nil {
		t.Fatalf("go env GOVERSION: %v", err)
	}
	return "v" + strings.TrimPrefix(strings.Fields(string(out))[0], "go")
}

// walkProject runs the driver's local walk over dir on a fresh store.
func walkProject(t *testing.T, dir string, analyseRoot bool) kanonarion.LocalWalkExtractResult {
	t.Helper()
	res, err := openDriver(t).LocalWalkExtract.Run(t.Context(), kanonarion.LocalWalkExtractRequest{
		Dir: dir, AnalyseLocalRoot: analyseRoot, Stages: []string{"license"},
	})
	if err != nil {
		t.Fatalf("LocalWalkExtract.Run: %v", err)
	}
	return res
}

// moduleStatus is the verification status the walk recorded for path, or why it has none.
func moduleStatus(t *testing.T, res kanonarion.LocalWalkExtractResult, path string) string {
	t.Helper()
	node, ok := res.Walk.PerNodeResults[mustCoord(t, path, walkVersion)]
	switch {
	case !ok:
		return "absent from the walk"
	case node.FetchRecord == nil:
		return fmt.Sprintf("no fetch record (%v)", node.Error)
	}
	return string(node.FetchRecord.VerificationStatus)
}

// stdlibVersion is the release the walk's standard-library node names.
func stdlibVersion(res kanonarion.LocalWalkExtractResult) string {
	for _, n := range res.Walk.Graph.Nodes {
		if n.Coordinate.Path() == "stdlib" {
			return n.Coordinate.Version()
		}
	}
	return "absent"
}

// The library's local walk is the CLI's go.mod walk whether or not the
// project's own packages are analysed: a private module is read from the module
// cache against the project's go.sum, that go.sum anchors a public module while
// the checksum database is off, and the standard library is the toolchain's,
// not the go directive's. No request names the private module.
func TestConsumer_LocalWalkReadsTheProjectAsTheCLIDoes(t *testing.T) {
	f := newProjectFixture(t, fullGoSum)
	f.offline(t, "off")
	want := liveStdlibVersion(t)
	for _, analyseRoot := range []bool{false, true} {
		t.Run(fmt.Sprintf("AnalyseLocalRoot=%t", analyseRoot), func(t *testing.T) {
			res := walkProject(t, f.dir, analyseRoot)
			for _, path := range []string{walkPrivate, walkPublic} {
				if got := moduleStatus(t, res, path); got != "VerifiedByGoSum" {
					t.Errorf("%s: %s, want VerifiedByGoSum", path, got)
				}
			}
			if got := stdlibVersion(res); got != want {
				t.Errorf("stdlib@%s, want the toolchain's %s", got, want)
			}
			if got := res.Walk.OverallStatus.String(); got != "succeeded" {
				t.Errorf("walk %s, want succeeded", got)
			}
			if ex := res.Extraction; ex.WalkID == "" || ex.WalkID != res.Walk.ID || !slices.Equal(ex.RequestedStages, []string{"license"}) {
				t.Errorf("extraction over walk %q with stages %q, want walk %q with the requested license stage",
					ex.WalkID, ex.RequestedStages, res.Walk.ID)
			}
		})
	}
	if named := f.namedPrivate(); len(named) != 0 {
		t.Errorf("requests named the private module: %q", named)
	}
}

// The neighbours of that project: without a go.sum, or with one that lacks the
// private module's lines, the private module is refused rather than named to
// the proxy, and the public module is anchored by whatever go.sum lines exist.
func TestConsumer_LocalWalkRefusesAPrivateModuleItsGoSumDoesNotHold(t *testing.T) {
	withoutPrivate := func(sums map[string]downloadedSums) string {
		var kept []string
		for line := range strings.Lines(fullGoSum(sums)) {
			if !strings.HasPrefix(line, walkPrivate+" ") {
				kept = append(kept, line)
			}
		}
		return strings.Join(kept, "")
	}
	for _, tc := range []struct {
		name       string
		goSum      func(map[string]downloadedSums) string
		wantPublic string
	}{
		{"no go.sum", nil, "UnverifiedNoSumDB"},
		{"go.sum without the private module", withoutPrivate, "VerifiedByGoSum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectFixture(t, tc.goSum)
			f.offline(t, "off")
			for _, analyseRoot := range []bool{false, true} {
				res := walkProject(t, f.dir, analyseRoot)
				if got := moduleStatus(t, res, walkPrivate); !strings.HasPrefix(got, "no fetch record") {
					t.Errorf("AnalyseLocalRoot=%t: %s: %s, want no fetch record", analyseRoot, walkPrivate, got)
				}
				if got := moduleStatus(t, res, walkPublic); got != tc.wantPublic {
					t.Errorf("AnalyseLocalRoot=%t: %s: %s, want %s", analyseRoot, walkPublic, got, tc.wantPublic)
				}
				if got := res.Walk.OverallStatus.String(); got != "partial" {
					t.Errorf("AnalyseLocalRoot=%t: walk %s, want partial", analyseRoot, got)
				}
			}
			if named := f.namedPrivate(); len(named) != 0 {
				t.Errorf("requests named the private module: %q", named)
			}
		})
	}
}

// A project inside a go.work workspace walks as one outside it does: the
// private module from the module cache against the project's go.sum.
func TestConsumer_LocalWalkInAWorkspace(t *testing.T) {
	f := newProjectFixture(t, fullGoSum)
	writeFile(t, filepath.Join(f.dir, "go.work"), []byte("go 1.21\n\nuse .\n"))
	f.offline(t, "off")
	want := liveStdlibVersion(t)
	for _, analyseRoot := range []bool{false, true} {
		res := walkProject(t, f.dir, analyseRoot)
		for _, path := range []string{walkPrivate, walkPublic} {
			if got := moduleStatus(t, res, path); got != "VerifiedByGoSum" {
				t.Errorf("AnalyseLocalRoot=%t: %s: %s, want VerifiedByGoSum", analyseRoot, path, got)
			}
		}
		if got := stdlibVersion(res); got != want {
			t.Errorf("AnalyseLocalRoot=%t: stdlib@%s, want the toolchain's %s", analyseRoot, got, want)
		}
	}
	if named := f.namedPrivate(); len(named) != 0 {
		t.Errorf("requests named the private module: %q", named)
	}
}

// A checksum database that fails its first lookup is asked again, as the
// CLI's is, so the public module's record carries the database's answer rather
// than recording it unanswered.
func TestConsumer_LocalWalkRetriesAFailedChecksumLookup(t *testing.T) {
	f := newProjectFixture(t, fullGoSum)
	s := f.sums[walkPublic]
	record := fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", walkPublic, walkVersion, s.Sum, walkPublic, walkVersion, s.GoModSum)
	skey, vkey, err := note.GenerateKey(rand.Reader, "test.sumdb")
	if err != nil {
		t.Fatal(err)
	}
	db := sumdb.NewServer(sumdb.NewTestServer(skey, func(path, version string) ([]byte, error) {
		if path != walkPublic || version != walkVersion {
			return nil, errors.New("not in this database")
		}
		return []byte(record), nil
	}))
	var lookups atomic.Int32
	sumSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/lookup/") && lookups.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "try again") //nolint:errcheck // the status is the answer
			return
		}
		db.ServeHTTP(w, r)
	}))
	t.Cleanup(sumSrv.Close)
	f.offline(t, vkey+" "+sumSrv.URL)

	res := walkProject(t, f.dir, false)
	node := res.Walk.PerNodeResults[mustCoord(t, walkPublic, walkVersion)]
	if node.FetchRecord == nil {
		t.Fatalf("%s has no fetch record: %v", walkPublic, node.Error)
	}
	if got := node.FetchRecord.SumDBCheck; got != "rechecked" {
		t.Errorf("%s: %s, checksum-database leg %q (%s), want rechecked after a retry", walkPublic,
			node.FetchRecord.VerificationStatus, got, node.FetchRecord.VerificationDetail)
	}
	if n := lookups.Load(); n < 2 {
		t.Errorf("the checksum database was asked %d time(s), want a retry after the failure", n)
	}
}
