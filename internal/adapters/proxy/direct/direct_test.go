package direct_test

import (
	"archive/zip"
	"bytes"
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	proxyadapter "code.eitanity.com/kanonarion/internal/adapters/proxy/direct"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
)

func fakeInfoJSON(t *testing.T, version string, origin *struct {
	VCS, URL, Ref, Hash string
}) []byte {
	t.Helper()
	type infoOrigin struct {
		VCS  string `json:"VCS,omitempty"`
		URL  string `json:"URL,omitempty"`
		Ref  string `json:"Ref,omitempty"`
		Hash string `json:"Hash,omitempty"`
	}
	type info struct {
		Version string      `json:"Version"`
		Time    time.Time   `json:"Time"`
		Origin  *infoOrigin `json:"Origin,omitempty"`
	}
	v := info{Version: version, Time: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	if origin != nil {
		v.Origin = &infoOrigin{VCS: origin.VCS, URL: origin.URL, Ref: origin.Ref, Hash: origin.Hash}
	}
	b, merr := json.Marshal(v)
	if merr != nil {
		t.Fatalf("encoding the fake .info: %v", merr)
	}
	return b
}

// createMinimalZip builds a valid module zip with a single go.mod entry.
func createMinimalZip(t *testing.T, modPath, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entry := fmt.Sprintf("%s@%s/go.mod", modPath, version)
	f, err := zw.Create(entry)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := fmt.Fprintf(f, "module %s\n\ngo 1.21\n", modPath); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func setupFakeProxy(t *testing.T, modPath, version, goModContent string, origin *struct {
	VCS, URL, Ref, Hash string
}) *httptest.Server {
	t.Helper()
	zipData := createMinimalZip(t, modPath, version)
	infoJSON := fakeInfoJSON(t, version, origin)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case matchSuffix(r.URL.Path, ".info"):
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(infoJSON); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case matchSuffix(r.URL.Path, ".ziphash"):
			// proxy's claimed hash (not trusted; we compute our own)
			if _, err := fmt.Fprint(w, "h1:placeholder==\n"); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case matchSuffix(r.URL.Path, ".mod"):
			if _, err := fmt.Fprint(w, goModContent); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case matchSuffix(r.URL.Path, ".zip"):
			w.Header().Set("Content-Type", "application/zip")
			if _, err := w.Write(zipData); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux)
}

func matchSuffix(path, suffix string) bool {
	return len(path) > len(suffix) && path[len(path)-len(suffix):] == suffix
}

func TestProxy_Info(t *testing.T) {
	srv := setupFakeProxy(t, "github.com/gorilla/mux", "v1.8.1",
		"module github.com/gorilla/mux\n\ngo 1.13\n",
		&struct{ VCS, URL, Ref, Hash string }{
			VCS: "git", URL: "https://github.com/gorilla/mux", Ref: "refs/tags/v1.8.1", Hash: "aabbcc",
		})
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true) // insecure: httptest uses http://
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("github.com/gorilla/mux", "v1.8.1")

	info, err := p.Info(context.Background(), coord)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Version != "v1.8.1" {
		t.Errorf("Version = %q", info.Version)
	}
	if info.Origin == nil {
		t.Fatal("Origin is nil")
	}
	if info.Origin.URL != "https://github.com/gorilla/mux" {
		t.Errorf("Origin.URL = %q", info.Origin.URL)
	}
}

func TestProxy_Download(t *testing.T) {
	modPath, version := "github.com/gorilla/mux", "v1.8.1"
	goModContent := fmt.Sprintf("module %s\n\ngo 1.13\n", modPath)
	srv := setupFakeProxy(t, modPath, version, goModContent, nil)
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew(modPath, version)

	dl, err := p.Download(context.Background(), coord)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	defer func() {
		if err := dl.Zip.Close(); err != nil {
			t.Errorf("Zip.Close: %v", err)
		}
	}()
	defer func() {
		if err := dl.GoMod.Close(); err != nil {
			t.Errorf("GoMod.Close: %v", err)
		}
	}()

	// Hash must be computed from bytes; algorithm is always "h1".
	if dl.ZipHash.Algorithm() != "h1" || dl.ZipHash.Value() == "" {
		t.Errorf("ZipHash = %v, want non-empty h1 hash", dl.ZipHash)
	}
	if dl.GoModHash.Algorithm() != "h1" || dl.GoModHash.Value() == "" {
		t.Errorf("GoModHash = %v, want non-empty h1 hash", dl.GoModHash)
	}
}

func TestProxy_DownloadGoMod_FetchesOnlyGoMod(t *testing.T) {
	modPath, version := "github.com/gorilla/mux", "v1.8.1"
	goModContent := fmt.Sprintf("module %s\n\ngo 1.13\n", modPath)

	var zipHits, modHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case matchSuffix(r.URL.Path, ".mod"):
			modHits++
			if _, err := fmt.Fprint(w, goModContent); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case matchSuffix(r.URL.Path, ".zip"):
			zipHits++
			http.Error(w, "go.mod-only path must not fetch the zip", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew(modPath, version)

	dl, err := p.DownloadGoMod(context.Background(), coord)
	if err != nil {
		t.Fatalf("DownloadGoMod: %v", err)
	}
	defer func() {
		if err := dl.GoMod.Close(); err != nil {
			t.Errorf("GoMod.Close: %v", err)
		}
	}()

	if zipHits != 0 {
		t.Errorf("zip endpoint was hit %d times; the go.mod-only path must never fetch the zip", zipHits)
	}
	if modHits != 1 {
		t.Errorf(".mod endpoint hit %d times, want 1", modHits)
	}
	if dl.GoModHash.Algorithm() != "h1" || dl.GoModHash.Value() == "" {
		t.Errorf("GoModHash = %v, want non-empty h1 hash", dl.GoModHash)
	}
	body, rerr := io.ReadAll(dl.GoMod)
	if rerr != nil {
		t.Fatalf("reading go.mod: %v", rerr)
	}
	if string(body) != goModContent {
		t.Errorf("go.mod bytes = %q, want %q", body, goModContent)
	}
}

func TestProxy_InsecureRefused(t *testing.T) {
	// direct.New returns error if URL is http and insecure=false.
	// We need to bypass New's check to test get's check if possible,
	// or just be happy that New also checks it.
	_, err := proxyadapter.New(goenv.New(), "http://example.com", false)
	if !errors.Is(err, proxyadapter.ErrPlainHTTP) || strings.Contains(err.Error(), "--") {
		t.Errorf("expected error from New for plain HTTP, got: %v", err)
	}
}

func TestProxy_NotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("example.com/foo", "v1.0.0")
	_, err = p.Info(context.Background(), coord)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not found error, got: %v", err)
	}
}

func TestProxy_ErrorResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("example.com/foo", "v1.0.0")
	_, err = p.Info(context.Background(), coord)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("expected 500 error, got: %v", err)
	}
}

func TestResolveProxy(t *testing.T) {
	tests := []struct {
		name    string
		goproxy string
		want    string
		wantErr error
	}{
		{"unset falls back to the default proxy", "", "https://proxy.golang.org", nil},
		{"a URL is used as given", "https://custom.proxy", "https://custom.proxy", nil},
		{"the first entry wins", "https://custom.proxy,direct", "https://custom.proxy", nil},
		{"pipe separates entries too", "https://custom.proxy|https://other.proxy", "https://custom.proxy", nil},
		// The two values whose meaning is "do not use a proxy" must never
		// resolve to one.
		{"direct refuses", "direct", "", proxyadapter.ErrProxyDirectUnsupported},
		{"off refuses", "off", "", proxyadapter.ErrProxyOff},
		{"off terminates the chain", "off,https://custom.proxy", "", proxyadapter.ErrProxyOff},
		{"direct first refuses even with a proxy behind it", "direct|https://custom.proxy", "", proxyadapter.ErrProxyDirectUnsupported},
		{"whitespace does not disguise off", "  off  ", "", proxyadapter.ErrProxyOff},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOPROXY", tt.goproxy)
			got, err := proxyadapter.NewProxyForTest().ResolveProxy()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("resolveProxy() error = %v, want %v", err, tt.wantErr)
				}
				if got != "" {
					t.Errorf("resolveProxy() returned %q alongside a refusal", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveProxy(): %v", err)
			}
			if got != tt.want {
				t.Errorf("resolveProxy() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProxy_DownloadLimit(t *testing.T) {
	oldMax := proxyadapter.MaxZipBytes
	proxyadapter.MaxZipBytes = 1024
	defer func() { proxyadapter.MaxZipBytes = oldMax }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".mod") {
			_, _ = fmt.Fprint(w, "module test\n")
			return
		}
		// Return more than MaxZipBytes
		data := make([]byte, 2048)
		_, _ = w.Write(data) //nolint:errcheck // the client stops reading at its limit
	}))
	defer srv.Close()

	p, err := proxyadapter.New(goenv.New(), srv.URL, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("example.com/too-big", "v1.0.0")
	_, err = p.Download(context.Background(), coord)
	if err == nil || !strings.Contains(err.Error(), "exceeds 0 MB limit") {
		t.Errorf("expected limit error, got: %v", err)
	}
}
