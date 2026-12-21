package direct_test

import (
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	"context"
	"testing"

	proxyadapter "code.eitanity.com/kanonarion/internal/adapters/proxy/direct"
	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
)

func TestNew_GOPROXY_CommaSeparated(t *testing.T) {
	srv := setupFakeProxy(t, "example.com/m", "v1.0.0", "module example.com/m\n", nil)
	defer srv.Close()

	// GOPROXY with multiple entries — should use the first (HTTP, so insecure=true).
	t.Setenv("GOPROXY", srv.URL+",https://proxy.golang.org,direct")
	p, err := proxyadapter.New(goenv.New(), "", true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("example.com/m", "v1.0.0")
	if _, err := p.Info(context.Background(), coord); err != nil {
		t.Fatalf("Info through the first GOPROXY entry: %v", err)
	}
}

func TestProxy_InvalidURL(t *testing.T) {
	// Nothing listening at this address; connection refused.
	p, err := proxyadapter.New(goenv.New(), "http://127.0.0.1:1", true) // insecure=true for http scheme
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	coord := coordinatetest.MustNew("example.com/m", "v1.0.0")
	if _, err := p.Info(context.Background(), coord); err == nil {
		t.Error("expected connection refused error")
	}
}
