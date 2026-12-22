package composition

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"code.eitanity.com/kanonarion/internal/adapters/childproc"
	"code.eitanity.com/kanonarion/internal/adapters/goenv"
	mcproxy "code.eitanity.com/kanonarion/internal/adapters/proxy/modcache"
	privateproxy "code.eitanity.com/kanonarion/internal/adapters/proxy/private"
	fetchsumdb "code.eitanity.com/kanonarion/internal/adapters/sumdb/gosum"
	gosumfile "code.eitanity.com/kanonarion/internal/adapters/sumdb/gosumfile"
	sumdbretry "code.eitanity.com/kanonarion/internal/adapters/sumdb/retrying"
	fetchapp "code.eitanity.com/kanonarion/internal/fetch/application"
	fetchports "code.eitanity.com/kanonarion/internal/fetch/ports"
)

// The CLI's project walks and the library driver's build their fetches from
// these functions, so the two read a project's go.sum, its private modules and
// the checksum database the same way.

// NewSumDB is the checksum-database client a network fetch verifies against,
// cached under cacheDir. A transient lookup failure is retried before it can
// weaken a module's record; a policy answer returns on the first attempt.
func NewSumDB(env *goenv.Env, cacheDir string, logger *slog.Logger) (fetchports.SumDBClient, error) {
	client, err := fetchsumdb.New(env, cacheDir)
	if err != nil {
		return nil, fmt.Errorf("creating checksum-database client: %w", err)
	}
	return sumdbretry.New(client, logger), nil
}

// ProjectGoSum is the go.sum beside dir's go.mod, or "" when there is none.
func ProjectGoSum(dir string) string {
	goSum := filepath.Join(dir, "go.sum")
	if _, err := os.Stat(goSum); err != nil {
		return ""
	}
	return goSum
}

// PrivateRoute sends every module GOPRIVATE/GONOPROXY names to the module
// cache, where the go command fetches it as the user, so no proxy ever sees its
// path. goSum is the project's; without a pattern the proxy is unchanged.
func PrivateRoute(env *goenv.Env, proxy fetchports.ModuleProxy, goBinary, goSum string, logger *slog.Logger) fetchports.ModuleProxy {
	if !env.HasNoProxyPatterns() {
		return proxy
	}
	return privateproxy.New(proxy, env.NoProxy, func(ctx context.Context) (fetchports.ModuleProxy, error) {
		dir, err := goEnvGOMODCACHE(ctx)
		if err != nil {
			return nil, err
		}
		return mcproxy.New(dir, goBinary, filepath.Dir(goSum), logger), nil
	})
}

// ProjectGoSumAnchor layers goSum on fetchUC's network path as an offline
// integrity anchor beside the checksum database. An empty goSum leaves fetchUC
// unchanged.
func ProjectGoSumAnchor(fetchUC *fetchapp.FetchModuleUseCase, goSum string, logger *slog.Logger) (*fetchapp.FetchModuleUseCase, error) {
	if goSum == "" {
		return fetchUC, nil
	}
	gsClient, err := gosumfile.New(goSum, logger)
	if err != nil {
		return nil, fmt.Errorf("loading project go.sum for verification: %w", err)
	}
	return fetchUC.WithProjectGoSum(gsClient), nil
}

// PrivateModules anchors the modules PrivateRoute sends to the module cache on
// goSum, or refuses them when goSum is empty. Without a private pattern fetchUC
// is unchanged.
func PrivateModules(env *goenv.Env, fetchUC *fetchapp.FetchModuleUseCase, goSum string, logger *slog.Logger) (*fetchapp.FetchModuleUseCase, error) {
	if !env.HasNoProxyPatterns() {
		return fetchUC, nil
	}
	var anchor fetchports.SumDBClient
	if goSum != "" {
		gsClient, err := gosumfile.New(goSum, logger)
		if err != nil {
			return nil, fmt.Errorf("loading project go.sum for private modules: %w", err)
		}
		anchor = gsClient
	}
	return fetchUC.WithPrivateModules(env.NoProxy, anchor), nil
}

// goEnvGOMODCACHE is the module cache the go command on PATH reports.
func goEnvGOMODCACHE(ctx context.Context) (string, error) {
	cmd := childproc.CommandContext(ctx, "go", "env", "GOMODCACHE") // #nosec G204 -- fixed, argument-free go invocation
	if cmd.Err != nil {
		return "", errors.New("go toolchain not found on PATH: required to resolve GOMODCACHE")
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("go env GOMODCACHE: %s", msg)
		}
		return "", fmt.Errorf("go env GOMODCACHE: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}
