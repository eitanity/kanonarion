package application_test

import (
	"context"
	"net"
	"strings"
	"testing"

	"code.eitanity.com/kanonarion/internal/coordinate/coordinatetest"
	"code.eitanity.com/kanonarion/internal/fetch/application"
	domain2 "code.eitanity.com/kanonarion/internal/fetch/domain"
	"code.eitanity.com/kanonarion/internal/fetch/fetchtest"
	"code.eitanity.com/kanonarion/internal/fetch/ports"
)

// TestExecute_SkipVCSVerifyReachesNothing: a skipped git leg starts no git and
// looks no host up, whatever the proxy said about the module's origin, and the
// record says the leg was skipped rather than why it would have fallen short.
func TestExecute_SkipVCSVerifyReachesNothing(t *testing.T) {
	const (
		originURL = "https://git.example.com/team/lib"
		commit    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	for _, tc := range []struct {
		name, path, version, origin string
		hosts                       []string
		wantURL, wantRef, wantHash  string
		wantRefusal                 string
	}{
		{name: "proxy supplies an origin", path: "example.com/team/lib", version: "v1.0.0", origin: originURL,
			wantURL: originURL, wantHash: commit},
		{name: "proxy supplies none", path: "corp.example.com/team/lib", version: "v1.0.0",
			wantURL: "https://corp.example.com/team/lib", wantRef: "refs/tags/v1.0.0"},
		{name: "pseudo-version with no origin", path: "corp.example.com/team/lib", version: "v0.0.0-20240101000000-abcdefabcdef",
			wantURL: "https://corp.example.com/team/lib", wantHash: "abcdefabcdef"},
		{name: "nothing can be inferred", path: "example.com", version: "v1.0.0"},
		{name: "inferred host off the policy's list", path: "corp.example.com/team/lib", version: "v1.0.0", hosts: []string{"github.com"}},
		{name: "origin off the policy's list", path: "corp.example.com/team/lib", version: "v1.0.0", origin: originURL,
			hosts: []string{"github.com"}, wantRefusal: "is not on the VCS allowlist"},
		{name: "origin on a private address", path: "corp.example.com/team/lib", version: "v1.0.0", origin: "https://10.0.0.7/team/lib",
			wantURL: "https://corp.example.com/team/lib", wantRef: "refs/tags/v1.0.0", wantRefusal: "not a public address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coord := coordinatetest.MustNew(tc.path, tc.version)
			proxy := &fakeProxy{}
			if tc.origin != "" {
				proxy = proxyWithOrigin(coord, tc.origin)
			}
			vcs := &countingVCS{}
			var lookups []string
			uc := newUseCaseWithSumDB(proxy, vcs, newFakeBlob(), newFakeFacts(), availableSumDB(fetchtest.H1("fakehash=="))).
				WithHostResolver(func(_ context.Context, host string) ([]net.IP, error) {
					lookups = append(lookups, host)
					return []net.IP{net.ParseIP("140.82.121.4")}, nil
				})
			req := application.FetchRequest{Coordinate: coord, SkipVCSVerify: true}
			if tc.hosts != nil {
				req.VCSHosts = mustAllowlist(t, tc.hosts...)
			}
			res, err := uc.Execute(context.Background(), req)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if r, c := vcs.resolved.Load(), vcs.checkouts.Load(); r != 0 || c != 0 {
				t.Errorf("git resolved %d tags and made %d checkouts, want none", r, c)
			}
			if len(lookups) != 0 {
				t.Errorf("looked up %v, want no lookup", lookups)
			}
			rec := res.Record
			assertSkippedLeg(t, rec, tc.wantRefusal)
			if rec.GitURL != tc.wantURL || rec.GitRef != tc.wantRef || rec.GitCommitHash != tc.wantHash {
				t.Errorf("git reference = %q %q %q, want %q %q %q", rec.GitURL, rec.GitRef, rec.GitCommitHash, tc.wantURL, tc.wantRef, tc.wantHash)
			}
		})
	}
}

// assertSkippedLeg checks the record states a skipped git leg and nothing about
// why it would have fallen short, after the refusal of an untrusted origin when
// there was one.
func assertSkippedLeg(t *testing.T, rec domain2.CompositeRecord, refusal string) {
	t.Helper()
	const skipped = "VCS cross-verification skipped"
	if rec.VerificationStatus != string(domain2.VerifiedBySumDBOnly) || rec.VCSCheck != string(domain2.LegAbsent) {
		t.Errorf("status %q, VCS leg %q; want %q and an absent leg", rec.VerificationStatus, rec.VCSCheck, domain2.VerifiedBySumDBOnly)
	}
	if refusal == "" && rec.VerificationDetail != skipped {
		t.Errorf("detail = %q, want %q", rec.VerificationDetail, skipped)
	}
	if !strings.HasSuffix(rec.VerificationDetail, skipped) || !strings.Contains(rec.VerificationDetail, refusal) {
		t.Errorf("detail = %q, want the refusal %q and then %q", rec.VerificationDetail, refusal, skipped)
	}
}

// TestExecute_WithoutSkipBothStepsRun is the control: the counters above see the
// lookup and the tag resolution when the leg is asked for.
func TestExecute_WithoutSkipBothStepsRun(t *testing.T) {
	withOrigin := coordinatetest.MustNew("example.com/team/lib", "v1.0.0")
	without := coordinatetest.MustNew("corp.example.com/team/lib", "v1.0.0")
	proxy := proxyWithOrigin(withOrigin, "https://git.example.com/team/lib")
	proxy.infos[without.String()] = ports.ModuleInfo{Version: without.Version()}
	vcs := &countingVCS{}
	lookups := 0
	uc := newUseCaseWithSumDB(proxy, vcs, newFakeBlob(), newFakeFacts(), availableSumDB(fetchtest.H1("fakehash=="))).
		WithHostResolver(func(context.Context, string) ([]net.IP, error) {
			lookups++
			return []net.IP{net.ParseIP("140.82.121.4")}, nil
		})
	for _, req := range []application.FetchRequest{{Coordinate: withOrigin}, {Coordinate: without}} {
		if _, err := uc.Execute(context.Background(), req); err != nil {
			t.Fatalf("Execute: %v", err)
		}
	}
	if lookups != 1 || vcs.resolved.Load() != 1 || vcs.checkouts.Load() == 0 {
		t.Errorf("lookups %d, tags resolved %d, checkouts %d; want 1, 1 and some", lookups, vcs.resolved.Load(), vcs.checkouts.Load())
	}
}
