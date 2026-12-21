package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"code.eitanity.com/kanonarion/internal/vuln/domain"
	"code.eitanity.com/kanonarion/internal/vuln/ports"
)

// osvListing is the advisory as a listing reads it. It is separate from
// osvAdvisory so the fields only a listing shows cannot reach what a scan
// records.
type osvListing struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Aliases          []string       `json:"aliases"`
	Published        time.Time      `json:"published"`
	Modified         time.Time      `json:"modified"`
	Withdrawn        *time.Time     `json:"withdrawn"`
	References       []osvReference `json:"references"`
	DatabaseSpecific struct {
		ReviewStatus string `json:"review_status"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges            []osvRange `json:"ranges"`
		EcosystemSpecific struct {
			Imports []struct {
				Path    string   `json:"path"`
				Symbols []string `json:"symbols"`
				GOOS    []string `json:"goos"`
				GOARCH  []string `json:"goarch"`
			} `json:"imports"`
			CustomRanges []osvRange `json:"custom_ranges"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// SnapshotAdvisories decodes every ID/<id>.json entry of a stored snapshot.
// The bytes come through the same store read the scans use, which refuses a
// snapshot that does not hash to its seal; an entry that cannot be decoded
// fails the whole read rather than shortening the list.
func (d *Database) SnapshotAdvisories(ctx context.Context, identity domain.DatabaseSnapshot) ([]domain.Advisory, error) {
	snapshot, err := d.openSnapshot(ctx, identity)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(snapshot.files))
	for name := range snapshot.files {
		if strings.HasPrefix(name, "ID/") && strings.HasSuffix(name, ".json") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := make([]domain.Advisory, 0, len(names))
	for _, name := range names {
		data, rerr := readZipFile(snapshot.files[name], maxAdvisoryBytes)
		if rerr != nil {
			return nil, fmt.Errorf("stored snapshot %s: %w", identity.String(), rerr)
		}
		adv, derr := decodeListing(data)
		if derr != nil {
			return nil, fmt.Errorf("stored snapshot %s: %s: %w", identity.String(), name, derr)
		}
		out = append(out, adv)
	}
	return out, nil
}

// decodeListing projects one advisory document onto the domain read model.
func decodeListing(data []byte) (domain.Advisory, error) {
	var l osvListing
	if err := json.Unmarshal(data, &l); err != nil {
		return domain.Advisory{}, fmt.Errorf("unmarshal advisory: %w", err)
	}
	if l.ID == "" {
		return domain.Advisory{}, fmt.Errorf("advisory has no id")
	}
	adv := domain.Advisory{
		ID:           l.ID,
		Aliases:      distinct(l.Aliases),
		Published:    l.Published.UTC(),
		Modified:     l.Modified.UTC(),
		ReviewStatus: l.DatabaseSpecific.ReviewStatus,
		Summary:      l.Summary,
		Details:      l.Details,
		References:   advisoryReferences(l.References),
	}
	if l.Withdrawn != nil {
		w := l.Withdrawn.UTC()
		adv.Withdrawn = &w
	}
	for _, a := range l.Affected {
		m := domain.AdvisoryModule{
			Module:       a.Package.Name,
			Ranges:       listingRanges(a.Ranges),
			CustomRanges: listingRanges(a.EcosystemSpecific.CustomRanges),
		}
		for _, imp := range a.EcosystemSpecific.Imports {
			m.Packages = append(m.Packages, domain.AdvisoryPackage{
				Path:      imp.Path,
				Functions: distinct(imp.Symbols),
				GOOS:      imp.GOOS,
				GOARCH:    imp.GOARCH,
			})
		}
		adv.Affected = append(adv.Affected, m)
	}
	return adv, nil
}

// listingRanges copies OSV ranges onto the domain shape, nil kept as nil.
func listingRanges(rs []osvRange) []domain.AdvisoryRange {
	if rs == nil {
		return nil
	}
	out := make([]domain.AdvisoryRange, 0, len(rs))
	for _, r := range rs {
		dr := domain.AdvisoryRange{Type: r.Type}
		for _, e := range r.Events {
			dr.Events = append(dr.Events, domain.AdvisoryEvent{Introduced: e.Introduced, Fixed: e.Fixed})
		}
		out = append(out, dr)
	}
	return out
}

// distinct drops repeats and keeps first-seen order: the database lists some
// CVEs twice, and a listing that repeated them would count one id as two.
func distinct(in []string) []string {
	if in == nil {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var _ ports.AdvisoryReader = (*Database)(nil)
