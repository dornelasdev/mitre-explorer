package attack

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// DetectionBaseline shows explicit detection paths in one matrix snapshot.
type DetectionBaseline struct {
	Version string
	Watches []BaselineWatch
	Paths   [][]string
}

type BaselineWatch struct {
	ID        string
	Kind      string
	Present   bool
	PathCount int
}

// SnapshotDetectionBaseline reads a local raw bundle, without consulting the
// cache or inferring any detection coverage.
func SnapshotDetectionBaseline(path, domain string, techniques, analytics []string) (DetectionBaseline, error) {
	s, err := readSnapshot(path, domain)
	if err != nil {
		return DetectionBaseline{}, fmt.Errorf("snapshot %q: %w", path, err)
	}
	watched := detectionWatchSet(techniques, analytics)
	baseline := DetectionBaseline{Version: s.version}
	counts := make(map[snapshotKey]int, len(watched))
	for _, path := range snapshotDetectionGraph(s).watchedPaths(watched) {
		baseline.Paths = append(baseline.Paths, path.display(s).IDs)
		for _, node := range path {
			if _, found := watched[node]; found {
				counts[node]++
			}
		}
	}
	for key := range watched {
		object, present := s.objects[key]
		id := strings.ToUpper(key.id)
		if present {
			id = object.id
		}
		baseline.Watches = append(baseline.Watches, BaselineWatch{
			ID: id, Kind: key.kind, Present: present, PathCount: counts[key],
		})
	}
	slices.SortFunc(baseline.Watches, func(a, b BaselineWatch) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
	})
	return baseline, nil
}
