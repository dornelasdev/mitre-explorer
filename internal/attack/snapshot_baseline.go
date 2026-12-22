package attack

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// DetectionBaseline shows explicit detection paths in one matrix snapshot.
type DetectionBaseline struct {
	Version    string
	Watches    []BaselineWatch
	Paths      [][]string
	LogSources []BaselineLogSource
}

type BaselineWatch struct {
	ID        string
	Kind      string
	Present   bool
	PathCount int
}

type BaselineLogSource struct {
	AnalyticID  string
	ComponentID string
	Source      string
	Channel     string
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
	analyticsInScope := make(map[snapshotKey]struct{})
	for _, path := range snapshotDetectionGraph(s).watchedPaths(watched) {
		baseline.Paths = append(baseline.Paths, path.display(s).IDs)
		if path[2].id != "" {
			analyticsInScope[path[2]] = struct{}{}
		}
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
	baseline.LogSources = baselineLogSources(s, analyticsInScope)
	return baseline, nil
}

func baselineLogSources(s snapshot, inScope map[snapshotKey]struct{}) []BaselineLogSource {
	seen := make(map[BaselineLogSource]struct{})
	var result []BaselineLogSource
	for key := range inScope {
		analytic := s.objects[key].fields.(Analytic)
		for _, source := range analytic.LogSources {
			ref := s.references[snapshotReferenceKey{source: key, target: "data-component", reference: source.DataComponentRef}]
			if ref.TargetID == "" {
				continue
			}
			row := BaselineLogSource{
				AnalyticID: analytic.ID, ComponentID: ref.TargetID,
				Source: strings.TrimSpace(source.Name), Channel: strings.TrimSpace(source.Channel),
			}
			canonical := row
			canonical.Source = strings.ToLower(row.Source)
			canonical.Channel = strings.ToLower(row.Channel)
			if _, found := seen[canonical]; !found {
				seen[canonical] = struct{}{}
				result = append(result, row)
			}
		}
	}
	slices.SortFunc(result, func(a, b BaselineLogSource) int {
		return cmp.Or(cmp.Compare(a.AnalyticID, b.AnalyticID), cmp.Compare(a.ComponentID, b.ComponentID),
			cmp.Compare(a.Source, b.Source), cmp.Compare(a.Channel, b.Channel))
	})
	return result
}
