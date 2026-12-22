package attack

import (
	"cmp"
	"fmt"
	"slices"
)

// SnapshotImpact lists changes to explicit detection paths in a watched scope.
type SnapshotImpact struct {
	FromVersion          string
	ToVersion            string
	Added                []DetectionPath
	Removed              []DetectionPath
	Changed              []DetectionPath
	UnresolvedReferences []ScopedSnapshotReference
	ResolvedComponents   []ScopedSnapshotComponent
}

type DetectionPath struct {
	IDs           []string
	ChangedLinks  []DetectionLink
	ObjectChanges []SnapshotChange
	MappingChange *SnapshotMappingChange
	// EvidenceRevision records changed values without exposing their contents.
	EvidenceRevision string
}

type DetectionLink struct {
	FromID string
	ToID   string
}

// pathKey stores nodes in technique, strategy, analytic, component order.
// An incomplete path has empty slots at the start or end.
type pathKey [4]snapshotKey

type detectionGraph map[snapshotKey]map[snapshotKey]struct{}

// CompareDetectionImpact traces watched techniques and analytics in two local
// snapshots. It does not infer coverage or consult telemetry declarations.
func CompareDetectionImpact(from, to, domain string, techniques, analytics []string) (SnapshotImpact, error) {
	before, after, err := readSnapshotPair(from, to, domain)
	if err != nil {
		return SnapshotImpact{}, err
	}
	watched := detectionWatchSet(techniques, analytics)
	diff := compareSnapshots(before, after)
	changedObjects := make(map[snapshotKey]SnapshotChange, len(diff.Changed))
	for _, change := range diff.Changed {
		changedObjects[snapshotObjectKey(change.Kind, change.ID)] = change
	}
	changedMappings := make(map[[2]snapshotKey]SnapshotMappingChange)
	for _, change := range diff.ChangedMappings {
		if change.Type == "detects" && change.SourceKind == "detection" && change.TargetKind == "technique" {
			changedMappings[[2]snapshotKey{
				snapshotObjectKey("technique", change.TargetID),
				snapshotObjectKey("detection", change.SourceID),
			}] = change
		}
	}

	oldGraph, newGraph := snapshotDetectionGraph(before), snapshotDetectionGraph(after)
	oldPaths, newPaths := oldGraph.watchedPaths(watched), newGraph.watchedPaths(watched)
	impact := SnapshotImpact{FromVersion: diff.FromVersion, ToVersion: diff.ToVersion}
	impact.UnresolvedReferences, impact.ResolvedComponents = snapshotImpactContext(before, after, oldGraph, newGraph, watched)
	for _, path := range newPaths {
		if links := oldGraph.missingLinks(path, after); len(links) != 0 {
			row := path.display(after)
			row.ChangedLinks = links
			impact.Added = append(impact.Added, row)
		} else if _, found := slices.BinarySearchFunc(oldPaths, path, comparePathKey); found {
			var changes []SnapshotChange
			for _, node := range path {
				if change, found := changedObjects[node]; found {
					changes = append(changes, change)
				}
			}
			mapping, changed := changedMappings[[2]snapshotKey{path[0], path[1]}]
			if len(changes) > 0 || changed {
				row := path.display(after)
				row.ObjectChanges = changes
				if changed {
					row.MappingChange = &mapping
				}
				row.EvidenceRevision, err = pathEvidenceRevision(before, after, path, row)
				if err != nil {
					return SnapshotImpact{}, fmt.Errorf("encode detection path evidence: %w", err)
				}
				impact.Changed = append(impact.Changed, row)
			}
		}
	}
	for _, path := range oldPaths {
		if links := newGraph.missingLinks(path, before); len(links) != 0 {
			row := path.display(before)
			row.ChangedLinks = links
			impact.Removed = append(impact.Removed, row)
		}
	}
	return impact, nil
}

func detectionWatchSet(techniques, analytics []string) map[snapshotKey]struct{} {
	watched := make(map[snapshotKey]struct{}, len(techniques)+len(analytics))
	for _, id := range techniques {
		watched[snapshotObjectKey("technique", id)] = struct{}{}
	}
	for _, id := range analytics {
		watched[snapshotObjectKey("analytic", id)] = struct{}{}
	}
	return watched
}

func snapshotDetectionGraph(s snapshot) detectionGraph {
	graph := make(detectionGraph)
	add := func(from, to snapshotKey) {
		if graph[from] == nil {
			graph[from] = make(map[snapshotKey]struct{})
		}
		graph[from][to] = struct{}{}
	}
	for edge := range s.mappings {
		if edge.kind == "detects" && edge.source.kind == "detection" && edge.target.kind == "technique" {
			// Walk from the detected technique back to its detection strategy.
			add(edge.target, edge.source)
		}
	}
	for key, ref := range s.references {
		if ref.TargetID != "" {
			add(key.source, snapshotObjectKey(key.target, ref.TargetID))
		}
	}
	return graph
}

func (graph detectionGraph) watchedPaths(watched map[snapshotKey]struct{}) []pathKey {
	incoming := make(map[snapshotKey]bool)
	for _, targets := range graph {
		for node := range targets {
			incoming[node] = true
		}
	}
	var paths []pathKey
	// Edges only connect adjacent layers, so a path has at most three links.
	var walk func(pathKey, int, bool)
	walk = func(path pathKey, layer int, inScope bool) {
		node := path[layer]
		_, isWatched := watched[node]
		inScope = inScope || isWatched
		if len(graph[node]) == 0 && inScope {
			paths = append(paths, path)
		}
		for next := range graph[node] {
			path[layer+1] = next
			walk(path, layer+1, inScope)
		}
	}
	for root := range graph {
		if incoming[root] {
			continue
		}
		var path pathKey
		switch root.kind {
		case "technique":
			path[0] = root
			walk(path, 0, false)
		case "detection":
			path[1] = root
			walk(path, 1, false)
		case "analytic":
			path[2] = root
			walk(path, 2, false)
		}
	}
	slices.SortFunc(paths, comparePathKey)
	return paths
}

func comparePathKey(a, b pathKey) int {
	for i := range a {
		if order := cmp.Compare(a[i].id, b[i].id); order != 0 {
			return order
		}
	}
	return 0
}

func (graph detectionGraph) missingLinks(path pathKey, source snapshot) []DetectionLink {
	// A shorter path exposed by a removed link is not itself newly added.
	var links []DetectionLink
	for i := 1; i < len(path); i++ {
		if path[i-1].id != "" && path[i].id != "" {
			if _, found := graph[path[i-1]][path[i]]; !found {
				links = append(links, DetectionLink{FromID: source.objects[path[i-1]].id, ToID: source.objects[path[i]].id})
			}
		}
	}
	return links
}

func (path pathKey) display(s snapshot) DetectionPath {
	var row DetectionPath
	for _, node := range path {
		if node.id != "" {
			row.IDs = append(row.IDs, s.objects[node].id)
		}
	}
	return row
}
