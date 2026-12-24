package attack

import (
	"cmp"
	"slices"
)

// SnapshotPresence identifies the sides of the comparison where an observation
// applies, not when it first occurred.
type SnapshotPresence struct {
	Before bool
	After  bool
}

type ScopedSnapshotReference struct {
	SnapshotReference
	SnapshotPresence
	// NewlyUnresolved is relative to the old bundle, even if the source was
	// outside the watched scope there.
	NewlyUnresolved bool
}

type ScopedSnapshotComponent struct {
	ID string
	SnapshotPresence
}

func snapshotImpactContext(before, after snapshot, oldGraph, newGraph detectionGraph, watched map[snapshotKey]struct{}) ([]ScopedSnapshotReference, []ScopedSnapshotComponent) {
	unresolved := make(map[snapshotReferenceKey]ScopedSnapshotReference)
	components := make(map[snapshotKey]ScopedSnapshotComponent)
	addContext := func(current, other snapshot, graph detectionGraph, isBefore bool) {
		reachable := graph.reachableFrom(watched)
		for key, ref := range current.references {
			_, sourceInScope := reachable[key.source]
			if ref.TargetID != "" {
				if key.target != "data-component" || !sourceInScope {
					continue
				}
				target := snapshotObjectKey(key.target, ref.TargetID)
				component := components[target]
				component.ID = ref.TargetID
				component.SnapshotPresence.mark(isBefore)
				components[target] = component
				continue
			}
			// A watched analytic can stop resolving in one snapshot. Keep its
			// unresolved reference in scope using the other snapshot's ID.
			otherRef, existed := other.references[key]
			ref.TargetID = otherRef.TargetID
			_, targetWatched := watched[snapshotObjectKey(key.target, ref.TargetID)]
			_, rawTargetWatched := watched[snapshotObjectKey(key.target, ref.Reference)]
			if !sourceInScope && !targetWatched && !rawTargetWatched {
				continue
			}
			item := unresolved[key]
			item.SnapshotReference = ref
			item.SnapshotPresence.mark(isBefore)
			if !isBefore {
				item.NewlyUnresolved = !existed || otherRef.TargetID != ""
			}
			unresolved[key] = item
		}
	}
	addContext(before, after, oldGraph, true)
	addContext(after, before, newGraph, false)

	var references []ScopedSnapshotReference
	for _, ref := range unresolved {
		references = append(references, ref)
	}
	slices.SortFunc(references, func(a, b ScopedSnapshotReference) int {
		return cmp.Or(cmp.Compare(a.SourceID, b.SourceID), cmp.Compare(a.TargetKind, b.TargetKind), cmp.Compare(a.Reference, b.Reference))
	})
	var resolved []ScopedSnapshotComponent
	for _, component := range components {
		resolved = append(resolved, component)
	}
	slices.SortFunc(resolved, func(a, b ScopedSnapshotComponent) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return references, resolved
}

func (presence *SnapshotPresence) mark(before bool) {
	if before {
		presence.Before = true
	} else {
		presence.After = true
	}
}

func (graph detectionGraph) reachableFrom(watched map[snapshotKey]struct{}) map[snapshotKey]struct{} {
	reachable := make(map[snapshotKey]struct{})
	var visit func(snapshotKey)
	visit = func(node snapshotKey) {
		if _, seen := reachable[node]; seen {
			return
		}
		reachable[node] = struct{}{}
		for next := range graph[node] {
			visit(next)
		}
	}
	for node := range watched {
		visit(node)
	}
	return reachable
}
