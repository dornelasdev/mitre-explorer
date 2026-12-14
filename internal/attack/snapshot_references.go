package attack

import (
	"cmp"
	"slices"
	"strings"
)

// SnapshotReference identifies an embedded reference. In a transition result,
// TargetID is the ID of the target on the snapshot where it could be resolved.
type SnapshotReference struct {
	SourceID   string
	TargetKind string
	TargetID   string
	Reference  string
}

type snapshotReferenceKey struct {
	source    snapshotKey
	target    string
	reference string
}

func snapshotReferences(cache CacheData) map[snapshotReferenceKey]SnapshotReference {
	refs := make(map[snapshotReferenceKey]SnapshotReference)
	analytics := indexAnalytics(cache.Analytics)
	components := indexComponents(cache.DataComponents)
	add := func(sourceKind, sourceID, targetKind, ref, targetID string) {
		if ref == "" {
			return
		}
		key := snapshotReferenceKey{source: snapshotObjectKey(sourceKind, sourceID), target: targetKind, reference: ref}
		refs[key] = SnapshotReference{SourceID: sourceID, TargetKind: targetKind, TargetID: targetID, Reference: ref}
	}
	for _, strategy := range cache.DetectionStrategies {
		for _, ref := range strategy.Analytics {
			ref = strings.TrimSpace(ref)
			add("detection", strategy.ID, "analytic", ref, analytics[ref].ID)
		}
	}
	for _, analytic := range cache.Analytics {
		// DataComponents rewrites a STIX reference to an external ID when the
		// target exists. Use the original reference to track it across snapshots.
		for _, source := range analytic.LogSources {
			ref := source.DataComponentRef
			add("analytic", analytic.ID, "data-component", ref, components[ref].ID)
		}
	}
	return refs
}

func compareSnapshotReferences(before, after map[snapshotReferenceKey]SnapshotReference) (unresolved, resolved []SnapshotReference) {
	for key, next := range after {
		old, found := before[key]
		if !found {
			continue
		}
		switch {
		case old.TargetID != "" && next.TargetID == "":
			next.TargetID = old.TargetID
			unresolved = append(unresolved, next)
		case old.TargetID == "" && next.TargetID != "":
			resolved = append(resolved, next)
		}
	}
	for _, refs := range [][]SnapshotReference{unresolved, resolved} {
		slices.SortFunc(refs, func(a, b SnapshotReference) int {
			return cmp.Or(cmp.Compare(a.SourceID, b.SourceID), cmp.Compare(a.TargetKind, b.TargetKind), cmp.Compare(a.Reference, b.Reference))
		})
	}
	return unresolved, resolved
}
