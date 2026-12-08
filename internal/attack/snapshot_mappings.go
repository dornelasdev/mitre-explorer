package attack

import (
	"cmp"
	"slices"
	"strings"
	"unicode"
)

// SnapshotMapping identifies a direct link between two ATT&CK objects.
type SnapshotMapping struct {
	SourceKind string
	SourceID   string
	Type       string
	TargetKind string
	TargetID   string
}

type snapshotMappingKey struct {
	source snapshotKey
	kind   string
	target snapshotKey
}

func snapshotMappings(relationships []Relationship, objects map[snapshotKey]snapshotObject) map[snapshotMappingKey]struct{} {
	mappings := make(map[snapshotMappingKey]struct{})
	for _, rel := range relationships {
		// Inferred links have no STIX relationship record.
		if rel.StixID == "" || strings.TrimSpace(rel.Type) == "" || strings.ContainsFunc(rel.Type, unicode.IsControl) {
			continue
		}
		source := snapshotRelationshipEndpoint(rel.SourceType, rel.SourceID)
		target := snapshotRelationshipEndpoint(rel.TargetType, rel.TargetID)
		if _, ok := objects[source]; !ok {
			continue
		}
		if _, ok := objects[target]; !ok {
			continue
		}
		mappings[snapshotMappingKey{source: source, kind: rel.Type, target: target}] = struct{}{}
	}
	return mappings
}

func snapshotRelationshipEndpoint(kind, id string) snapshotKey {
	switch kind {
	case "data_component":
		kind = "data-component"
	case "detection_strategy":
		kind = "detection"
	}
	return snapshotObjectKey(kind, id)
}

func snapshotMappingChanges(included, excluded snapshot) []SnapshotMapping {
	var changes []SnapshotMapping
	for key := range included.mappings {
		if _, exists := excluded.mappings[key]; exists {
			continue
		}
		changes = append(changes, SnapshotMapping{
			SourceKind: key.source.kind,
			SourceID:   included.objects[key.source].id,
			Type:       key.kind,
			TargetKind: key.target.kind,
			TargetID:   included.objects[key.target].id,
		})
	}
	slices.SortFunc(changes, func(a, b SnapshotMapping) int {
		return cmp.Or(
			cmp.Compare(a.SourceKind, b.SourceKind), cmp.Compare(a.SourceID, b.SourceID),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.TargetKind, b.TargetKind), cmp.Compare(a.TargetID, b.TargetID),
		)
	})
	return changes
}
