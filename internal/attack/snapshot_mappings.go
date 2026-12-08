package attack

import (
	"cmp"
	"maps"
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

// SnapshotMappingChange identifies the fields that changed on an existing link.
type SnapshotMappingChange struct {
	SnapshotMapping
	DescriptionChanged bool
	CitationsChanged   bool
}

type snapshotMappingKey struct {
	source snapshotKey
	kind   string
	target snapshotKey
}

type snapshotMappingEvidence struct {
	descriptions map[string]struct{}
	citations    map[ExternalReference]struct{}
}

func snapshotMappings(relationships []Relationship, objects map[snapshotKey]snapshotObject) map[snapshotMappingKey]snapshotMappingEvidence {
	mappings := make(map[snapshotMappingKey]snapshotMappingEvidence)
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
		key := snapshotMappingKey{source: source, kind: rel.Type, target: target}
		evidence := mappings[key]
		if description := normalizeSnapshotMappingText(rel.Description); description != "" {
			if evidence.descriptions == nil {
				evidence.descriptions = make(map[string]struct{})
			}
			evidence.descriptions[description] = struct{}{}
		}
		for _, ref := range rel.References {
			ref.SourceName = strings.TrimSpace(ref.SourceName)
			ref.Description = normalizeSnapshotMappingText(ref.Description)
			ref.URL = strings.TrimSpace(ref.URL)
			ref.ExternalID = strings.TrimSpace(ref.ExternalID)
			if ref == (ExternalReference{}) {
				continue
			}
			if evidence.citations == nil {
				evidence.citations = make(map[ExternalReference]struct{})
			}
			evidence.citations[ref] = struct{}{}
		}
		mappings[key] = evidence
	}
	return mappings
}

func normalizeSnapshotMappingText(text string) string {
	return strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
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

func compareSnapshotMappings(before, after snapshot) (added, removed []SnapshotMapping, changed []SnapshotMappingChange) {
	for key, next := range after.mappings {
		previous, found := before.mappings[key]
		if !found {
			added = append(added, snapshotMappingFor(key, after))
			continue
		}
		descriptionChanged := !maps.Equal(previous.descriptions, next.descriptions)
		citationsChanged := !maps.Equal(previous.citations, next.citations)
		if descriptionChanged || citationsChanged {
			changed = append(changed, SnapshotMappingChange{
				SnapshotMapping:    snapshotMappingFor(key, after),
				DescriptionChanged: descriptionChanged,
				CitationsChanged:   citationsChanged,
			})
		}
	}
	for key := range before.mappings {
		if _, found := after.mappings[key]; !found {
			removed = append(removed, snapshotMappingFor(key, before))
		}
	}
	slices.SortFunc(added, compareSnapshotMapping)
	slices.SortFunc(removed, compareSnapshotMapping)
	slices.SortFunc(changed, func(a, b SnapshotMappingChange) int {
		return compareSnapshotMapping(a.SnapshotMapping, b.SnapshotMapping)
	})
	return added, removed, changed
}

func snapshotMappingFor(key snapshotMappingKey, source snapshot) SnapshotMapping {
	return SnapshotMapping{
		SourceKind: key.source.kind,
		SourceID:   source.objects[key.source].id,
		Type:       key.kind,
		TargetKind: key.target.kind,
		TargetID:   source.objects[key.target].id,
	}
}

func compareSnapshotMapping(a, b SnapshotMapping) int {
	return cmp.Or(
		cmp.Compare(a.SourceKind, b.SourceKind), cmp.Compare(a.SourceID, b.SourceID),
		cmp.Compare(a.Type, b.Type),
		cmp.Compare(a.TargetKind, b.TargetKind), cmp.Compare(a.TargetID, b.TargetID),
	)
}
