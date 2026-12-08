package attack

import (
	"slices"
	"testing"
)

func TestCompareSnapshotMappings(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	technique := snapshotFixtureObject("attack-pattern", "attack-pattern--technique", "T1001", "Technique")
	group := snapshotFixtureObject("intrusion-set", "intrusion-set--group", "G1001", "Group")
	mitigation := snapshotFixtureObject("course-of-action", "course-of-action--mitigation", "M1001", "Mitigation")
	detection := snapshotFixtureObject("x-mitre-detection-strategy", "x-mitre-detection-strategy--strategy", "DET1001", "Detection")
	component := snapshotFixtureObject("x-mitre-data-component", "x-mitre-data-component--component", "DC1001", "Component")
	detection.ObjectRefs = []string{component.ID} // Would also infer a technique-to-component link.
	use := snapshotFixtureRelationship("old-use", "uses", group, technique)
	mitigates := snapshotFixtureRelationship("mitigates", "mitigates", mitigation, technique)
	before := writeSnapshotFixture(t, matrix, technique, group, mitigation, detection, component, use, mitigates)

	use.ID = "relationship--new-use"
	use.Description = "Updated description"
	use.ExternalReferences = []ExternalReference{{SourceName: "example"}}
	duplicate := use
	duplicate.ID = "relationship--duplicate"
	mitigates.Revoked = true
	detects := snapshotFixtureRelationship("detects", "detects", detection, technique)
	related := snapshotFixtureRelationship("related", "related-to", group, technique)
	missing := snapshotFixtureObject("attack-pattern", "attack-pattern--missing", "T1003", "Missing")
	unresolved := snapshotFixtureRelationship("unresolved", "uses", group, missing)
	after := writeSnapshotFixture(t, related, detects, duplicate, matrix, technique, group, mitigation, detection, component, use, mitigates, unresolved)

	diff, err := CompareSnapshots(before, after, "enterprise-attack")
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added)+len(diff.Removed)+len(diff.Changed) != 0 {
		t.Fatalf("mapping edits should not count as object changes: %#v", diff)
	}
	added := []SnapshotMapping{
		{SourceKind: "detection", SourceID: "DET1001", Type: "detects", TargetKind: "technique", TargetID: "T1001"},
		{SourceKind: "group", SourceID: "G1001", Type: "related-to", TargetKind: "technique", TargetID: "T1001"},
	}
	removed := []SnapshotMapping{
		{SourceKind: "mitigation", SourceID: "M1001", Type: "mitigates", TargetKind: "technique", TargetID: "T1001"},
	}
	if !slices.Equal(diff.AddedMappings, added) || !slices.Equal(diff.RemovedMappings, removed) {
		t.Fatalf("unexpected mapping changes: added %#v, removed %#v", diff.AddedMappings, diff.RemovedMappings)
	}
	changed := []SnapshotMappingChange{{
		SnapshotMapping:    SnapshotMapping{SourceKind: "group", SourceID: "G1001", Type: "uses", TargetKind: "technique", TargetID: "T1001"},
		DescriptionChanged: true,
		CitationsChanged:   true,
	}}
	if !slices.Equal(diff.ChangedMappings, changed) {
		t.Fatalf("unexpected changed mappings: %#v", diff.ChangedMappings)
	}
	reversed, err := CompareSnapshots(after, before, "enterprise-attack")
	if err != nil || !slices.Equal(reversed.AddedMappings, removed) || !slices.Equal(reversed.RemovedMappings, added) ||
		!slices.Equal(reversed.ChangedMappings, changed) {
		t.Fatalf("reversed comparison should swap added and removed: %#v, %v", reversed, err)
	}
}

func TestComparePersistentMappingFields(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	technique := snapshotFixtureObject("attack-pattern", "attack-pattern--technique", "T1001", "Technique")
	group := snapshotFixtureObject("intrusion-set", "intrusion-set--group", "G1001", "Group")
	first := ExternalReference{SourceName: "Example", Description: "Report", URL: "https://example.invalid/first", ExternalID: "REF-1"}
	second := ExternalReference{SourceName: "Second"}
	use := snapshotFixtureRelationship("use", "uses", group, technique)
	use.Description = "Example paragraph\n\nAnother paragraph"
	use.ExternalReferences = []ExternalReference{first, second}
	extra := use
	extra.ID = "relationship--extra"
	extra.Description = "Another example"
	extra.ExternalReferences = nil
	before := writeSnapshotFixture(t, matrix, technique, group, use, extra)

	for _, tc := range []struct {
		name        string
		description string
		references  []ExternalReference
		duplicated  bool
		wantText    bool
		wantCites   bool
	}{
		{name: "unchanged", description: use.Description, references: use.ExternalReferences},
		{name: "description only", description: "Revised description", references: use.ExternalReferences, wantText: true},
		{
			name: "citation only", description: use.Description, wantCites: true,
			references: []ExternalReference{{SourceName: first.SourceName, Description: first.Description, URL: "https://example.invalid/revised", ExternalID: first.ExternalID}, second},
		},
		{name: "citation removed", description: use.Description, references: []ExternalReference{first}, wantCites: true},
		{
			name: "ordering, duplicates, and whitespace only", duplicated: true,
			description: "  Example paragraph\r\n\r\nAnother paragraph\n",
			references:  []ExternalReference{second, first, second, {SourceName: " Example ", Description: "Report\n", URL: first.URL, ExternalID: first.ExternalID}, {}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updated := use
			updated.Description, updated.ExternalReferences = tc.description, tc.references
			objects := []stixObject{extra, updated, matrix, group, technique}
			if tc.duplicated {
				duplicate := updated
				duplicate.ID = "relationship--duplicate"
				objects = append(objects, duplicate)
			}
			after := writeSnapshotFixture(t, objects...)
			diff, err := CompareSnapshots(before, after, "enterprise-attack")
			if err != nil {
				t.Fatal(err)
			}
			if len(diff.AddedMappings)+len(diff.RemovedMappings)+len(diff.Added)+len(diff.Removed)+len(diff.Changed) != 0 {
				t.Fatalf("persistent link should not affect other counts: %#v", diff)
			}
			var want []SnapshotMappingChange
			if tc.wantText || tc.wantCites {
				want = []SnapshotMappingChange{{
					SnapshotMapping:    SnapshotMapping{SourceKind: "group", SourceID: "G1001", Type: "uses", TargetKind: "technique", TargetID: "T1001"},
					DescriptionChanged: tc.wantText,
					CitationsChanged:   tc.wantCites,
				}}
			}
			if !slices.Equal(diff.ChangedMappings, want) {
				t.Fatalf("changed mappings = %#v; want %#v", diff.ChangedMappings, want)
			}
		})
	}
}

func TestCompareSnapshotMappingsWithInactiveEndpoint(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"ics-attack"}}
	technique := snapshotFixtureObject("attack-pattern", "attack-pattern--technique", "T1001", "Technique")
	asset := snapshotFixtureObject("x-mitre-asset", "x-mitre-asset--asset", "A1001", "Asset")
	targets := snapshotFixtureRelationship("targets", "targets", technique, asset)
	before := writeSnapshotFixture(t, matrix, technique, asset, targets)
	asset.XMitreDeprecated = true
	after := writeSnapshotFixture(t, matrix, technique, asset, targets)

	diff, err := CompareSnapshots(before, after, "ics-attack")
	if err != nil {
		t.Fatal(err)
	}
	want := []SnapshotMapping{
		{SourceKind: "technique", SourceID: "T1001", Type: "targets", TargetKind: "asset", TargetID: "A1001"},
	}
	if !slices.Equal(diff.RemovedMappings, want) || len(diff.AddedMappings)+len(diff.ChangedMappings) != 0 {
		t.Fatalf("expected the inactive asset's mapping to be removed: %#v", diff)
	}
}

func snapshotFixtureRelationship(id, kind string, source, target stixObject) stixObject {
	return stixObject{
		ID: "relationship--" + id, Type: "relationship",
		RelationshipType: kind, SourceRef: source.ID, TargetRef: target.ID,
	}
}
