package attack

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCompareSnapshots(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	collection := stixObject{Type: "x-mitre-collection", XMitreVersion: json.RawMessage(`"20.0"`)}
	technique := snapshotFixtureObject("attack-pattern", "attack-pattern--technique", "T1001", "Technique")
	technique.XMitrePlatforms = []string{"Windows", "Linux"}
	group := snapshotFixtureObject("intrusion-set", "intrusion-set--group", "G1001", "Original name")
	detection := snapshotFixtureObject("x-mitre-detection-strategy", "x-mitre-detection-strategy--strategy", "DET1001", "Detection")
	detects := stixObject{Type: "relationship", RelationshipType: "detects", SourceRef: detection.ID, TargetRef: technique.ID}
	removed := snapshotFixtureObject("course-of-action", "course-of-action--mitigation", "M1001", "Old mitigation")
	before := writeSnapshotFixture(t, matrix, collection, technique, group, detection, detects, removed)

	// Bundle order, duplicate platform values, and inherited detection text
	// must not make an otherwise unchanged technique look different.
	technique.XMitrePlatforms = []string{"Linux", "Windows", "Windows"}
	detection.Description = "Updated description"
	group.Name = "New name"
	collection.XMitreVersion = json.RawMessage(`"20.1"`)
	removed.Revoked = true
	addedLater := snapshotFixtureObject("attack-pattern", "attack-pattern--new-two", "T1003", "New technique two")
	addedFirst := snapshotFixtureObject("attack-pattern", "attack-pattern--new-one", "T1002", "New technique one")
	after := writeSnapshotFixture(t, addedLater, technique, group, detection, detects, addedFirst, removed, collection, matrix)

	got, err := CompareSnapshots(before, after, "enterprise-attack")
	if err != nil {
		t.Fatal(err)
	}
	want := SnapshotDiff{
		FromVersion: "20.0",
		ToVersion:   "20.1",
		Added: []SnapshotChange{
			{Kind: "technique", ID: "T1002", AfterName: "New technique one"},
			{Kind: "technique", ID: "T1003", AfterName: "New technique two"},
		},
		Removed: []SnapshotChange{{Kind: "mitigation", ID: "M1001", BeforeName: "Old mitigation"}},
		Changed: []SnapshotChange{
			{Kind: "detection", ID: "DET1001", BeforeName: "Detection", AfterName: "Detection", ChangedFields: []string{"description"}},
			{Kind: "group", ID: "G1001", BeforeName: "Original name", AfterName: "New name", ChangedFields: []string{"name"}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff = %#v; want %#v", got, want)
	}
}

func TestCompareSnapshotObjectFieldLabels(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	analytic := snapshotFixtureObject("x-mitre-analytic", "x-mitre-analytic--example", "AN1001", "Example analytic")
	analytic.XMitrePlatforms = []string{"Windows", "Linux"}
	analytic.XMitreMutableElements = []MutableElement{{Field: "Example", Description: "Original explanation"}}
	before := writeSnapshotFixture(t, matrix, analytic)

	analytic.Name = "Renamed analytic"
	analytic.XMitrePlatforms = []string{"Linux", "Windows", "Windows"}
	analytic.XMitreMutableElements[0].Description = "Updated explanation"
	after := writeSnapshotFixture(t, analytic, matrix)

	diff, err := CompareSnapshots(before, after, "enterprise-attack")
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].ID != "AN1001" ||
		!slices.Equal(diff.Changed[0].ChangedFields, []string{"mutable_elements", "name"}) {
		t.Fatalf("unexpected object changes: %#v", diff.Changed)
	}
	if len(diff.Added)+len(diff.Removed)+len(diff.AddedMappings)+len(diff.RemovedMappings)+len(diff.ChangedMappings) != 0 {
		t.Fatalf("object edits should not affect other counts: %#v", diff)
	}
}

func TestCompareSnapshotObjectKinds(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"ics-attack"}, TacticRefs: []string{"x-mitre-tactic--tactic"}}
	tactic := snapshotFixtureObject("x-mitre-tactic", matrix.TacticRefs[0], "TA1001", "Tactic")
	tactic.XMitreShortName = "tactic"
	objects := []stixObject{
		matrix, tactic,
		snapshotFixtureObject("attack-pattern", "attack-pattern--technique", "T1001", "Technique"),
		snapshotFixtureObject("intrusion-set", "intrusion-set--group", "G1001", "Group"),
		snapshotFixtureObject("course-of-action", "course-of-action--mitigation", "M1001", "Mitigation"),
		snapshotFixtureObject("tool", "tool--software", "S1001", "Software"),
		snapshotFixtureObject("campaign", "campaign--campaign", "C1001", "Campaign"),
		snapshotFixtureObject("x-mitre-data-component", "x-mitre-data-component--fallback", "", "Data component"),
		snapshotFixtureObject("x-mitre-detection-strategy", "x-mitre-detection-strategy--strategy", "DET1001", "Detection"),
		snapshotFixtureObject("x-mitre-analytic", "x-mitre-analytic--analytic", "AN1001", "Analytic"),
		snapshotFixtureObject("x-mitre-asset", "x-mitre-asset--asset", "A1001", "Asset"),
	}
	withObjects := writeSnapshotFixture(t, objects...)
	diff, err := CompareSnapshots(writeSnapshotFixture(t, matrix), withObjects, "ics-attack")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, change := range diff.Added {
		kinds = append(kinds, change.Kind)
	}
	want := []string{"analytic", "asset", "campaign", "data-component", "detection", "group", "mitigation", "software", "tactic", "technique"}
	if !slices.Equal(kinds, want) || diff.Added[3].ID != "x-mitre-data-component--fallback" {
		t.Fatalf("unexpected added objects: %#v", diff.Added)
	}
	slices.Reverse(objects)
	same, err := CompareSnapshots(withObjects, writeSnapshotFixture(t, objects...), "ics-attack")
	if err != nil || len(same.Added)+len(same.Removed)+len(same.Changed) != 0 {
		t.Fatalf("reordered bundle: %#v, %v", same, err)
	}
}

func TestCompareSnapshotsRejectsInvalidInputs(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	mobile := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"mobile-attack"}}
	mobileDeprecated := mobile
	mobileDeprecated.XMitreDeprecated = true
	good := writeSnapshotFixture(t, matrix, mobileDeprecated)
	group := snapshotFixtureObject("intrusion-set", "intrusion-set--group", "G1001", "Group")
	for _, tc := range []struct {
		name, path, want string
	}{
		{"wrong matrix", writeSnapshotFixture(t, mobile), `declares matrix "mobile-attack"`},
		{"mixed matrices", writeSnapshotFixture(t, matrix, mobile), `expected "enterprise-attack"`},
		{"no active matrix", writeSnapshotFixture(t, mobileDeprecated), "no active ATT&CK matrix"},
		{"missing domain", writeSnapshotFixture(t, stixObject{Type: "x-mitre-matrix"}), "exactly one ATT&CK domain"},
		{"duplicate ID", writeSnapshotFixture(t, matrix, group, group), `duplicate group ID "G1001"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompareSnapshots(good, tc.path, "enterprise-attack")
			if err == nil || !strings.Contains(err.Error(), "to snapshot ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v; want an error containing %q", err, tc.want)
			}
		})
	}
}

func snapshotFixtureObject(kind, stixID, id, name string) stixObject {
	return stixObject{
		Type: kind, ID: stixID, Name: name,
		ExternalReferences: []ExternalReference{{SourceName: "mitre-attack", ExternalID: id}},
	}
}

func writeSnapshotFixture(t *testing.T, objects ...stixObject) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.json")
	data, err := json.Marshal(stixBundle{Type: "bundle", Objects: objects})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
