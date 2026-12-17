package attack

import (
	"reflect"
	"slices"
	"testing"
)

const (
	impactBefore = "testdata/impact-before.json"
	impactAfter  = "testdata/impact-after.json"
)

func TestCompareDetectionImpact(t *testing.T) {
	techniques := []string{"T1001.001", "T1003"}
	analytics := []string{"AN1001", "AN1002"}
	diff, err := CompareDetectionImpact(impactBefore, impactAfter, "enterprise-attack", techniques, analytics)
	if err != nil {
		t.Fatal(err)
	}
	added := []DetectionPath{
		{IDs: []string{"AN1002", "DC1003"}, ChangedLinks: []DetectionLink{{"AN1002", "DC1003"}}},
		{IDs: []string{"T1001.001", "DET1001", "AN1001", "DC1002"}, ChangedLinks: []DetectionLink{{"AN1001", "DC1002"}}},
	}
	removed := []DetectionPath{
		{IDs: []string{"T1001.001", "DET1001", "AN1001", "DC1001"}, ChangedLinks: []DetectionLink{{"AN1001", "DC1001"}}},
	}
	if !reflect.DeepEqual(diff.Added, added) || !reflect.DeepEqual(diff.Removed, removed) {
		t.Fatalf("unexpected path transitions: %+v", diff)
	}
	if len(diff.Changed) != 1 {
		t.Fatalf("expected one persistent changed path, got %+v", diff.Changed)
	}
	change := diff.Changed[0]
	if !slices.Equal(change.IDs, []string{"T1003", "DET1003", "AN1003", "DC1003"}) ||
		len(change.ObjectChanges) != 1 || change.ObjectChanges[0].ID != "AN1003" ||
		!slices.Equal(change.ObjectChanges[0].ChangedFields, []string{"name"}) ||
		change.MappingChange == nil || !change.MappingChange.DescriptionChanged {
		t.Fatalf("unexpected changed path: %+v", change)
	}
	reversed, err := CompareDetectionImpact(impactAfter, impactBefore, "enterprise-attack", techniques, analytics)
	if err != nil || !reflect.DeepEqual(reversed.Added, removed) || !reflect.DeepEqual(reversed.Removed, added) {
		t.Fatalf("reverse comparison did not swap transitions: %+v, %v", reversed, err)
	}
}

func TestCompareDetectionImpactTracksRemovedDetectsLink(t *testing.T) {
	var raw stixBundle
	if err := loadJSON(impactBefore, &raw); err != nil {
		t.Fatal(err)
	}
	objects := slices.DeleteFunc(raw.Objects, func(obj stixObject) bool {
		return obj.Type == "relationship" && obj.TargetRef == "attack-pattern--watched"
	})
	slices.Reverse(objects)
	after := writeSnapshotFixture(t, objects...)

	// Watching just the analytic includes linked techniques. When the detects
	// link disappears, the surviving suffix is not a new path.
	diff, err := CompareDetectionImpact(impactBefore, after, "enterprise-attack", nil, []string{"an1001"})
	want := []DetectionPath{
		{
			IDs:          []string{"T1001.001", "DET1001", "AN1001", "DC1001"},
			ChangedLinks: []DetectionLink{{"T1001.001", "DET1001"}},
		},
	}
	if err != nil || !reflect.DeepEqual(diff.Removed, want) || len(diff.Added)+len(diff.Changed) != 0 {
		t.Fatalf("unexpected impact: %+v, %v", diff, err)
	}
	diff, err = CompareDetectionImpact(after, impactBefore, "enterprise-attack", nil, []string{"AN1001"})
	if err != nil || !reflect.DeepEqual(diff.Added, want) || len(diff.Removed)+len(diff.Changed) != 0 {
		t.Fatalf("unexpected reverse impact: %+v, %v", diff, err)
	}
}

func TestCompareDetectionImpactIgnoresOrderAndUnwatchedPaths(t *testing.T) {
	var raw stixBundle
	if err := loadJSON(impactAfter, &raw); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(raw.Objects)
	reordered := writeSnapshotFixture(t, raw.Objects...)
	techniques, analytics := []string{"T1001.001", "T1003"}, []string{"AN1001", "AN1002"}
	want, err := CompareDetectionImpact(impactBefore, impactAfter, "enterprise-attack", techniques, analytics)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := CompareDetectionImpact(impactBefore, reordered, "enterprise-attack", techniques, analytics); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("reorder changed the report: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		from, to              string
		techniques, analytics []string
	}{
		{impactAfter, reordered, techniques, analytics},
		{impactBefore, impactAfter, []string{"T9999"}, nil},
	} {
		got, err := CompareDetectionImpact(tc.from, tc.to, "enterprise-attack", tc.techniques, tc.analytics)
		if err != nil || len(got.Added)+len(got.Removed)+len(got.Changed) != 0 {
			t.Fatalf("unexpected impact: %+v, %v", got, err)
		}
	}
}
