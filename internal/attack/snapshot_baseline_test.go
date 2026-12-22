package attack

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSnapshotDetectionBaseline(t *testing.T) {
	const from = "testdata/impact-before.json"
	techniques := []string{"T9999", "T1001.001", "t1001.001"}
	analytics := []string{"AN1002", "AN1001"}
	got, err := SnapshotDetectionBaseline(from, "enterprise-attack", techniques, analytics)
	if err != nil {
		t.Fatal(err)
	}
	want := DetectionBaseline{
		Watches: []BaselineWatch{
			{ID: "AN1001", Kind: "analytic", Present: true, PathCount: 1},
			{ID: "AN1002", Kind: "analytic", Present: true},
			{ID: "T1001.001", Kind: "technique", Present: true, PathCount: 1},
			{ID: "T9999", Kind: "technique"},
		},
		Paths: [][]string{{"T1001.001", "DET1001", "AN1001", "DC1001"}},
		LogSources: []BaselineLogSource{
			{AnalyticID: "AN1001", ComponentID: "DC1001"},
			{AnalyticID: "AN1001", ComponentID: "DC1001", Source: "Second reference"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("baseline = %+v; want %+v", got, want)
	}
	var bundle stixBundle
	if err := loadJSON(from, &bundle); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(bundle.Objects)
	reordered := writeSnapshotFixture(t, bundle.Objects...)
	if got, err := SnapshotDetectionBaseline(reordered, "enterprise-attack", techniques, analytics); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("reorder changed baseline: %+v, %v", got, err)
	}
	if _, err := SnapshotDetectionBaseline(from, "mobile-attack", techniques, analytics); err == nil || !strings.Contains(err.Error(), `expected "mobile-attack"`) {
		t.Fatalf("matrix mismatch error = %v", err)
	}
}
