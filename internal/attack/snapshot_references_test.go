package attack

import (
	"slices"
	"testing"
)

func TestCompareSnapshotReferenceTransitions(t *testing.T) {
	const from = "testdata/snapshot-refs-before.json"
	const to = "testdata/snapshot-refs-after.json"
	unresolved := []SnapshotReference{
		{SourceID: "AN1003", TargetKind: "data-component", TargetID: "DC1001", Reference: "x-mitre-data-component--removed"},
		{SourceID: "DET1001", TargetKind: "analytic", TargetID: "AN1001", Reference: "x-mitre-analytic--removed"},
	}
	resolved := []SnapshotReference{
		{SourceID: "AN1003", TargetKind: "data-component", TargetID: "DC1002", Reference: "x-mitre-data-component--added"},
		{SourceID: "DET1001", TargetKind: "analytic", TargetID: "AN1002", Reference: "x-mitre-analytic--added"},
	}
	for _, tc := range []struct {
		name, from, to       string
		unresolved, resolved []SnapshotReference
	}{
		{"forward", from, to, unresolved, resolved},
		{"reverse", to, from, resolved, unresolved},
		{"same snapshot", from, from, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CompareSnapshots(tc.from, tc.to, "enterprise-attack")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.UnresolvedReferences, tc.unresolved) || !slices.Equal(got.ResolvedReferences, tc.resolved) {
				t.Fatalf("unexpected transitions: unresolved %+v, resolved %+v", got.UnresolvedReferences, got.ResolvedReferences)
			}
			if len(got.AddedMappings)+len(got.RemovedMappings)+len(got.ChangedMappings) != 0 || len(got.Changed) != 0 {
				t.Fatalf("reference transitions should not be mapping changes or edits to the referring objects: %+v", got)
			}
		})
	}
}

func TestCompareSnapshotReferencesIgnoresAddedAndRemovedReferences(t *testing.T) {
	strategy := DetectionStrategy{ID: "DET1001", Analytics: []string{"x-mitre-analytic--removed", "x-mitre-analytic--unchanged"}}
	before := snapshotReferences(CacheData{DetectionStrategies: []DetectionStrategy{strategy}})
	strategy.Analytics = []string{"x-mitre-analytic--added", "x-mitre-analytic--unchanged"}
	after := snapshotReferences(CacheData{
		DetectionStrategies: []DetectionStrategy{strategy},
		Analytics:           []Analytic{{ID: "AN1001", StixID: "x-mitre-analytic--removed"}},
	})
	if unresolved, resolved := compareSnapshotReferences(before, after); len(unresolved)+len(resolved) != 0 {
		t.Fatalf("changed edges are not resolution transitions: unresolved %+v, resolved %+v", unresolved, resolved)
	}
}
