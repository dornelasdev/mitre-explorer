package attack

import (
	"slices"
	"testing"
)

func TestCompareDetectionImpactContext(t *testing.T) {
	techniques, analytics := []string{"T1001.001", "T1003"}, []string{"AN1001", "AN1002"}
	wantRefs := []ScopedSnapshotReference{
		{
			SnapshotReference: SnapshotReference{
				SourceID: "AN1001", TargetKind: "data-component", TargetID: "DC1001", Reference: "x-mitre-data-component--old",
			},
			SnapshotPresence: SnapshotPresence{After: true},
			NewlyUnresolved:  true,
		},
		{
			SnapshotReference: SnapshotReference{
				SourceID: "DET1003", TargetKind: "analytic", Reference: "x-mitre-analytic--missing",
			},
			SnapshotPresence: SnapshotPresence{Before: true, After: true},
		},
	}
	wantComponents := []ScopedSnapshotComponent{
		{ID: "DC1001", SnapshotPresence: SnapshotPresence{Before: true}},
		{ID: "DC1002", SnapshotPresence: SnapshotPresence{After: true}},
		{ID: "DC1003", SnapshotPresence: SnapshotPresence{Before: true, After: true}},
	}
	diff, err := CompareDetectionImpact(impactBefore, impactAfter, "enterprise-attack", techniques, analytics)
	if err != nil || !slices.Equal(diff.UnresolvedReferences, wantRefs) || !slices.Equal(diff.ResolvedComponents, wantComponents) {
		t.Fatalf("unexpected context: references %+v, components %+v, error %v", diff.UnresolvedReferences, diff.ResolvedComponents, err)
	}
	wantRefs[0].SnapshotPresence = SnapshotPresence{Before: true}
	wantRefs[0].NewlyUnresolved = false
	wantComponents[0].SnapshotPresence = SnapshotPresence{After: true}
	wantComponents[1].SnapshotPresence = SnapshotPresence{Before: true}
	diff, err = CompareDetectionImpact(impactAfter, impactBefore, "enterprise-attack", techniques, analytics)
	if err != nil || !slices.Equal(diff.UnresolvedReferences, wantRefs) || !slices.Equal(diff.ResolvedComponents, wantComponents) {
		t.Fatalf("unexpected reversed context: references %+v, components %+v, error %v", diff.UnresolvedReferences, diff.ResolvedComponents, err)
	}
}

func TestCompareDetectionImpactContextKeepsUnresolvedWatchedAnalytic(t *testing.T) {
	diff, err := CompareDetectionImpact("testdata/snapshot-refs-before.json", "testdata/snapshot-refs-after.json", "enterprise-attack", nil, []string{"AN1001"})
	want := []ScopedSnapshotReference{{
		SnapshotReference: SnapshotReference{
			SourceID: "DET1001", TargetKind: "analytic", TargetID: "AN1001", Reference: "x-mitre-analytic--removed",
		},
		SnapshotPresence: SnapshotPresence{After: true},
		NewlyUnresolved:  true,
	}}
	if err != nil || !slices.Equal(diff.UnresolvedReferences, want) || len(diff.ResolvedComponents) != 0 {
		t.Fatalf("unexpected analytic context: %+v, error %v", diff, err)
	}
}

func TestCompareDetectionImpactDistinguishesNewReferencesFromNewScope(t *testing.T) {
	matrix := stixObject{Type: "x-mitre-matrix", XMitreDomains: []string{"enterprise-attack"}}
	technique := snapshotFixtureObject("attack-pattern", "attack-pattern--watched", "T1001", "Watched technique")
	strategy := snapshotFixtureObject("x-mitre-detection-strategy", "x-mitre-detection-strategy--upstream", "DET1001", "Strategy")
	gap, added := "x-mitre-analytic--existing-gap", "x-mitre-analytic--new-gap"
	strategy.XMitreAnalyticRefs = []string{gap}
	before := writeSnapshotFixture(t, matrix, technique, strategy)

	strategy.XMitreAnalyticRefs = []string{added, gap, added}
	link := snapshotFixtureRelationship("scope", "detects", strategy, technique)
	after := writeSnapshotFixture(t, matrix, technique, strategy, link)

	impact, err := CompareDetectionImpact(before, after, "enterprise-attack", []string{"T1001"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []ScopedSnapshotReference{
		{SnapshotReference: SnapshotReference{SourceID: "DET1001", TargetKind: "analytic", Reference: gap}, SnapshotPresence: SnapshotPresence{After: true}},
		{SnapshotReference: SnapshotReference{SourceID: "DET1001", TargetKind: "analytic", Reference: added}, SnapshotPresence: SnapshotPresence{After: true}, NewlyUnresolved: true},
	}
	if !slices.Equal(impact.UnresolvedReferences, want) {
		t.Fatalf("references = %+v, want %+v", impact.UnresolvedReferences, want)
	}
}
