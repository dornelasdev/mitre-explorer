package review

import (
	"reflect"
	"slices"
	"testing"

	"mitre-explorer/internal/attack"
	"mitre-explorer/internal/scope"
)

func TestQueuePrioritiesAndOrder(t *testing.T) {
	profile, err := scope.LoadProfile("../scope/testdata/enterprise-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	impact, err := attack.CompareDetectionImpact("../attack/testdata/impact-before.json", "../attack/testdata/impact-after.json", "enterprise-attack", profile.Techniques, profile.Analytics)
	if err != nil {
		t.Fatal(err)
	}
	queue := Queue(impact, profile.Telemetry)
	var got []string
	for _, row := range queue {
		got = append(got, row.Priority.String()+":"+row.Kind)
		if len(row.Evidence) == 0 || row.Reason == "" {
			t.Errorf("missing reason or evidence: %+v", row)
		}
	}
	want := []string{
		"review first:removed-path", "review first:unresolved-reference", "review first:unresolved-reference",
		"review:added-path", "review:added-path", "review:telemetry-unavailable",
		"informational:changed-path", "informational:telemetry-unknown",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("order = %v; want %v", got, want)
	}
	slices.Reverse(impact.UnresolvedReferences)
	slices.Reverse(impact.ResolvedComponents)
	slices.Reverse(impact.Added)
	slices.Reverse(profile.Telemetry)
	if reordered := Queue(impact, profile.Telemetry); !reflect.DeepEqual(reordered, queue) {
		t.Fatalf("input ordering changed the queue: %+v", reordered)
	}
}

func TestQueueHistoricalReferenceIsInformational(t *testing.T) {
	impact := attack.SnapshotImpact{UnresolvedReferences: []attack.ScopedSnapshotReference{{
		SnapshotReference: attack.SnapshotReference{SourceID: "AN1001", TargetKind: "data-component", Reference: "fixture"},
		SnapshotPresence:  attack.SnapshotPresence{Before: true},
	}}}
	queue := Queue(impact, nil)
	if len(queue) != 1 || queue[0].Priority != Informational {
		t.Fatalf("historical issue ranked as an active one: %+v", queue)
	}
}
