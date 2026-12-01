package attack

import (
	"slices"
	"testing"
)

func TestTechniqueHierarchyUsesOnlyDirectLinks(t *testing.T) {
	link := func(source, target string) Relationship {
		return Relationship{Type: "subtechnique-of", SourceType: "technique", SourceID: source, TargetType: "technique", TargetID: target}
	}
	wrongKind := link("T9000.099", "T9000")
	wrongKind.Type = "uses"
	wrongEndpoint := link("T9000.099", "T9000")
	wrongEndpoint.SourceType = "asset"
	cache := CacheData{
		Techniques: []Technique{
			{ID: "T9000"}, {ID: "T9000.002"}, {ID: "T9000.001", Name: "First child"},
			{ID: "T9000.099"}, {ID: "T9001"},
		},
		Relationships: []Relationship{
			link("T9000.002", "T9000"), link("T9000.001", "T9000"),
			link("t9000.001", "t9000"), link("T9000", "T9000"),
			link("T9000.010", "T9000"), link("T9000.001", "T9999"),
			link("T9001", "T9000.001"), wrongKind, wrongEndpoint,
		},
	}
	for _, tc := range []struct {
		id                string
		parents, children []string
	}{
		{" t9000 ", nil, []string{"T9000.001", "T9000.002"}},
		{"T9000.001", []string{"T9000"}, []string{"T9001"}},
		{"T9001", []string{"T9000.001"}, nil},
		{"T9000.099", nil, nil},
		{"T9000.010", nil, nil},
		{"T9999", nil, nil},
		{" ", nil, nil},
	} {
		got := TechniqueHierarchyFor(cache, tc.id)
		ids := func(techniques []Technique) []string {
			var values []string
			for _, technique := range techniques {
				values = append(values, technique.ID)
			}
			return values
		}
		if !slices.Equal(ids(got.Parents), tc.parents) || !slices.Equal(ids(got.Children), tc.children) {
			t.Errorf("%s: parents %v, children %v; want %v and %v", tc.id, ids(got.Parents), ids(got.Children), tc.parents, tc.children)
		}
	}
}
