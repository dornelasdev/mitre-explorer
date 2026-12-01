package tui

import (
	"slices"
	"testing"

	"mitre-explorer/internal/attack"
)

func TestTechniqueHierarchyPagesOpenBothDirections(t *testing.T) {
	m := loadedTestModel()
	const parentID, childID = "T1000", "T1000.001"
	parent, _ := attack.FindTechniqueByID(m.cache.Techniques, parentID)
	child := attack.Technique{ID: childID, Name: "Example sub-technique"}
	m.cache.Techniques = append(m.cache.Techniques, child)
	m.cache.Relationships = append(m.cache.Relationships, attack.Relationship{
		Type: "subtechnique-of", SourceType: "technique", SourceID: childID, TargetType: "technique", TargetID: parentID,
	})
	m.pushList("TECHNIQUES", techniqueItems([]attack.Technique{parent}))
	m.selectCurrent()

	follow := func(label, targetID string) {
		t.Helper()
		if active := m.activePage(); active.kind != pageDetail {
			t.Fatalf("expected technique detail, got %+v", active)
		}
		m.selectCurrent()
		active := m.activePage()
		index := slices.IndexFunc(active.items, func(item browseItem) bool { return item.name == label })
		if active.title != "MAPPINGS" || index < 0 || active.items[index].count != 1 {
			t.Fatalf("expected mapping %q: %+v", label, active)
		}
		active.cursor = index
		m.selectCurrent()
		if active := m.activePage(); len(active.items) != 1 || active.items[0].id != targetID {
			t.Fatalf("expected %s in %q: %+v", targetID, label, active)
		}
		m.selectCurrent()
		if active := m.activePage(); active.kind != pageDetail || active.detail.id != targetID {
			t.Fatalf("expected %s detail: %+v", targetID, active)
		}
	}
	follow("Sub-techniques", childID)
	childMappings := m.activePage().relations
	if slices.ContainsFunc(childMappings, func(item browseItem) bool { return item.name == "Groups" && item.count != 0 }) {
		t.Fatal("child inherited the parent's group mapping")
	}
	follow("Parent Technique", parentID)
	for range 3 {
		m.goBack()
	}
	if active := m.activePage(); active.kind != pageDetail || active.detail.id != childID {
		t.Fatalf("back navigation lost child details: %+v", active)
	}
}
