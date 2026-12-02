package tui

import (
	"path/filepath"
	"strings"
	"testing"

	"mitre-explorer/internal/attack"
)

func TestBundleTacticDetailsAndTechniqueNavigation(t *testing.T) {
	cache, err := attack.BuildCacheDataFromSTIX(filepath.Join("..", "attack", "testdata", "tactics.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := loadedTestModel()
	m.activateMatrix(MatrixOption{Name: "mobile", TacticOrder: []string{"Alpha Tactic", "Zulu Tactic"}}, cache)
	m.selectCurrent()
	active := m.activePage()
	if active.title != "TACTICS" || len(active.items) != 3 || active.items[0].id != "TA9002" || active.items[2].id != "" {
		t.Fatalf("incorrect tactic list: %+v", active)
	}
	m.selectCurrent()
	for _, want := range []string{"TACTIC DETAILS", "TA9002", "Short name: example-phase", "Documentation for this example tactic.", "Enter: Techniques (1)"} {
		if view := m.contextContent(); !strings.Contains(view, want) {
			t.Fatalf("missing %q:\n%s", want, view)
		}
	}
	m.selectCurrent()
	if active := m.activePage(); active.title != "TECHNIQUES" || len(active.items) != 1 || active.items[0].id != "T9000" {
		t.Fatalf("tactic did not open its mapped technique: %+v", active)
	}
	m.goBack()
	if active := m.activePage(); active.kind != pageDetail || active.detail.id != "TA9002" {
		t.Fatal("back lost the tactic details")
	}
	m.goBack()
	m.activePage().cursor = 2
	m.selectCurrent()
	if active := m.activePage(); active.kind != pageList || len(active.items) != 1 || active.items[0].id != "T9001" {
		t.Fatalf("unmatched phase should still browse techniques directly: %+v", active)
	}
}
