package tui

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestComponentAnalyticsNavigationPreservesSelections(t *testing.T) {
	fixture := filepath.Join("..", "attack", "testdata", "component-analytics-cache.json")
	m := newModel(testOptions(fixture))
	updated, _ := m.Update(m.Init()())
	m = updated.(model)
	m.width, m.height = 120, 35
	for i := range m.cache.DataComponents {
		if m.cache.DataComponents[i].ID == "DC0001" {
			// Exercise restoration of a nonzero component cursor.
			m.cache.DataComponents[i].Name = "Later Example Component"
		}
	}
	key := func(code rune) {
		t.Helper()
		if code == 'b' {
			m, _ = sendKey(m, tea.KeyPressMsg{Code: code, Text: "b"})
			return
		}
		m, _ = sendKey(m, tea.KeyPressMsg{Code: code})
	}
	selectID := func(id string) int {
		t.Helper()
		current := m.activePage()
		i := slices.IndexFunc(current.items, func(item browseItem) bool { return item.id == id })
		if i < 0 {
			t.Fatalf("%s not found in %+v", id, current)
		}
		for current.cursor < i {
			key(tea.KeyDown)
			current = m.activePage()
		}
		key(tea.KeyEnter)
		return i
	}
	selectID("data-components")
	componentCursor := selectID("DC0001")
	if componentCursor == 0 || !strings.Contains(m.View().Content, "Fixture component.") {
		t.Fatal("component details were not rendered")
	}
	key(tea.KeyEnter)
	key(tea.KeyDown)
	if row, ok := selectedPageItem(*m.activePage()); !ok || row.name != "Mapped Analytics" || row.count != 2 {
		t.Fatalf("unexpected analytics relation: %+v", row)
	}
	key(tea.KeyEnter)
	current := m.activePage()
	if current.title != "MAPPED ANALYTICS" || len(current.items) != 2 ||
		current.items[0].id != "AN0001" || current.items[1].id != "AN0002" {
		t.Fatalf("analytics should be unique, sorted and scoped: %+v", current)
	}
	selectID("AN0002")
	if m.activePage().detail.id != "AN0002" {
		t.Fatal("did not open the selected analytic")
	}
	key(tea.KeyEscape)
	if row, ok := selectedPageItem(*m.activePage()); !ok || row.id != "AN0002" {
		t.Fatal("Back lost the selected analytic")
	}
	key('b')
	if row, ok := selectedPageItem(*m.activePage()); !ok || row.name != "Mapped Analytics" {
		t.Fatal("Back lost the selected mapping")
	}
	key('b')
	if m.activePage().detail.id != "DC0001" {
		t.Fatal("Back did not restore the component details")
	}
	key(tea.KeyEscape)
	if row, ok := selectedPageItem(*m.activePage()); !ok || row.id != "DC0001" || m.activePage().cursor != componentCursor {
		t.Fatal("Back lost the selected component")
	}
	selectID("DC0002")
	key(tea.KeyEnter)
	key(tea.KeyDown)
	key(tea.KeyEnter)
	if m.activePage().title != "MAPPED ANALYTICS" || len(m.activePage().items) != 0 {
		t.Fatal("unmapped component should have an empty analytic list")
	}
	key('b')
	if row, ok := selectedPageItem(*m.activePage()); !ok || row.name != "Mapped Analytics" {
		t.Fatal("Back from an empty list lost the mapping")
	}
}
