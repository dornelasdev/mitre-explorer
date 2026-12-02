package attack

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestBundleTacticMetadataAndOrder(t *testing.T) {
	cache, err := BuildCacheDataFromSTIX("testdata/tactics.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(cache.Tactics) != 2 || cache.Tactics[0].ID != "TA9002" || cache.Tactics[1].ID != "TA9001" {
		t.Fatalf("wrong active matrix tactic order: %+v", cache.Tactics)
	}
	path := filepath.Join(t.TempDir(), "cache.json")
	if err := SaveCacheData(path, cache); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCacheData(path)
	if err != nil || !reflect.DeepEqual(loaded.Tactics, cache.Tactics) {
		t.Fatalf("tactics lost during round trip: %+v, %v", loaded.Tactics, err)
	}
	for _, query := range []string{" ta9002 ", "ZULU TACTIC", "example_phase"} {
		tactic, found := FindTactic(loaded, query)
		if !found || tactic.ShortName != "example-phase" || tactic.Description != "Documentation for this example tactic." {
			t.Errorf("%q did not resolve to the cached tactic: %+v", query, tactic)
		}
		techniques := FilterTechniques(loaded, TechniqueFilters{Tactic: query})
		if len(techniques) != 1 || techniques[0].ID != "T9000" {
			t.Errorf("%q did not map by the tactic short name: %+v", query, techniques)
		}
	}
	tactics := BrowseTactics(loaded, []string{"Alpha Tactic", "Zulu Tactic"})
	if len(tactics) != 3 || tactics[0].ID != "TA9002" || tactics[1].ID != "TA9001" || tactics[2].ShortName != "unlisted-phase" || tactics[2].ID != "" {
		t.Fatalf("bundle order or unmatched phase lost: %+v", tactics)
	}
	known, unknown := ValidateCachedTactics(loaded, []string{"Wrong fallback"})
	if !slices.Equal(known, []string{"example-phase"}) || !slices.Equal(unknown, []string{"unlisted-phase"}) {
		t.Fatalf("incorrect tactic status: known=%v unknown=%v", known, unknown)
	}
}

func TestTacticMetadataFallbacks(t *testing.T) {
	cache := CacheData{Techniques: []Technique{{ID: "T9000", Tactics: []string{"discovery", "execution"}}}}
	order := []string{"Execution", "Discovery"}
	tactics := BrowseTactics(cache, order)
	if len(tactics) != 2 || tactics[0].ID != "" || tactics[0].Name != "Execution" || tactics[1].Name != "Discovery" {
		t.Fatalf("legacy order changed: %+v", tactics)
	}
	if _, found := FindTactic(cache, "execution"); found {
		t.Fatal("legacy phase should not be reported as a full tactic object")
	}
	known, unknown := ValidateCachedTactics(cache, order)
	if len(known) != 2 || len(unknown) != 0 {
		t.Fatalf("legacy validation changed: known=%v unknown=%v", known, unknown)
	}
	orderWithoutMatrix := orderSTIXTactics(map[string]Tactic{
		"z": {ID: "TA9002", Name: "Zulu Tactic"},
		"a": {ID: "TA9001", Name: "Alpha Tactic"},
	}, nil)
	if orderWithoutMatrix[0].ID != "TA9001" {
		t.Fatalf("missing matrix refs should leave a stable fallback order: %+v", orderWithoutMatrix)
	}
}
