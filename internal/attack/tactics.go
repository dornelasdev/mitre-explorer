package attack

import (
	"sort"
	"strings"
)

func orderSTIXTactics(tactics map[string]Tactic, refs []string) []Tactic {
	var ordered []Tactic
	seen := make(map[string]bool)
	add := func(tactic Tactic) {
		key := strings.ToLower(tactic.ID)
		if !seen[key] {
			ordered = append(ordered, tactic)
			seen[key] = true
		}
	}
	for _, ref := range refs {
		if tactic, ok := tactics[ref]; ok {
			add(tactic)
		}
	}

	var unlisted []Tactic
	for _, tactic := range tactics {
		unlisted = append(unlisted, tactic)
	}
	sort.Slice(unlisted, func(i, j int) bool {
		a, b := unlisted[i], unlisted[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.ShortName < b.ShortName
	})
	for _, tactic := range unlisted {
		add(tactic)
	}
	return ordered
}

// FindTactic matches an ID, display name, or STIX short name in the normalized cache.
func FindTactic(cache CacheData, input string) (Tactic, bool) {
	key := normalizeTactic(input)
	if key != "" {
		for _, tactic := range cache.Tactics {
			if key == normalizeTactic(tactic.ID) || key == normalizeTactic(tactic.ShortName) || key == normalizeTactic(tactic.Name) {
				return tactic, true
			}
		}
	}
	return Tactic{}, false
}

// BrowseTactics starts with bundle-ordered objects and keeps unmatched phases
// browsable as name-only entries. Older caches use the supplied fallback order.
func BrowseTactics(cache CacheData, fallbackOrder []string) []Tactic {
	if len(cache.Tactics) > 0 {
		fallbackOrder = nil
	}
	tactics := append([]Tactic(nil), cache.Tactics...)
	for _, name := range CollectUniqueTactics(cache.Techniques, fallbackOrder) {
		if _, found := FindTactic(cache, name); !found {
			tactics = append(tactics, Tactic{Name: name, ShortName: name})
		}
	}
	return tactics
}

// ValidateCachedTactics uses bundle metadata when present, or the legacy order.
func ValidateCachedTactics(cache CacheData, fallbackOrder []string) (known, unknown []string) {
	if len(cache.Tactics) == 0 {
		return ValidateTactics(cache.Techniques, fallbackOrder)
	}
	keys := make([]string, 0, len(cache.Tactics)*2)
	for _, tactic := range cache.Tactics {
		keys = append(keys, tactic.ShortName, tactic.Name)
	}
	return ValidateTactics(cache.Techniques, keys)
}

// CollectUniqueTactics uses the supplied matrix order and display names, then
// appends unknown tactics in normalized alphabetical order.
func CollectUniqueTactics(techniques []Technique, attackOrder []string) []string {

	orderIndex := make(map[string]int, len(attackOrder))
	displayName := make(map[string]string, len(attackOrder))
	for i, t := range attackOrder {
		k := normalizeTactic(t)
		orderIndex[k] = i
		displayName[k] = t
	}

	seen := make(map[string]struct{})
	type tacticItem struct {
		display string
		key     string
	}
	var items []tacticItem

	for _, tech := range techniques {
		for _, t := range tech.Tactics {
			key := normalizeTactic(t)
			if key == "" {
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			display := t
			if v, ok := displayName[key]; ok {
				display = v
			}

			items = append(items, tacticItem{
				display: display,
				key:     key,
			})
		}
	}

	sort.Slice(items, func(i, j int) bool {
		oi, iok := orderIndex[items[i].key]
		oj, jok := orderIndex[items[j].key]

		if iok && jok {
			return oi < oj
		}
		if iok != jok {
			return iok
		}
		return items[i].key < items[j].key

	})
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.display)
	}
	return out
}

// ValidateTactics separates present tactics by membership in the supplied order.
func ValidateTactics(techniques []Technique, tacticOrder []string) (known []string, unknown []string) {
	expected := make(map[string]struct{})
	for _, tactic := range tacticOrder {
		expected[normalizeTactic(tactic)] = struct{}{}
	}

	seenKnown := make(map[string]struct{})
	seenUnknown := make(map[string]struct{})

	for _, technique := range techniques {
		for _, tactic := range technique.Tactics {
			key := normalizeTactic(tactic)
			if key == "" {
				continue
			}

			if _, ok := expected[key]; ok {
				if _, seen := seenKnown[key]; seen {
					continue
				}
				seenKnown[key] = struct{}{}
				known = append(known, tactic)
				continue
			}

			if _, seen := seenUnknown[key]; seen {
				continue
			}
			seenUnknown[key] = struct{}{}
			unknown = append(unknown, tactic)
		}
	}

	sort.Slice(known, func(i, j int) bool { return normalizeTactic(known[i]) < normalizeTactic(known[j]) })
	sort.Slice(unknown, func(i, j int) bool { return normalizeTactic(unknown[i]) < normalizeTactic(unknown[j]) })
	return known, unknown
}
