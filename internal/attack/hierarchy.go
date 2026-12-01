package attack

import "strings"

// TechniqueHierarchy contains the immediate relatives of an exact technique ID.
type TechniqueHierarchy struct {
	Parents  []Technique
	Children []Technique
}

// TechniqueHierarchyFor resolves direct subtechnique-of edges in both directions.
// It ignores unresolved or self-referencing links and does not infer a hierarchy
// from ATT&CK ID suffixes.
func TechniqueHierarchyFor(cache CacheData, techniqueID string) TechniqueHierarchy {
	techniqueID = strings.TrimSpace(techniqueID)
	if techniqueID == "" {
		return TechniqueHierarchy{}
	}
	technique, found := FindTechniqueByID(cache.Techniques, techniqueID)
	if !found {
		return TechniqueHierarchy{}
	}

	parents, children := make(map[string]struct{}), make(map[string]struct{})
	for _, link := range cache.Relationships {
		if link.Type != "subtechnique-of" || link.SourceType != "technique" || link.TargetType != "technique" ||
			link.SourceID == "" || link.TargetID == "" || strings.EqualFold(link.SourceID, link.TargetID) {
			continue
		}
		if strings.EqualFold(link.SourceID, technique.ID) {
			parents[strings.ToLower(link.TargetID)] = struct{}{}
		}
		if strings.EqualFold(link.TargetID, technique.ID) {
			children[strings.ToLower(link.SourceID)] = struct{}{}
		}
	}

	resolve := func(refs map[string]struct{}) []Technique {
		if len(refs) == 0 {
			return nil
		}
		return resolveRelationshipEntities(refs, cache.Techniques,
			func(t Technique) (string, string) { return t.ID, "" })
	}
	return TechniqueHierarchy{Parents: resolve(parents), Children: resolve(children)}
}
