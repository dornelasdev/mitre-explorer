package attack

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
)

func pathEvidenceRevision(before, after snapshot, path pathKey, row DetectionPath) (string, error) {
	var evidence [][]any
	for _, change := range row.ObjectChanges {
		key := snapshotObjectKey(change.Kind, change.ID)
		old := reflect.ValueOf(before.objects[key].fields)
		next := reflect.ValueOf(after.objects[key].fields)
		for i := 0; i < old.NumField(); i++ {
			label := snapshotFieldLabel(old.Type().Field(i))
			if slices.Contains(change.ChangedFields, label) {
				evidence = append(evidence, []any{change.Kind, change.ID, label, old.Field(i).Interface(), next.Field(i).Interface()})
			}
		}
	}
	if change := row.MappingChange; change != nil {
		key := snapshotMappingKey{source: path[1], kind: "detects", target: path[0]}
		old, next := before.mappings[key], after.mappings[key]
		if change.DescriptionChanged {
			evidence = append(evidence, []any{"detects", "description", slices.Sorted(maps.Keys(old.descriptions)), slices.Sorted(maps.Keys(next.descriptions))})
		}
		if change.CitationsChanged {
			evidence = append(evidence, []any{"detects", "citations", sortedSnapshotCitations(old), sortedSnapshotCitations(next)})
		}
	}
	data, err := json.Marshal(evidence)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func sortedSnapshotCitations(evidence snapshotMappingEvidence) []ExternalReference {
	return slices.SortedFunc(maps.Keys(evidence.citations), func(a, b ExternalReference) int {
		return cmp.Or(cmp.Compare(a.SourceName, b.SourceName), cmp.Compare(a.URL, b.URL),
			cmp.Compare(a.ExternalID, b.ExternalID), cmp.Compare(a.Description, b.Description))
	})
}
