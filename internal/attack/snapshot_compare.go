package attack

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"unicode"
)

// SnapshotDiff reports object, direct mapping, and reference resolution changes.
type SnapshotDiff struct {
	FromVersion          string
	ToVersion            string
	Added                []SnapshotChange
	Removed              []SnapshotChange
	Changed              []SnapshotChange
	AddedMappings        []SnapshotMapping
	RemovedMappings      []SnapshotMapping
	ChangedMappings      []SnapshotMappingChange
	UnresolvedReferences []SnapshotReference
	ResolvedReferences   []SnapshotReference
}

// FilterByID returns just the changes involving the given ID, without
// modifying the original comparison.
func (diff SnapshotDiff) FilterByID(id string) SnapshotDiff {
	key := snapshotIDKey(id)
	if key == "" {
		return diff
	}
	matchesObject := func(obj SnapshotChange) bool {
		return snapshotIDKey(obj.ID) == key
	}
	matchesMapping := func(mapping SnapshotMapping) bool {
		return snapshotIDKey(mapping.SourceID) == key || snapshotIDKey(mapping.TargetID) == key
	}
	diff.Added = filterSnapshotRows(diff.Added, matchesObject)
	diff.Removed = filterSnapshotRows(diff.Removed, matchesObject)
	diff.Changed = filterSnapshotRows(diff.Changed, matchesObject)
	diff.AddedMappings = filterSnapshotRows(diff.AddedMappings, matchesMapping)
	diff.RemovedMappings = filterSnapshotRows(diff.RemovedMappings, matchesMapping)
	diff.ChangedMappings = filterSnapshotRows(diff.ChangedMappings, func(change SnapshotMappingChange) bool {
		return matchesMapping(change.SnapshotMapping)
	})
	matchesReference := func(ref SnapshotReference) bool {
		return snapshotIDKey(ref.SourceID) == key || snapshotIDKey(ref.TargetID) == key || snapshotIDKey(ref.Reference) == key
	}
	diff.UnresolvedReferences = filterSnapshotRows(diff.UnresolvedReferences, matchesReference)
	diff.ResolvedReferences = filterSnapshotRows(diff.ResolvedReferences, matchesReference)
	return diff
}

func filterSnapshotRows[T any](rows []T, matches func(T) bool) []T {
	var filtered []T
	for _, row := range rows {
		if matches(row) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

type SnapshotChange struct {
	Kind          string
	ID            string
	BeforeName    string
	AfterName     string
	ChangedFields []string
}

type snapshotKey struct {
	kind string
	id   string
}

type snapshotObject struct {
	id, name string
	fields   any
}

type snapshot struct {
	version    string
	objects    map[snapshotKey]snapshotObject
	mappings   map[snapshotMappingKey]snapshotMappingEvidence
	references map[snapshotReferenceKey]SnapshotReference
}

// CompareSnapshots reads and compares two local bundles for the selected ATT&CK
// domain (for example, "enterprise-attack"). It does not use or write the cache.
func CompareSnapshots(from, to, domain string) (SnapshotDiff, error) {
	before, after, err := readSnapshotPair(from, to, domain)
	if err != nil {
		return SnapshotDiff{}, err
	}
	return compareSnapshots(before, after), nil
}

func readSnapshotPair(from, to, domain string) (snapshot, snapshot, error) {
	before, err := readSnapshot(from, domain)
	if err != nil {
		return snapshot{}, snapshot{}, fmt.Errorf("from snapshot %q: %w", from, err)
	}
	after, err := readSnapshot(to, domain)
	if err != nil {
		return snapshot{}, snapshot{}, fmt.Errorf("to snapshot %q: %w", to, err)
	}
	return before, after, nil
}

func compareSnapshots(before, after snapshot) SnapshotDiff {
	diff := SnapshotDiff{FromVersion: before.version, ToVersion: after.version}
	diff.AddedMappings, diff.RemovedMappings, diff.ChangedMappings = compareSnapshotMappings(before, after)
	diff.UnresolvedReferences, diff.ResolvedReferences = compareSnapshotReferences(before.references, after.references)
	for key, next := range after.objects {
		old, found := before.objects[key]
		switch {
		case !found:
			diff.Added = append(diff.Added, SnapshotChange{Kind: key.kind, ID: next.id, AfterName: next.name})
		case !reflect.DeepEqual(old.fields, next.fields):
			diff.Changed = append(diff.Changed, SnapshotChange{
				Kind: key.kind, ID: next.id, BeforeName: old.name, AfterName: next.name,
				ChangedFields: snapshotChangedFields(old.fields, next.fields),
			})
		}
	}
	for key, old := range before.objects {
		if _, found := after.objects[key]; !found {
			diff.Removed = append(diff.Removed, SnapshotChange{Kind: key.kind, ID: old.id, BeforeName: old.name})
		}
	}
	for _, changes := range [][]SnapshotChange{diff.Added, diff.Removed, diff.Changed} {
		slices.SortFunc(changes, func(a, b SnapshotChange) int {
			return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
		})
	}
	return diff
}

// Matching object kinds have the same normalized struct type. Use its cache
// field names so labels stay in sync with what the comparison already checks.
func snapshotChangedFields(before, after any) []string {
	old, next := reflect.ValueOf(before), reflect.ValueOf(after)
	var changed []string
	for i := 0; i < old.NumField(); i++ {
		if reflect.DeepEqual(old.Field(i).Interface(), next.Field(i).Interface()) {
			continue
		}
		changed = append(changed, snapshotFieldLabel(old.Type().Field(i)))
	}
	slices.Sort(changed)
	return changed
}

func snapshotFieldLabel(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	if name == "" || name == "-" {
		return field.Name
	}
	return name
}

func readSnapshot(path, domain string) (snapshot, error) {
	var bundle stixBundle
	if err := loadJSON(path, &bundle); err != nil {
		return snapshot{}, err
	}
	if bundle.Type != "bundle" {
		return snapshot{}, fmt.Errorf("expected a raw STIX bundle, not a normalized cache")
	}

	foundMatrix := false
	for _, obj := range bundle.Objects {
		if obj.Type != "x-mitre-matrix" || obj.Revoked || obj.XMitreDeprecated {
			continue
		}
		if len(obj.XMitreDomains) != 1 || obj.XMitreDomains[0] == "" {
			return snapshot{}, fmt.Errorf("active matrix must declare exactly one ATT&CK domain")
		}
		if obj.XMitreDomains[0] != domain {
			return snapshot{}, fmt.Errorf("bundle declares matrix %q; expected %q", obj.XMitreDomains[0], domain)
		}
		foundMatrix = true
	}
	if !foundMatrix {
		return snapshot{}, fmt.Errorf("bundle has no active ATT&CK matrix")
	}

	// Compare each object's own content, not detection notes copied from linked objects.
	cache := normalizeSTIXBundle(bundle, false)
	objects, err := snapshotObjects(cache)
	if err != nil {
		return snapshot{}, err
	}
	return snapshot{
		version:    cache.DatasetVersion,
		objects:    objects,
		mappings:   snapshotMappings(cache.Relationships, objects),
		references: snapshotReferences(cache),
	}, nil
}

func snapshotObjectKey(kind, id string) snapshotKey {
	return snapshotKey{kind: kind, id: snapshotIDKey(id)}
}

func snapshotIDKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func snapshotObjects(cache CacheData) (map[snapshotKey]snapshotObject, error) {
	objects := make(map[snapshotKey]snapshotObject)
	var err error
	add := func(kind, id, name string, fields any) {
		if err != nil {
			return
		}
		key := snapshotObjectKey(kind, id)
		switch {
		case key.id == "" || strings.ContainsFunc(id, unicode.IsControl):
			err = fmt.Errorf("invalid %s ID %q", kind, id)
		case objects[key].id != "":
			err = fmt.Errorf("duplicate %s ID %q", kind, id)
		default:
			objects[key] = snapshotObject{id: id, name: name, fields: fields}
		}
	}
	for _, obj := range cache.Tactics {
		add("tactic", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Techniques {
		obj.Tactics = snapshotStringSet(obj.Tactics)
		obj.Platforms = snapshotStringSet(obj.Platforms)
		obj.DataSources = snapshotStringSet(obj.DataSources)
		obj.DataComponents = snapshotStringSet(obj.DataComponents)
		add("technique", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Groups {
		obj.Aliases = snapshotStringSet(obj.Aliases)
		add("group", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Mitigations {
		add("mitigation", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Softwares {
		obj.Aliases = snapshotStringSet(obj.Aliases)
		add("software", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Campaigns {
		obj.Aliases = snapshotStringSet(obj.Aliases)
		add("campaign", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.DataComponents {
		add("data-component", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.DetectionStrategies {
		obj.Analytics = snapshotStringSet(obj.Analytics)
		add("detection", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Analytics {
		// Component IDs are resolved from log sources, whose original refs are compared.
		obj.DataComponents = nil
		obj.Platforms = snapshotStringSet(obj.Platforms)
		obj.LogSources = snapshotSorted(obj.LogSources, func(a, b AnalyticLogSource) int {
			return cmp.Or(cmp.Compare(a.DataComponentRef, b.DataComponentRef), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Channel, b.Channel))
		})
		obj.MutableElements = snapshotSorted(obj.MutableElements, func(a, b MutableElement) int {
			return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Description, b.Description))
		})
		add("analytic", obj.ID, obj.Name, obj)
	}
	for _, obj := range cache.Assets {
		obj.Platforms = snapshotStringSet(obj.Platforms)
		obj.Sectors = snapshotStringSet(obj.Sectors)
		obj.RelatedAssets = slices.Clone(obj.RelatedAssets)
		for i := range obj.RelatedAssets {
			obj.RelatedAssets[i].Sectors = snapshotStringSet(obj.RelatedAssets[i].Sectors)
		}
		obj.RelatedAssets = snapshotSorted(obj.RelatedAssets, func(a, b RelatedAsset) int {
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Description, b.Description), slices.Compare(a.Sectors, b.Sectors))
		})
		add("asset", obj.ID, obj.Name, obj)
	}
	return objects, err
}

func snapshotStringSet(values []string) []string {
	return slices.Compact(snapshotSorted(values, cmp.Compare[string]))
}

func snapshotSorted[T any](values []T, compare func(T, T) int) []T {
	if len(values) == 0 {
		return nil
	}
	out := slices.Clone(values)
	slices.SortFunc(out, compare)
	return out
}
