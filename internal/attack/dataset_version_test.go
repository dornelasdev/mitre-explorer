package attack

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDatasetVersionFromCollection(t *testing.T) {
	for _, tc := range []struct {
		name, objects, want string
	}{
		{"collection", `{"type":"x-mitre-collection","x_mitre_version":" 20.0 "}`, "20.0"},
		{"no collection", `{"type":"attack-pattern","x_mitre_version":"3.5"}`, ""},
		{"spec version is not dataset version", `{"type":"x-mitre-collection","x_mitre_attack_spec_version":"3.3.0"}`, ""},
		{"blank or malformed", `{"type":"x-mitre-collection","x_mitre_version":20},{"type":"x-mitre-collection","x_mitre_version":" "}`, ""},
		{"inactive ignored", `{"type":"x-mitre-collection","revoked":true,"x_mitre_version":"19.0"},{"type":"x-mitre-collection","x_mitre_deprecated":true,"x_mitre_version":"19.1"},{"type":"x-mitre-collection","x_mitre_version":"20.1"}`, "20.1"},
		{"agreeing collections", `{"type":"x-mitre-collection","x_mitre_version":"20.0"},{"type":"x-mitre-collection","x_mitre_version":"20.0"}`, "20.0"},
		{"conflicting collections", `{"type":"x-mitre-collection","x_mitre_version":"20.0"},{"type":"x-mitre-collection","x_mitre_version":"20.1"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			raw := filepath.Join(dir, "raw.json")
			if err := os.WriteFile(raw, []byte(`{"objects":[`+tc.objects+`]}`), 0o644); err != nil {
				t.Fatal(err)
			}
			cache, err := BuildCacheDataFromSTIX(raw)
			if err != nil || cache.DatasetVersion != tc.want {
				t.Fatalf("normalized version = %q, err = %v; want %q", cache.DatasetVersion, err, tc.want)
			}
			path := filepath.Join(dir, "cache.json")
			if err := SaveCacheData(path, cache); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadCacheData(path)
			if err != nil || loaded.DatasetVersion != tc.want {
				t.Fatalf("cached version = %q, err = %v; want %q", loaded.DatasetVersion, err, tc.want)
			}
		})
	}
}
