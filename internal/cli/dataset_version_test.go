package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mitre-explorer/internal/attack"
)

func TestStatusAndReportsUseCachedDatasetVersion(t *testing.T) {
	for _, tc := range []struct {
		matrix        MatrixConfig
		version, want string
	}{
		{enterpriseMatrix, "20.0", "20.0"},
		{mobileMatrix, "20.1", "20.1"},
		{icsMatrix, "", "Unknown"},
	} {
		t.Run(tc.matrix.Name, func(t *testing.T) {
			app, output, diagnostics, cache := newMatrixFixtureApp(t, tc.matrix, "")
			cache.DatasetVersion = tc.version
			if err := attack.SaveCacheData(app.matrix.CachePath, cache); err != nil {
				t.Fatal(err)
			}
			if err := attack.SaveUpdateMeta(app.matrix.MetaPath, attack.UpdateMeta{ETag: `"99.1"`}); err != nil {
				t.Fatal(err)
			}
			raw := `{"objects":[{"type":"x-mitre-collection","x_mitre_version":"99.2"}]}`
			if err := os.WriteFile(app.matrix.RawPath, []byte(raw), 0o644); err != nil {
				t.Fatal(err)
			}
			if code := app.Run([]string{"status"}, "v1.2"); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("status exit %d: %s", code, diagnostics.String())
			}
			for _, want := range []string{"MITRE Explorer v1.2\n", datasetVersionField + ": " + tc.want + "\n", `ETag: "99.1"`} {
				if got := output.String(); !strings.Contains(got, want) {
					t.Fatalf("status missing %q:\n%s", want, got)
				}
			}
			for _, report := range []struct {
				target, format, want string
			}{
				{"summary", "csv", datasetVersionField + "," + tc.want + "\n"},
				{"summary", "md", "| " + datasetVersionField + " | " + tc.want + " |"},
				{"techniques", "md", "| " + datasetVersionField + " | " + tc.want + " |"},
				{"techniques", "csv", "ID,Name,Tactics,Platforms,Data Components\n"},
			} {
				path := filepath.Join(t.TempDir(), "report."+report.format)
				args := []string{"export", report.target, "--format", report.format, "--out", path}
				if code := app.Run(args, "v1.2"); code != 0 || diagnostics.Len() != 0 {
					t.Fatalf("%v exit %d: %s", args, code, diagnostics.String())
				}
				data, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(data), report.want) {
					t.Fatalf("report missing %q: %v\n%s", report.want, err, data)
				}
				if report.target == "techniques" && report.format == "csv" && strings.Contains(string(data), datasetVersionField) {
					t.Fatal("data CSV unexpectedly gained extra metadata rows")
				}
			}
		})
	}
}
