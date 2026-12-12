package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestDataComponentCommands(t *testing.T) {
	fixture := filepath.Join("..", "attack", "testdata", "component-analytics-cache.json")
	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		want           []string
		absent         []string
		wantDiagnostic string
	}{
		{"details only", []string{"data-component", "Example Component"}, 0, []string{"Data Component Details", "ID: DC0001", "Mapped analytics: 2", "Fixture component."}, []string{"AN0001"}, ""},
		{"mapped analytics", []string{"data-component", "dc0001", "--analytics"}, 0, []string{"Mapped Analytics", "Found 2 analytic(s)", "AN0001", "AN0002"}, []string{"AN0003", "AN0004"}, ""},
		{"STIX input", []string{"data-component", "x-mitre-data-component--example", "-a"}, 0, []string{"ID: DC0001", "Found 2 analytic(s)"}, nil, ""},
		{"empty mapping", []string{"data-component", "DC0002", "-a"}, 0, []string{"Mapped analytics: 0", "No analytics mapped for this data component."}, []string{"AN0003"}, ""},
		{"missing component", []string{"data-component", "DC9999", "-a"}, 1, nil, nil, "data component \"DC9999\" not found in cache"},
		{"no operand", []string{"data-component"}, 2, nil, nil, "requires an ID or name"},
		{"unsupported flag", []string{"data-component", "DC0001", "--components"}, 2, nil, nil, "does not support -c/--components"},
		{"help", []string{"help", "data-component"}, 0, []string{"data-component <component_id_or_name>", "-a, --analytics"}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &output, &diagnostics)
			app.useColor = false
			app.matrix.CachePath = fixture
			if tc.code == 2 {
				app.matrix.CachePath = filepath.Join(t.TempDir(), "missing.json")
			}
			if code := app.Run(tc.args, "test"); code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, &diagnostics)
			}
			if (tc.wantDiagnostic == "" && diagnostics.Len() != 0) || !strings.Contains(diagnostics.String(), tc.wantDiagnostic) {
				t.Errorf("unexpected diagnostics: %s", &diagnostics)
			}
			for _, want := range tc.want {
				if !strings.Contains(output.String(), want) {
					t.Errorf("missing %q:\n%s", want, &output)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(output.String(), absent) {
					t.Errorf("unexpected %q:\n%s", absent, &output)
				}
			}
			if tc.name == "mapped analytics" && (strings.Count(output.String(), "AN0001") != 1 ||
				strings.Index(output.String(), "AN0001") >= strings.Index(output.String(), "AN0002")) {
				t.Errorf("analytics should be unique and sorted by ID:\n%s", &output)
			}
		})
	}
}
