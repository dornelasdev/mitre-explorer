package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"mitre-explorer/internal/attack"
)

func TestTacticCommandsUseBundleMetadata(t *testing.T) {
	cache, err := attack.BuildCacheDataFromSTIX(filepath.Join("..", "attack", "testdata", "tactics.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		args   []string
		input  string
		want   []string
		absent []string
	}{
		{"list", []string{"list", "tactics"}, "", []string{"Showing 1-3 of 3", "TA9002", "TA9001", "unlisted-phase"}, []string{"Revoked Tactic"}},
		{"detail", []string{"tactic", "ta9002"}, "", []string{"ID: TA9002", "Short name: example-phase", "Documentation for this example tactic.", "Mapped techniques: 1"}, []string{"T9000"}},
		{"mapped", []string{"tactic", "Zulu Tactic", "-t", "-d"}, "", []string{"T9000", "Mapped Example"}, []string{"T9001"}},
		{"empty tactic", []string{"tactic", "alpha", "-t"}, "", []string{"TA9001", "Mapped techniques: 0", "No techniques mapped"}, nil},
		{"filter ID", []string{"list", "techniques", "--tactic", "TA9002"}, "", []string{"T9000", "Showing 1-1 of 1"}, []string{"T9001"}},
		{"status", []string{"status"}, "", []string{"Known tactics: 1", "Unknown tactics: 1", "Unknown tactic names: unlisted-phase"}, nil},
		{"guided", nil, "1\n1\n1\n1\nb\nb\nq\nq\nq\n", []string{"[1] TA9002 Zulu Tactic", "Tactic Details", "Technique Details", "ID: T9000"}, []string{"Invalid selection."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, output, diagnostics, _ := newMatrixFixtureApp(t, mobileMatrix, tc.input)
			if err := attack.SaveCacheData(app.matrix.CachePath, cache); err != nil {
				t.Fatal(err)
			}
			if code := app.Run(tc.args, "test"); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("exit %d: %s", code, diagnostics.String())
			}
			got := output.String()
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q:\n%s", want, got)
				}
			}
			for _, unwanted := range tc.absent {
				if strings.Contains(got, unwanted) {
					t.Errorf("unexpected %q:\n%s", unwanted, got)
				}
			}
			if tc.name == "list" && strings.Index(got, "TA9002") > strings.Index(got, "TA9001") {
				t.Errorf("tactics were reordered:\n%s", got)
			}
		})
	}
}

func TestTacticCommandValidationAndOlderCache(t *testing.T) {
	app, _, diagnostics, _ := newMatrixFixtureApp(t, icsMatrix, "")
	if code := app.Run([]string{"tactic", "TA0107"}, "test"); code != 1 || !strings.Contains(diagnostics.String(), "update --rebuild --matrix ics") {
		t.Fatalf("older cache did not get rebuild guidance: %d %s", code, diagnostics.String())
	}
	app.matrix.CachePath = filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{{"tactic"}, {"tactic", "TA0107", "-d"}, {"tactic", "TA0107", "--components"}} {
		diagnostics.Reset()
		if code := app.Run(args, "test"); code != 2 || strings.Contains(diagnostics.String(), "load ics cache") {
			t.Errorf("invalid %v reached cache: %d %s", args, code, diagnostics.String())
		}
	}
}
