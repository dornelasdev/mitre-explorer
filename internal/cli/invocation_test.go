package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBinaryHintsUseLaunchCommand(t *testing.T) {
	const invocation = "'./explorer preview'"
	for _, tc := range []struct {
		name, input, want string
		args              []string
		code              int
		missingCache      bool
	}{
		{"global help", "", "Usage: " + invocation + " <command>", []string{"help"}, 0, false},
		{"asset help example", "", invocation + " list assets --matrix ics", []string{"help", "list"}, 0, false},
		{"usage failure", "", invocation + " help <command>", []string{"unknown"}, 2, false},
		{"missing status cache", "", invocation + " update --matrix ics", []string{"status"}, 0, true},
		{"missing query cache", "", invocation + " update --matrix ics", []string{"search", "needle"}, 1, true},
		{"missing raw dataset", "", invocation + " update --matrix ics", []string{"update", "--rebuild"}, 1, false},
		{"guided recovery", "1\nq\n", invocation + " update --matrix ics", nil, 0, true},
		{"absent assets in cache", "", invocation + " update --rebuild --matrix ics", []string{"list", "assets"}, 0, false},
		{"absent assets for export", "", invocation + " update --rebuild --matrix ics", []string{"export", "assets", "--out", "unused.csv"}, 1, false},
		{"manual examples", "2\nq\n", "for example:\n  search powershell", nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, output, diagnostics, _ := newMatrixFixtureApp(t, icsMatrix, tc.input)
			app.invocation = invocation
			if tc.missingCache {
				app.matrix.CachePath = filepath.Join(t.TempDir(), "missing-cache.json")
			}
			if code := app.Run(tc.args, "test"); code != tc.code {
				t.Fatalf("exit %d, want %d; %s", code, tc.code, diagnostics.String())
			}
			got := output.String() + diagnostics.String()
			if !strings.Contains(got, tc.want) || strings.Contains(got, "go run .") {
				t.Fatalf("wrong command hint:\n%s", got)
			}
		})
	}
}
