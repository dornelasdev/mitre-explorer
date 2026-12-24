package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriageCommand(t *testing.T) {
	fixtures := filepath.Join("..", "attack", "testdata")
	from, to := filepath.Join(fixtures, "impact-before.json"), filepath.Join(fixtures, "impact-after.json")
	profile := filepath.Join("..", "scope", "testdata", "enterprise-profile.json")
	args := []string{"triage", "--profile", profile, "--from", from, "--to", to, "--plain"}
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	app.matrix.CachePath = filepath.Join(t.TempDir(), "no-cache.json")
	if code := app.Run(args, "test"); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	report := out.String()
	for _, want := range []string{
		"Paths added: 2 | Removed: 1 | Changed: 1",
		"Added Paths\n  AN1002 -> DC1003\n    Added link: AN1002 -> DC1003\n" +
			"  T1001.001 -> DET1001 -> AN1001 -> DC1002\n    Added link: AN1001 -> DC1002",
		"Removed Paths\n  T1001.001 -> DET1001 -> AN1001 -> DC1001\n    Removed link: AN1001 -> DC1001",
		"Changed Paths\n  T1003 -> DET1003 -> AN1003 -> DC1003\n    AN1003 fields: name\n    detects mapping fields: description",
		"Unresolved ATT&CK References\n" +
			"  AN1001 -> [data-component] \"x-mitre-data-component--old\" (DC1001 in other snapshot): unresolved in the to snapshot\n" +
			"  DET1003 -> [analytic] \"x-mitre-analytic--missing\": unresolved in both snapshots",
		"Local Telemetry Inventory\n" +
			"  DC1001 (resolved in the from snapshot): declared available\n" +
			"  DC1002 (resolved in the to snapshot): declared unavailable\n" +
			"  DC1003 (resolved in both snapshots): not inventoried (unknown)",
		"Telemetry declarations are not proof of working detection coverage.",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q:\n%s", want, report)
		}
	}
	for _, absent := range []string{"T1002", "DET1002", "x-mitre-analytic--unwatched", "Revised wording"} {
		if strings.Contains(report, absent) {
			t.Errorf("unexpected %q:\n%s", absent, report)
		}
	}
	if strings.Contains(report, "Defensive Review Queue") {
		t.Fatal("queue must be opt-in")
	}
	out.Reset()
	if code := app.Run(append(args, "--queue"), "test"); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("queue exit %d: %s", code, &diagnostics)
	}
	queued := out.String()
	if !strings.HasPrefix(queued, report) {
		t.Fatal("--queue changed the original report")
	}
	for _, want := range []string{
		"Defensive Review Queue\nFindings: 8",
		"[review first] unresolved-reference",
		"[review] telemetry-unavailable",
		"[informational] telemetry-unknown",
		"Evidence: AN1003 name: \"Original analytic\" -> \"Renamed analytic\"",
	} {
		if !strings.Contains(queued, want) {
			t.Errorf("missing %q:\n%s", want, queued)
		}
	}
	if strings.Index(queued, "[review first] unresolved-reference") >= strings.Index(queued, "[informational] changed-path") {
		t.Error("broken reference did not precede the rename")
	}
}

func TestTriageCommandRejectsInvalidInputs(t *testing.T) {
	fixtures := filepath.Join("..", "attack", "testdata")
	fixture := filepath.Join(fixtures, "impact-before.json")
	profile := filepath.Join("..", "scope", "testdata", "enterprise-profile.json")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"missing option", []string{"triage", "--profile", profile, "--from", fixture}, 2, "triage requires --profile, --from, and --to"},
		{"duplicate option", []string{"triage", "--from", fixture, "--from", fixture}, 2, "--from can only be used once"},
		{"matrix mismatch", []string{"triage", "--profile", profile, "--from", fixture, "--to", fixture, "--matrix", "mobile"}, 2, `profile matrix "enterprise" does not match selected matrix "mobile"`},
		{"missing snapshot", []string{"triage", "--profile", profile, "--from", fixture, "--to", filepath.Join(t.TempDir(), "missing.json")}, 1, "to snapshot "},
		{"duplicate gate", []string{"triage", "--fail-on-new-unresolved", "--fail-on-new-unresolved"}, 2, "--fail-on-new-unresolved can only be used once"},
		{"gate with pending", []string{"triage", "--profile", profile, "--from", fixture, "--to", fixture, "--pending", "--fail-on-new-unresolved"}, 2, "--fail-on-new-unresolved cannot be combined"},
		{"gate with finding", []string{"triage", "--profile", profile, "--from", fixture, "--to", fixture, "--finding", "F-8c2c160d1cde03755792455c", "--fail-on-new-unresolved"}, 2, "--fail-on-new-unresolved cannot be combined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			code := app.Run(append([]string{"--plain"}, tc.args...), "test")
			if code != tc.code || !strings.Contains(diagnostics.String(), tc.want) || strings.Contains(out.String(), "Paths added:") {
				t.Fatalf("exit %d: %s\n%s", code, &diagnostics, &out)
			}
		})
	}
}

func TestTriageReferenceRegressionGate(t *testing.T) {
	fixtures := filepath.Join("..", "attack", "testdata")
	before, after := filepath.Join(fixtures, "impact-before.json"), filepath.Join(fixtures, "impact-after.json")
	profile := filepath.Join("..", "scope", "testdata", "enterprise-profile.json")
	for _, tc := range []struct {
		name, from, to string
		code           int
		wantContext    []string
	}{
		{"newly unresolved", before, after, 1, []string{"x-mitre-analytic--missing", "declared unavailable", "not inventoried (unknown)"}},
		{"existing gap and telemetry", after, after, 0, []string{"unresolved in both snapshots", "declared unavailable", "not inventoried (unknown)"}},
		{"resolved reference", after, before, 0, []string{`"x-mitre-data-component--old" (DC1001 in other snapshot): unresolved in the from snapshot`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"triage", "--profile", profile, "--from", tc.from, "--to", tc.to, "--plain"}
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			if code := app.Run(args, "test"); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("normal triage exit %d: %s", code, &diagnostics)
			}
			report := out.String()
			for _, context := range tc.wantContext {
				if !strings.Contains(report, context) {
					t.Errorf("missing %q in %s", context, report)
				}
			}
			out.Reset()
			if code := app.Run(append(args, "--fail-on-new-unresolved"), "test"); code != tc.code {
				t.Fatalf("gate exit %d, want %d: %s\n%s", code, tc.code, &out, &diagnostics)
			}
			gate, found := strings.CutPrefix(out.String(), report)
			if !found {
				t.Fatalf("gate altered the original report:\n%s", &out)
			}
			if tc.code == 0 {
				if !strings.Contains(gate, "Reference regression gate: PASS") || diagnostics.Len() != 0 {
					t.Fatalf("expected clean pass: %s / %s", gate, &diagnostics)
				}
			} else {
				want := "\nReference regression gate: FAIL (1 newly unresolved watched reference(s))\n" +
					"  AN1001 -> [data-component] \"x-mitre-data-component--old\" (DC1001 in other snapshot)\n"
				if gate != want || !strings.Contains(diagnostics.String(), "Error: reference regression gate failed") {
					t.Fatalf("unexpected failure report: %s / %s", gate, &diagnostics)
				}
			}
		})
	}
}
