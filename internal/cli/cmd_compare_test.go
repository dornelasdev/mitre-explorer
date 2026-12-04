package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareCommandOffline(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "old bundle.json")
	to := filepath.Join(dir, "new bundle.json")
	write := func(path, objects string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"type":"bundle","objects":[{"type":"x-mitre-matrix","x_mitre_domains":["mobile-attack"]}`+objects+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(from, "")
	write(to, `,{"type":"x-mitre-collection","x_mitre_version":"20.1"},{"type":"attack-pattern","id":"attack-pattern--sample","name":"Example","external_references":[{"source_name":"mitre-attack","external_id":"T1401"}]}`)

	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	// Any attempt to load the working cache will fail.
	app.matrix, _ = matrixFor("mobile")
	app.matrix.CachePath = filepath.Join(dir, "missing", "mobile-cache.json")
	if code := app.Run([]string{"compare", "--from", from, "--to", to, "--plain"}, "v1.2"); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	for _, want := range []string{
		"Matrix: mobile", "dataset version: Unknown", "dataset version: 20.1",
		"Added: 1 | Removed: 0 | Changed: 0", `[technique] T1401 "Example"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if _, err := os.Stat(filepath.Dir(app.matrix.CachePath)); !os.IsNotExist(err) {
		t.Fatalf("working cache directory should not exist: %v", err)
	}
}

func TestCompareCommandErrorsAndHelp(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache.json")
	bad := filepath.Join(dir, "broken.json")
	for path, data := range map[string]string{cache: `{"techniques":[]}`, bad: `{"type":`} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"missing option", []string{"compare", "--from", "not-read.json"}, 2, "requires both --from and --to"},
		{"missing value", []string{"compare", "--from", "--to", "not-read.json"}, 2, "--from requires a value"},
		{"repeated option", []string{"compare", "--to", "a.json", "--to", "b.json"}, 2, "--to can only be used once"},
		{"unknown option", []string{"compare", "--file", "not-read.json"}, 2, "unknown compare option"},
		{"missing file", []string{"compare", "--from", filepath.Join(dir, "missing.json"), "--to", "not-read.json"}, 1, "from snapshot"},
		{"malformed JSON", []string{"compare", "--from", bad, "--to", "not-read.json"}, 1, "unexpected end of JSON input"},
		{"normalized cache", []string{"compare", "--from", cache, "--to", "not-read.json"}, 1, "expected a raw STIX bundle"},
		{"help", []string{"help", "compare"}, 0, "Usage: mitre-explorer compare --from"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			app.invocation = "mitre-explorer"
			got := app.Run(append([]string{"--plain"}, tc.args...), "v1.2")
			output := out.String()
			if tc.code != 0 {
				output = diagnostics.String()
				if strings.Contains(out.String(), "Snapshot Comparison") {
					t.Errorf("failure printed a comparison: %s", &out)
				}
			}
			if got != tc.code || !strings.Contains(output, tc.want) {
				t.Fatalf("exit %d, output %q; want %d and %q", got, output, tc.code, tc.want)
			}
		})
	}
}
