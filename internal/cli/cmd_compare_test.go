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

func TestCompareCommandPrintsMappingsSeparately(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	const objects = `{"type":"bundle","objects":[
		{"type":"x-mitre-matrix","x_mitre_domains":["enterprise-attack"]},
		{"type":"intrusion-set","id":"intrusion-set--group","external_references":[{"source_name":"mitre-attack","external_id":"G1001"}]},
		{"type":"attack-pattern","id":"attack-pattern--example","external_references":[{"source_name":"mitre-attack","external_id":"T1001"}]},
		{"type":"course-of-action","id":"course-of-action--mitigation","external_references":[{"source_name":"mitre-attack","external_id":"M1001"}]},
	`
	for path, rel := range map[string]string{
		from: `{"type":"relationship","id":"relationship--mitigates","relationship_type":"mitigates","source_ref":"course-of-action--mitigation","target_ref":"attack-pattern--example"}`,
		to:   `{"type":"relationship","id":"relationship--uses","relationship_type":"uses","source_ref":"intrusion-set--group","target_ref":"attack-pattern--example"}`,
	} {
		if err := os.WriteFile(path, []byte(objects+rel+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	code := app.Run([]string{"compare", "--from", from, "--to", to, "--plain"}, "v1.2")
	if code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	for _, want := range []string{
		"Added: 0 | Removed: 0 | Changed: 0\n",
		"\nMappings\nAdded: 1 | Removed: 1 | Changed: 0\n",
		"  + [group] G1001 --uses--> [technique] T1001\n",
		"  - [mitigation] M1001 --mitigates--> [technique] T1001\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
}

func TestCompareCommandLabelsChangedMappingFields(t *testing.T) {
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	code := app.Run([]string{
		"compare", "--from", "testdata/snapshot-mapping-before.json",
		"--to", "testdata/snapshot-mapping-after.json", "--plain",
	}, "v1.2")
	if code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	for _, want := range []string{
		"Added: 0 | Removed: 0 | Changed: 0\n",
		"\nMappings\nAdded: 0 | Removed: 0 | Changed: 1\n",
		"  ~ [group] G1001 --uses--> [technique] T1001 (description, citations)\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if strings.Contains(out.String(), "Example procedure") || strings.Contains(out.String(), "example.invalid") {
		t.Errorf("comparison should not print procedure or citation contents:\n%s", &out)
	}
}

func TestCompareCommandLabelsChangedObjectFields(t *testing.T) {
	const from = "testdata/snapshot-object-before.json"
	const to = "testdata/snapshot-object-after.json"
	for _, tc := range []struct {
		name, target, want, absent string
	}{
		{
			name: "rename only", target: to,
			want:   "\nAdded: 0 | Removed: 0 | Changed: 1\n\nChanged\n  [technique] T1001 \"Original technique\" -> \"Renamed technique\" (name)\n",
			absent: "(description",
		},
		{
			name: "identical", target: from,
			want:   "\nAdded: 0 | Removed: 0 | Changed: 0\n\nMappings\n",
			absent: "\nChanged\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			code := app.Run([]string{"compare", "--from", from, "--to", tc.target, "--plain"}, "v1.2")
			if code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("exit %d: %s", code, &diagnostics)
			}
			output := out.String()
			if !strings.Contains(output, tc.want) || strings.Contains(output, tc.absent) {
				t.Errorf("expected %q and not %q in:\n%s", tc.want, tc.absent, output)
			}
			if !strings.Contains(output, "\nMappings\nAdded: 0 | Removed: 0 | Changed: 0\n") {
				t.Errorf("object-only comparison should not report any mapping changes:\n%s", output)
			}
		})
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
