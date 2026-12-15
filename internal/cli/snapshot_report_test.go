package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mitre-explorer/internal/attack"
)

func TestCompareMarkdownMatchesFilteredTerminal(t *testing.T) {
	refs := filepath.Join("..", "attack", "testdata")
	for _, tc := range []struct {
		name, from, to, id string
		want, absent       []string
	}{
		{
			name: "object and mapping changes",
			from: "testdata/snapshot-filter-before.json", to: "testdata/snapshot-filter-after.json", id: "T1001.001",
			want: []string{
				"## Objects\n\n| Added | Removed | Changed |\n| --- | --- | --- |\n| 0 | 0 | 1 |",
				"| Changed | technique | T1001.001 | Original focus | Renamed focus | name |",
				"## Mappings\n\n| Added | Removed | Changed |\n| --- | --- | --- |\n| 1 | 1 | 1 |",
				"| Added | group | G1001 | uses | technique | T1001.001 |  |\n" +
					"| Removed | technique | T1001.001 | subtechnique-of | technique | T1001 |  |\n" +
					"| Changed | mitigation | M1001 | mitigates | technique | T1001.001 | description |",
			},
			absent: []string{"T1002", "T1003", "T1004", "## Detection Reference Changes"},
		},
		{
			name: "mapping evidence labels",
			from: "testdata/snapshot-mapping-before.json", to: "testdata/snapshot-mapping-after.json", id: "G1001",
			want:   []string{"| Changed | group | G1001 | uses | technique | T1001 | description, citations |"},
			absent: []string{"Example procedure", "example.invalid"},
		},
		{
			name: "both reference transitions",
			from: filepath.Join(refs, "snapshot-refs-before.json"), to: filepath.Join(refs, "snapshot-refs-after.json"), id: "AN1003",
			want: []string{
				"## Detection Reference Changes\n\n| Newly unresolved | Resolved |\n| --- | --- |\n| 1 | 1 |",
				"| Newly unresolved | AN1003 | data-component | DC1001 | x-mitre-data-component--removed |\n" +
					"| Resolved | AN1003 | data-component | DC1002 | x-mitre-data-component--added |",
			},
			absent: []string{"DET1001", "AN1001", "AN1002"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"compare", "--from", tc.from, "--to", tc.to, "--id", tc.id, "--plain"}
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			if code := app.Run(args, "v1.2"); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("baseline exit %d: %s", code, &diagnostics)
			}
			baseline := out.String()

			// A repeated export (including the implicit Markdown format) must
			// produce identical bytes and the same terminal results.
			dir := t.TempDir()
			var previous []byte
			for i := 0; i < 2; i++ {
				path := filepath.Join(dir, "reports", strconv.Itoa(i)+".md")
				exportArgs := append(append([]string(nil), args...), "--out", path)
				if i == 0 {
					exportArgs = append(exportArgs, "--format", "md")
				}
				out.Reset()
				if code := app.Run(exportArgs, "v1.2"); code != 0 || diagnostics.Len() != 0 {
					t.Fatalf("export exit %d: %s", code, &diagnostics)
				}
				if got, want := out.String(), baseline+"\nExported comparison to "+strconv.Quote(path)+"\n"; got != want {
					t.Errorf("export altered the terminal diff:\n%s", got)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if i > 0 && !bytes.Equal(previous, data) {
					t.Fatal("same comparison produced different Markdown")
				}
				previous = data
			}
			report := string(previous)
			for _, want := range append([]string{"| Matrix | enterprise |", "| ID filter | " + tc.id + " |"}, tc.want...) {
				if !strings.Contains(report, want) {
					t.Errorf("missing %q:\n%s", want, report)
				}
			}
			for _, absent := range append([]string{"\x1b"}, tc.absent...) {
				if strings.Contains(report, absent) {
					t.Errorf("unexpected %q:\n%s", absent, report)
				}
			}
		})
	}
}

func TestCompareMarkdownDoesNotOverwriteSnapshot(t *testing.T) {
	fixture := "testdata/snapshot-object-before.json"
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	from := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(from, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	code := app.Run([]string{"compare", "--from", from, "--to", fixture, "--out", from, "--plain"}, "v1.2")
	if code != 1 || !strings.Contains(diagnostics.String(), "write comparison report") || strings.Contains(out.String(), "Exported") {
		t.Fatalf("unexpected result: exit %d, out %q, err %q", code, &out, &diagnostics)
	}
	got, err := os.ReadFile(from)
	if err != nil || !bytes.Equal(data, got) {
		t.Fatalf("snapshot was changed: %v", err)
	}
}

func TestSnapshotMarkdownTreatsBundleNamesAsText(t *testing.T) {
	report := snapshotMarkdownReport("enterprise", "old|snapshot.json", "new.json", "", attack.SnapshotDiff{
		Added: []attack.SnapshotChange{{Kind: "technique", ID: "T1001", AfterName: "<img> ![raw](url)\nmore|text"}},
	})
	if !strings.Contains(report, `old\|snapshot.json`) || !strings.Contains(report, `&lt;img&gt; !&#91;raw&#93;(url) more\|text`) {
		t.Errorf("Markdown structure not escaped:\n%s", report)
	}
}
