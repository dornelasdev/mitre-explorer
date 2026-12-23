package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mitre-explorer/internal/review"
)

func TestTriageFocusViews(t *testing.T) {
	args := []string{"triage", "--profile", "../scope/testdata/enterprise-profile.json",
		"--from", "../attack/testdata/impact-before.json", "--to", "../attack/testdata/impact-after.json", "--plain"}
	run := func(extra ...string) (int, string, string) {
		var out, diagnostics bytes.Buffer
		app := NewWithStreams(nil, &out, &diagnostics)
		code := app.Run(append(slices.Clone(args), extra...), "test")
		return code, out.String(), diagnostics.String()
	}
	code, full, diag := run("--queue")
	if code != 0 {
		t.Fatal(diag)
	}
	var ids, revisions []string
	for _, line := range strings.Split(full, "\n") {
		if id, ok := strings.CutPrefix(line, "    Finding ID: "); ok {
			ids = append(ids, id)
		}
		if revision, ok := strings.CutPrefix(line, "    Evidence revision: "); ok {
			revisions = append(revisions, revision)
		}
	}
	if len(ids) != 8 || len(revisions) != len(ids) {
		t.Fatalf("unexpected queue: %s", full)
	}
	records := []review.Record{
		{ID: ids[0], Evidence: revisions[0], Owner: "Reviewed analyst", Status: "reviewed"},
		{ID: ids[1], Evidence: strings.Repeat("0", 64), Owner: "Stale analyst", Status: "reviewed"},
		{ID: ids[2], Evidence: revisions[2], Owner: "Open analyst", Status: "open"},
	}
	path := filepath.Join(t.TempDir(), "reviews.json")
	data, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, pending, diag := run("--reviews", path, "--pending")
	if code != 0 || !strings.Contains(pending, "Findings: 6 of 8") || !strings.Contains(pending, "needs re-review (owner: \"Stale analyst\")") {
		t.Fatalf("pending: exit %d: %s\n%s", code, diag, pending)
	}
	for _, unwanted := range []string{ids[0], ids[2], "Evidence:", "Paths added:"} {
		if strings.Contains(pending, unwanted) {
			t.Errorf("pending printed %q: %s", unwanted, pending)
		}
	}
	var gotIDs []string
	for _, line := range strings.Split(pending, "\n") {
		if id, _, ok := strings.Cut(strings.TrimSpace(line), " "); ok && review.ValidFindingID(id) {
			gotIDs = append(gotIDs, id)
		}
	}
	if want := append([]string{ids[1]}, ids[3:]...); !slices.Equal(gotIDs, want) {
		t.Errorf("pending IDs = %v; want %v", gotIDs, want)
	}
	code, found, diag := run("--reviews", path, "--finding", ids[0])
	if code != 0 || strings.Count(found, "Finding ID:") != 1 || !strings.Contains(found, ids[0]) ||
		!strings.Contains(found, "Evidence:") || !strings.Contains(found, "Reviewed analyst") ||
		strings.Contains(found, "Paths added:") {
		t.Fatalf("exact lookup: exit %d: %s\n%s", code, diag, found)
	}
	for _, tc := range []struct {
		extra []string
		code  int
		want  string
	}{
		{[]string{"--finding", ids[0][:10]}, 2, "requires the full finding ID"},
		{[]string{"--finding", "F-" + strings.Repeat("0", 24)}, 1, "not found in the current review queue"},
		{[]string{"--finding", ids[0], "--pending"}, 2, "cannot be combined"},
	} {
		code, _, diag := run(tc.extra...)
		if code != tc.code || !strings.Contains(diag, tc.want) {
			t.Errorf("%v: exit %d: %s", tc.extra, code, diag)
		}
	}
	if current, err := os.ReadFile(path); err != nil || !bytes.Equal(current, data) {
		t.Fatalf("review file was modified: %v", err)
	}
}
