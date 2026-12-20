package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mitre-explorer/internal/review"
)

func TestTriageKeepsReviewAndDetectsRevisedEvidence(t *testing.T) {
	fixtures := filepath.Join("..", "attack", "testdata")
	profile := filepath.Join("..", "scope", "testdata", "enterprise-profile.json")
	before := filepath.Join(fixtures, "impact-before.json")
	after := filepath.Join(fixtures, "impact-after.json")
	dir := t.TempDir()
	state := filepath.Join(dir, "reviews.json")
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	run := func(from, to string, extra ...string) string {
		t.Helper()
		out.Reset()
		args := []string{"triage", "--profile", profile, "--from", from, "--to", to, "--plain"}
		if code := app.Run(append(args, extra...), "test"); code != 0 || diagnostics.Len() != 0 {
			t.Fatalf("exit %d: %s", code, &diagnostics)
		}
		report := out.String()
		if _, block, found := strings.Cut(report, "[informational] changed-path:"); found {
			if next := strings.Index(block, "\n  ["); next != -1 {
				block = block[:next]
			}
			return block
		}
		t.Fatalf("changed path missing:\n%s", report)
		return ""
	}
	value := func(block, label string) string {
		t.Helper()
		for _, line := range strings.Split(block, "\n") {
			if result, found := strings.CutPrefix(strings.TrimSpace(line), label); found {
				return result
			}
		}
		t.Fatalf("missing %s: %s", label, block)
		return ""
	}
	original := run(before, after, "--queue")
	record := review.Record{
		ID: value(original, "Finding ID: "), Evidence: value(original, "Evidence revision: "),
		Owner: "Fixture analyst", Status: "reviewed", Note: "Checked the metadata.",
	}
	data, err := json.Marshal([]review.Record{record})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, data, 0o600); err != nil {
		t.Fatal(err)
	}
	copyFixture := func(source, name string) (string, []byte) {
		t.Helper()
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(dir, name)
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return dest, data
	}
	movedBefore, _ := copyFixture(before, "renamed-before.json")
	movedAfter, next := copyFixture(after, "renamed-after.json")
	same := run(movedBefore, movedAfter, "--reviews", state)
	if !strings.HasPrefix(same, strings.TrimSuffix(original, "\n")) ||
		!strings.Contains(same, `Review: reviewed (owner: "Fixture analyst")`) ||
		!strings.Contains(same, `Note: "Checked the metadata."`) || strings.Contains(same, "Needs re-review") {
		t.Fatalf("unchanged evidence did not keep saved review: %s", same)
	}
	revised := bytes.Replace(next, []byte("Revised wording."), []byte("Another revision."), 1)
	if bytes.Equal(next, revised) {
		t.Fatal("fixture no longer contains the mapping description")
	}
	if err := os.WriteFile(movedAfter, revised, 0o600); err != nil {
		t.Fatal(err)
	}
	stale := run(movedBefore, movedAfter, "--reviews", state)
	if value(stale, "Finding ID: ") != record.ID || value(stale, "Evidence revision: ") == record.Evidence ||
		!strings.Contains(stale, `Review: reviewed (owner: "Fixture analyst")`) || !strings.Contains(stale, "Needs re-review") {
		t.Fatalf("changed description did not flag the saved review: %s", stale)
	}
	if current, err := os.ReadFile(state); err != nil || !bytes.Equal(current, data) {
		t.Fatalf("review file was modified: %v", err)
	}
}
