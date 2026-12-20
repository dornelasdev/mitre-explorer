package review

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTrackingKeysOrderAndEvidence(t *testing.T) {
	finding := Finding{Kind: "changed-path", Subject: []string{"T1001", "DET1001"}, Evidence: []string{"second", "first"}}
	id, revision := finding.TrackingKeys("enterprise")
	slices.Reverse(finding.Evidence)
	if same, rev := finding.TrackingKeys("enterprise"); id != same || revision != rev {
		t.Fatal("evidence ordering changed the keys")
	}
	if other, _ := finding.TrackingKeys("mobile"); id == other {
		t.Fatal("matrix must be part of the ID")
	}
	finding.Evidence[0] = "changed"
	if same, rev := finding.TrackingKeys("enterprise"); id != same || revision == rev {
		t.Fatal("changed evidence must change the revision, not the ID")
	}
}

func TestLoadRecordsValidatesFile(t *testing.T) {
	row := fmt.Sprintf(`{"id":"F-%s","evidence":"%s","status":"reviewed","owner":"Ada"}`, strings.Repeat("a", 24), strings.Repeat("b", 64))
	for _, tc := range []struct {
		input, want string
	}{
		{"[" + row + "]", ""},
		{"[" + row + "," + row + "]", "duplicate review"},
		{strings.Replace(row, "Ada", "", 1), "cannot unmarshal"},
		{"[" + strings.Replace(row, "reviewed", "closed", 1) + "]", "status must be"},
		{"[" + strings.Replace(row, "Ada", " ", 1) + "]", "requires an owner"},
		{"[] []", "expected one JSON array"},
		{"null", "expected an array"},
	} {
		path := filepath.Join(t.TempDir(), "reviews.json")
		if err := os.WriteFile(path, []byte(tc.input), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadRecords(path); tc.want == "" {
			if err != nil || len(got) != 1 {
				t.Fatalf("records = %+v, %v", got, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("error = %v; want %q", err, tc.want)
		}
	}
}
