package review

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

type Record struct {
	ID       string `json:"id"`
	Evidence string `json:"evidence"`
	Owner    string `json:"owner"`
	Status   string `json:"status"`
	Note     string `json:"note,omitempty"`
}

const maxReviewBytes = 256 * 1024

var (
	recordID        = regexp.MustCompile(`^F-[a-f0-9]{24}$`)
	evidenceVersion = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func ValidFindingID(id string) bool {
	return recordID.MatchString(id)
}

// TrackingKeys separates a stable subject ID from the evidence that was reviewed.
// Neither depends on snapshot filenames or ordering.
func (finding Finding) TrackingKeys(matrix string) (id, evidence string) {
	subject := slices.Clone(finding.Subject)
	for i := range subject {
		// The stored reference itself is case-sensitive.
		if finding.Kind != "unresolved-reference" || i != 2 {
			subject[i] = strings.ToLower(strings.TrimSpace(subject[i]))
		}
	}
	key := fmt.Sprintf("%q %q %q", matrix, finding.Kind, subject)
	digest := sha256.Sum256([]byte("triage-id-v1 " + key))
	details := slices.Clone(finding.Evidence)
	slices.Sort(details)
	revision := sha256.Sum256(fmt.Appendf(nil, "triage-evidence-v1 %s %q %q", key, details, finding.revision))
	return fmt.Sprintf("F-%x", digest[:12]), fmt.Sprintf("%x", revision)
}

// LoadRecords reads a local analyst-maintained file. It never writes to the file.
func LoadRecords(path string) (map[string]Record, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular review file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxReviewBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReviewBytes {
		return nil, fmt.Errorf("review file exceeds %d KiB", maxReviewBytes/1024)
	}
	var rows []Record
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, fmt.Errorf("expected an array of review records")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("expected one JSON array")
	}
	records := make(map[string]Record, len(rows))
	for i, row := range rows {
		if !ValidFindingID(row.ID) || !evidenceVersion.MatchString(row.Evidence) {
			return nil, fmt.Errorf("review %d: invalid finding ID or evidence revision", i+1)
		}
		if _, exists := records[row.ID]; exists {
			return nil, fmt.Errorf("duplicate review for %s", row.ID)
		}
		row.Owner = strings.TrimSpace(row.Owner)
		if row.Owner == "" || len(row.Owner) > 120 || len(row.Note) > 500 {
			return nil, fmt.Errorf("review %s requires an owner (1-120 bytes) and accepts a note up to 500 bytes", row.ID)
		}
		switch row.Status {
		case "open", "in-progress", "reviewed":
		default:
			return nil, fmt.Errorf("review %s: status must be open, in-progress, or reviewed", row.ID)
		}
		records[row.ID] = row
	}
	return records, nil
}
