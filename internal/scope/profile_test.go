package scope

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadProfileNormalizesAndSorts(t *testing.T) {
	got, err := LoadProfile("testdata/enterprise-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	want := Profile{
		Matrix:     "enterprise",
		Techniques: []string{"T1001.001", "T1003"},
		Analytics:  []string{"AN1001", "AN1002"},
		Telemetry:  []TelemetryDeclaration{{"DC1001", "available"}, {"DC1002", "unavailable"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profile = %+v; want %+v", got, want)
	}
}

func TestParseProfileWithOnlyAnalytics(t *testing.T) {
	got, err := parseProfile([]byte(`{"matrix":" Mobile ", "analytics":["an1001"]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Profile{Matrix: "mobile", Analytics: []string{"AN1001"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profile = %+v; want %+v", got, want)
	}
}

func TestParseProfileRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"bare array", `[]`, "expected a JSON object"},
		{"second object", `{"matrix":"enterprise","techniques":["T1001"]} {}`, "expected only one JSON object"},
		{"unknown key", `{"matrix":"enterprise","technique":["T1001"]}`, `unknown profile field "technique"`},
		{"required matrix", `{"techniques":["T1001"]}`, "matrix is required"},
		{"wrong matrix type", `{"matrix":1}`, "matrix must be a string"},
		{"unknown matrix", `{"matrix":"cloud","techniques":["T1001"]}`, `unsupported matrix "cloud"`},
		{"duplicate matrix", `{"matrix":"enterprise","matrix":"mobile","techniques":["T1001"]}`, `duplicate JSON key "matrix"`},
		{"empty scope", `{"matrix":"enterprise","techniques":[],"analytics":[]}`, "at least one watched"},
		{"null scope", `{"matrix":"enterprise","techniques":null}`, "techniques must be an array"},
		{"wrong watch type", `{"matrix":"enterprise","analytics":"AN1001"}`, "analytics must be an array"},
		{"invalid technique", `{"matrix":"enterprise","techniques":["T1001.01"]}`, "techniques[0]: invalid ATT&CK ID"},
		{"invalid analytic", `{"matrix":"enterprise","analytics":["T1001"]}`, "analytics[0]: invalid ATT&CK ID"},
		{"invalid component", `{"matrix":"enterprise","techniques":["T1001"],"telemetry":{"T1001":"available"}}`, "invalid data component ID"},
		{"null telemetry", `{"matrix":"enterprise","techniques":["T1001"],"telemetry":null}`, "telemetry: expected a JSON object"},
		{"wrong status", `{"matrix":"enterprise","techniques":["T1001"],"telemetry":{"DC1001":"unknown"}}`, "DC1001 status must be available or unavailable"},
		{"duplicate key", `{"matrix":"enterprise","techniques":["T1001"],"telemetry":{"DC1001":"available","DC1001":"available"}}`, `duplicate JSON key "DC1001"`},
		{"conflicting statuses", `{"matrix":"enterprise","techniques":["T1001"],"telemetry":{"DC1001":"available","dc1001":"unavailable"}}`, "conflicting telemetry declarations for DC1001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseProfile([]byte(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v; want %q", err, tc.want)
			}
		})
	}
}

func TestLoadProfileRejectsNonRegularAndOversizedInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.json")
	if err := os.WriteFile(path, make([]byte, maxProfileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, message := range map[string]string{dir: "regular JSON file", path: "exceeds 256 KiB"} {
		if _, err := LoadProfile(path); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("error = %v; want %q", err, message)
		}
	}
}
