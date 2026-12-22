package scope

import (
	"strings"
	"testing"
)

func TestTelemetrySourcesAreExactAndDeduplicated(t *testing.T) {
	raw := `{"matrix":"enterprise","analytics":["AN1001"],"telemetry":{"DC1001":"available"},"telemetry_sources":[
		{"component":"dc1001","source":" Fixture ","channel":"Primary","status":"available"},
		{"component":"DC1001","source":"fixture","channel":"primary","status":"available"}
	]}`
	profile, err := parseProfile([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	inventory := profile.TelemetrySourceInventory()
	if len(profile.TelemetrySources) != 1 || inventory[NewTelemetrySourceKey("DC1001", "Fixture", "Primary")] != "available" {
		t.Fatalf("unexpected declarations: %+v", inventory)
	}
	for _, key := range []TelemetrySourceKey{
		NewTelemetrySourceKey("DC1001", "Fixture", "Secondary"),
		NewTelemetrySourceKey("DC1001", "Other", "Primary"),
		NewTelemetrySourceKey("DC1001", "Fixture", ""),
	} {
		if _, found := inventory[key]; found {
			t.Errorf("unexpected availability for %+v", key)
		}
	}
}

func TestTelemetrySourcesRejectInvalidDeclarations(t *testing.T) {
	const valid = `{"component":"DC1001","source":"s","channel":"c","status":"available"}`
	for _, tc := range []struct {
		input, want string
	}{
		{`null`, "must be an array"},
		{`[{"component":"DC1001","source":"s","status":"available"}]`, "source and channel are required"},
		{`[` + strings.Replace(valid, `"c"`, `"a\nb"`, 1) + `]`, "control characters"},
		{`[` + strings.Replace(valid, `"channel"`, `"channels"`, 1) + `]`, "unknown field"},
		{`[` + strings.Replace(valid, `"channel":"c"`, `"channel":"c","channel":"c"`, 1) + `]`, "duplicate JSON key"},
		{`[` + valid + "," + strings.Replace(valid, "available", "unavailable", 1) + `]`, "conflicting telemetry source"},
	} {
		_, err := parseTelemetrySources([]byte(tc.input))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v; want %q", tc.input, err, tc.want)
		}
	}
}
