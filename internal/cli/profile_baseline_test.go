package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileBaselineCommand(t *testing.T) {
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	app.matrix.CachePath = filepath.Join(t.TempDir(), "no-cache.json")
	args := []string{"profile", "baseline", "../scope/testdata/baseline-profile.json", "--snapshot", "../attack/testdata/impact-before.json", "--plain"}
	if code := app.Run(args, "test"); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	report := out.String()
	for _, line := range []string{
		"[analytic] AN1002: present; no linked detection paths",
		"[technique] T9999: missing from snapshot",
		"[analytic] AN1001: 1 linked path(s)",
		"Detection Paths (1)\n  T1001.001 -> DET1001 -> AN1001 -> DC1001",
	} {
		if !strings.Contains(report, line) {
			t.Errorf("missing %q:\n%s", line, report)
		}
	}
}

func TestProfileBaselineRejectsMissingSnapshot(t *testing.T) {
	var out, diagnostics bytes.Buffer
	app := NewWithStreams(nil, &out, &diagnostics)
	code := app.Run([]string{"profile", "baseline", "not-read.json", "--snapshot", "--plain"}, "test")
	if code != 2 || !strings.Contains(diagnostics.String(), "profile baseline requires") {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
}
