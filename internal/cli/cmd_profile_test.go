package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileCheckCommand(t *testing.T) {
	fixture := filepath.Join("..", "scope", "testdata", "enterprise-profile.json")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{
			"normalized scope", []string{"profile", "check", fixture}, 0,
			"Matrix: enterprise\nWatched techniques (2): T1001.001, T1003\nWatched analytics (2): AN1001, AN1002\n" +
				"Telemetry declarations (2):\n  DC1001: available\n  DC1002: unavailable\n" +
				"Availability is manually declared; unlisted components are unknown.",
		},
		{"matrix mismatch", []string{"profile", "check", fixture, "--matrix", "mobile"}, 2, `profile matrix "enterprise" does not match selected matrix "mobile"`},
		{"missing path", []string{"profile", "check"}, 2, "profile requires check <file>"},
		{"extra argument", []string{"profile", "check", fixture, "--extra"}, 2, "profile requires check <file>"},
		{"missing file", []string{"profile", "check", filepath.Join(t.TempDir(), "missing.json")}, 1, "load scope profile"},
		{"help", []string{"help", "profile"}, 0, "profile check <file>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			app := NewWithStreams(nil, &out, &diagnostics)
			app.matrix.CachePath = filepath.Join(t.TempDir(), "no-cache.json")
			got := app.Run(append([]string{"--plain"}, tc.args...), "test")
			if got != tc.code {
				t.Fatalf("exit %d, want %d: %s", got, tc.code, &diagnostics)
			}
			if got == 0 {
				if diagnostics.Len() != 0 || !strings.Contains(out.String(), tc.want) {
					t.Fatalf("missing success output %q:\n%s\n%s", tc.want, &out, &diagnostics)
				}
			} else if !strings.Contains(diagnostics.String(), tc.want) || strings.Contains(out.String(), "Watched techniques") {
				t.Fatalf("missing error %q or unexpected results:\n%s\n%s", tc.want, &out, &diagnostics)
			}
		})
	}
}
