package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestInvocationFor(t *testing.T) {
	hash := strings.Repeat("a", 64) + "-d"
	root := t.TempDir()
	for _, tc := range []struct {
		name, path, want string
	}{
		{"go run work directory", filepath.Join(root, "go-build1234", "b001", "exe", "mitre-explorer"), "go run ."},
		{"go run cache entry", filepath.Join(root, "aa", hash, "mitre-explorer"), "go run ."},
		{"similar cache shape", filepath.Join(root, "bb", hash, "mitre-explorer"), ""},
		{"local binary", "./mitre-explorer", "./mitre-explorer"},
		{"binary on PATH", "mitre-explorer", "mitre-explorer"},
		{"custom binary", "./explorer preview", "'./explorer preview'"},
		{"literal shell characters", "./explorer's $preview", "'./explorer'\\''s $preview'"},
		{"terminal control character", "./explorer\x1b", "./mitre-explorer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.path
				if strings.ContainsAny(want, " \\") {
					want = "'" + want + "'"
				}
			}
			if got := invocationFor(tc.path); got != want {
				t.Errorf("invocationFor(%q) = %q, want %q", tc.path, got, want)
			}
		})
	}
}
