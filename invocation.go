package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"mitre-explorer/internal/detailtext"
)

var (
	goRunWorkDir      = regexp.MustCompile(`[/\\]go-build[0-9]+[/\\]b[0-9]+[/\\]exe$`)
	goRunCacheDir     = regexp.MustCompile(`^[0-9a-f]{64}-d$`)
	simpleCommandPath = regexp.MustCompile(`^[A-Za-z0-9_./+-]+$`)
)

func invocationFor(executable string) string {
	if filepath.IsAbs(executable) {
		dir := filepath.Dir(executable)
		hash := filepath.Base(dir)
		// go run has used both temporary work directories and cache entries.
		if goRunWorkDir.MatchString(dir) ||
			(goRunCacheDir.MatchString(hash) && filepath.Base(filepath.Dir(dir)) == hash[:2]) {
			return detailtext.SourceInvocation
		}
	}
	if executable == "" || strings.ContainsFunc(executable, unicode.IsControl) {
		return "./mitre-explorer"
	}
	if simpleCommandPath.MatchString(executable) {
		return executable
	}
	return "'" + strings.ReplaceAll(executable, "'", "'\\''") + "'"
}
