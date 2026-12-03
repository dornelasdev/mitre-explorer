package cli

import "strings"

const datasetVersionField = "ATT&CK Dataset Version"

func displayDatasetVersion(version string) string {
	if version = strings.TrimSpace(version); version != "" {
		return version
	}
	return "Unknown"
}
