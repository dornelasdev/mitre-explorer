package cli

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/attack"
)

func (app *App) handleProfileBaseline(args []string) error {
	if len(args) != 5 || args[3] != "--snapshot" {
		return invalidUsage("profile baseline requires <file> --snapshot <bundle>")
	}
	if err := requireOperand(args[2], "profile file"); err != nil {
		return err
	}
	path, err := optionValue(args, 3)
	if err != nil {
		return err
	}
	profile, err := app.loadScopeProfile(args[2])
	if err != nil {
		return err
	}
	baseline, err := attack.SnapshotDetectionBaseline(path, profile.Matrix+"-attack", profile.Techniques, profile.Analytics)
	if err != nil {
		return err
	}
	fmt.Fprintln(app.out, app.title("Defensive Dependency Baseline"))
	fmt.Fprintf(app.out, "Matrix: %s\nProfile: %q\n", profile.Matrix, args[2])
	fmt.Fprintf(app.out, "Snapshot: %q (dataset version: %s)\n", path, displayDatasetVersion(baseline.Version))
	fmt.Fprintln(app.out, "\nWatched Objects")
	for _, watch := range baseline.Watches {
		fmt.Fprintf(app.out, "  [%s] %s: ", watch.Kind, watch.ID)
		switch {
		case !watch.Present:
			fmt.Fprintln(app.out, "missing from snapshot")
		case watch.PathCount == 0:
			fmt.Fprintln(app.out, "present; no linked detection paths")
		default:
			fmt.Fprintf(app.out, "%d linked path(s)\n", watch.PathCount)
		}
	}
	fmt.Fprintf(app.out, "\nDetection Paths (%d)\n", len(baseline.Paths))
	for _, path := range baseline.Paths {
		fmt.Fprintln(app.out, "  "+strings.Join(path, " -> "))
	}
	fmt.Fprintln(app.out, "\nATT&CK mappings are not proof of working detection coverage.")
	return nil
}
