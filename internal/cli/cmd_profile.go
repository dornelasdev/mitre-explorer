package cli

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/scope"
)

func (app *App) handleProfile(args []string) error {
	if len(args) > 1 && args[1] == "baseline" {
		return app.handleProfileBaseline(args)
	}
	if len(args) != 3 || args[1] != "check" {
		return invalidUsage("profile requires check <file> or baseline <file> --snapshot <bundle>")
	}
	path := args[2]
	if err := requireOperand(path, "profile file"); err != nil {
		return err
	}
	profile, err := app.loadScopeProfile(path)
	if err != nil {
		return err
	}

	fmt.Fprintln(app.out, app.title("Defensive Scope Profile"))
	fmt.Fprintf(app.out, "Matrix: %s\n", profile.Matrix)
	fmt.Fprintf(app.out, "Watched techniques (%d): %s\n", len(profile.Techniques), strings.Join(profile.Techniques, ", "))
	fmt.Fprintf(app.out, "Watched analytics (%d): %s\n", len(profile.Analytics), strings.Join(profile.Analytics, ", "))
	fmt.Fprintf(app.out, "Telemetry declarations (%d):\n", len(profile.Telemetry))
	for _, entry := range profile.Telemetry {
		fmt.Fprintf(app.out, "  %s: %s\n", entry.ComponentID, entry.Status)
	}
	fmt.Fprintln(app.out, "Availability is manually declared; unlisted components are unknown.")
	if len(profile.TelemetrySources) != 0 {
		fmt.Fprintf(app.out, "Telemetry source/channel declarations (%d):\n", len(profile.TelemetrySources))
		for _, entry := range profile.TelemetrySources {
			fmt.Fprintf(app.out, "  %s / %q / %q: %s\n", entry.ComponentID, entry.Source, entry.Channel, entry.Status)
		}
	}
	return nil
}

func (app *App) loadScopeProfile(path string) (scope.Profile, error) {
	profile, err := scope.LoadProfile(path)
	if err != nil {
		return scope.Profile{}, fmt.Errorf("load scope profile %q: %w", path, err)
	}
	if selected := app.activeMatrixName(); profile.Matrix != selected {
		return scope.Profile{}, invalidUsage("profile matrix %q does not match selected matrix %q", profile.Matrix, selected)
	}
	return profile, nil
}

func (app *App) printProfileHelp() {
	app.printCommandHint("Usage: ", "profile check <file> [--matrix enterprise|mobile|ics] [--plain]")
	app.printCommandHint("       ", "profile baseline <file> --snapshot <bundle> [--matrix enterprise|mobile|ics] [--plain]")
	fmt.Fprintln(app.out, "Validates and summarizes a local defensive scope profile without opening a dataset or cache.")
	fmt.Fprintln(app.out, "The baseline subcommand shows explicit detection paths from one local STIX bundle.")
	fmt.Fprintln(app.out, "The profile matrix must match the selected matrix.")
	fmt.Fprintln(app.out, "Telemetry declarations are not measurements of deployed coverage.")
}
