package cli

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/attack"
)

func (app *App) handleTriage(args []string) error {
	var profilePath, from, to string
	for i := 1; i < len(args); i++ {
		var option *string
		switch args[i] {
		case "--profile":
			option = &profilePath
		case "--from":
			option = &from
		case "--to":
			option = &to
		default:
			return invalidUsage("unknown triage option: %s", args[i])
		}
		if *option != "" {
			return invalidUsage("%s can only be used once", args[i])
		}
		value, err := optionValue(args, i)
		if err != nil {
			return err
		}
		*option = value
		i++
	}
	if profilePath == "" || from == "" || to == "" {
		return invalidUsage("triage requires --profile, --from, and --to")
	}
	profile, err := app.loadScopeProfile(profilePath)
	if err != nil {
		return err
	}
	impact, err := attack.CompareDetectionImpact(from, to, profile.Matrix+"-attack", profile.Techniques, profile.Analytics)
	if err != nil {
		return err
	}

	fmt.Fprintln(app.out, app.title("Defensive Snapshot Impact"))
	fmt.Fprintf(app.out, "Matrix: %s\nProfile: %q\n", profile.Matrix, profilePath)
	fmt.Fprintf(app.out, "From: %q (dataset version: %s)\n", from, displayDatasetVersion(impact.FromVersion))
	fmt.Fprintf(app.out, "To:   %q (dataset version: %s)\n", to, displayDatasetVersion(impact.ToVersion))
	fmt.Fprintf(app.out, "Paths added: %d | Removed: %d | Changed: %d\n", len(impact.Added), len(impact.Removed), len(impact.Changed))
	for _, section := range []struct {
		label string
		paths []attack.DetectionPath
	}{
		{"Added", impact.Added},
		{"Removed", impact.Removed},
		{"Changed", impact.Changed},
	} {
		if len(section.paths) == 0 {
			continue
		}
		fmt.Fprintln(app.out, "\n"+app.title(section.label+" Paths"))
		for _, path := range section.paths {
			fmt.Fprintln(app.out, "  "+strings.Join(path.IDs, " -> "))
			for _, link := range path.ChangedLinks {
				fmt.Fprintf(app.out, "    %s link: %s -> %s\n", section.label, link.FromID, link.ToID)
			}
			for _, change := range path.ObjectChanges {
				fmt.Fprintf(app.out, "    %s fields: %s\n", change.ID, strings.Join(change.ChangedFields, ", "))
			}
			if change := path.MappingChange; change != nil {
				fmt.Fprintf(app.out, "    detects mapping fields: %s\n", snapshotMappingFields(*change))
			}
		}
	}
	return nil
}

func (app *App) printTriageHelp() {
	app.printCommandHint("Usage: ", "triage --profile <file> --from <old_bundle.json> --to <new_bundle.json> [--matrix <matrix>] [--plain]")
	fmt.Fprintln(app.out, "Traces explicit detection paths involving watched techniques or analytics in two local bundles.")
	fmt.Fprintln(app.out, "The profile and both bundles must match the selected matrix.")
	fmt.Fprintln(app.out, "Reads no cache or telemetry and does not infer deployed coverage.")
}
