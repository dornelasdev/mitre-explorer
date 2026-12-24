package cli

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/attack"
	"mitre-explorer/internal/review"
	"mitre-explorer/internal/scope"
)

func (app *App) handleTriage(args []string) error {
	var profilePath, from, to, reviews, findingID string
	var queue, pending, failOnNewUnresolved bool
	for i := 1; i < len(args); i++ {
		var option *string
		switch args[i] {
		case "--fail-on-new-unresolved":
			if failOnNewUnresolved {
				return invalidUsage("--fail-on-new-unresolved can only be used once")
			}
			failOnNewUnresolved = true
			continue
		case "--pending":
			if pending {
				return invalidUsage("--pending can only be used once")
			}
			pending = true
			continue
		case "--queue":
			if queue {
				return invalidUsage("--queue can only be used once")
			}
			queue = true
			continue
		case "--profile":
			option = &profilePath
		case "--from":
			option = &from
		case "--to":
			option = &to
		case "--reviews":
			option = &reviews
		case "--finding":
			option = &findingID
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
	if pending && findingID != "" {
		return invalidUsage("--pending and --finding cannot be combined")
	}
	if failOnNewUnresolved && (pending || findingID != "") {
		return invalidUsage("--fail-on-new-unresolved cannot be combined with --pending or --finding")
	}
	if findingID != "" && !review.ValidFindingID(findingID) {
		return invalidUsage("--finding requires the full finding ID (F- followed by 24 lowercase hex digits)")
	}
	profile, err := app.loadScopeProfile(profilePath)
	if err != nil {
		return err
	}
	var records map[string]review.Record
	if reviews != "" {
		records, err = review.LoadRecords(reviews)
		if err != nil {
			return fmt.Errorf("load triage reviews %q: %w", reviews, err)
		}
		queue = true
	}
	impact, err := attack.CompareDetectionImpact(from, to, profile.Matrix+"-attack", profile.Techniques, profile.Analytics)
	if err != nil {
		return err
	}
	if pending || findingID != "" {
		findings := review.Queue(impact, profile.Telemetry)
		return app.printFocusedReviewQueue(profile.Matrix, findings, records, findingID)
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
	app.printTriageContext(impact, profile.Telemetry)
	if queue {
		app.printReviewQueue(profile.Matrix, review.Queue(impact, profile.Telemetry), records)
	}
	if failOnNewUnresolved {
		return app.printReferenceGate(impact.UnresolvedReferences)
	}
	return nil
}

func (app *App) printReferenceGate(refs []attack.ScopedSnapshotReference) error {
	var regressions []attack.SnapshotReference
	for _, ref := range refs {
		if ref.NewlyUnresolved {
			regressions = append(regressions, ref.SnapshotReference)
		}
	}
	if len(regressions) == 0 {
		fmt.Fprintln(app.out, "\nReference regression gate: PASS (no newly unresolved watched references)")
		return nil
	}
	fmt.Fprintf(app.out, "\nReference regression gate: FAIL (%d newly unresolved watched reference(s))\n", len(regressions))
	for _, ref := range regressions {
		fmt.Fprintln(app.out, "  "+triageReferenceLabel(ref))
	}
	return fmt.Errorf("reference regression gate failed: %d newly unresolved watched reference(s)", len(regressions))
}

func (app *App) printReviewQueue(matrix string, queue []review.Finding, records map[string]review.Record) {
	fmt.Fprintln(app.out, "\n"+app.title("Defensive Review Queue"))
	fmt.Fprintf(app.out, "Findings: %d\n", len(queue))
	for _, finding := range queue {
		id, revision := finding.TrackingKeys(matrix)
		app.printReviewFinding(finding, id, revision, records)
	}
}

func (app *App) printReviewFinding(finding review.Finding, id, revision string, records map[string]review.Record) {
	fmt.Fprintf(app.out, "  [%s] %s: %s\n", finding.Priority, finding.Kind, finding.Reason)
	fmt.Fprintf(app.out, "    Subject: %q\n", strings.Join(finding.Subject, " -> "))
	for _, evidence := range finding.Evidence {
		fmt.Fprintln(app.out, "    Evidence: "+evidence)
	}
	fmt.Fprintf(app.out, "    Finding ID: %s\n    Evidence revision: %s\n", id, revision)
	if record, found := records[id]; found {
		fmt.Fprintf(app.out, "    Review: %s (owner: %q)\n", record.Status, record.Owner)
		if record.Evidence != revision {
			fmt.Fprintln(app.out, "    Needs re-review: evidence changed since the saved review.")
		}
		if record.Note != "" {
			fmt.Fprintf(app.out, "    Note: %q\n", record.Note)
		}
	} else if records != nil {
		fmt.Fprintln(app.out, "    Review: untracked")
	}
}

// A focused view filters only the presentation, not the queue or tracking keys.
func (app *App) printFocusedReviewQueue(matrix string, queue []review.Finding, records map[string]review.Record, findingID string) error {
	if findingID != "" {
		for _, finding := range queue {
			id, revision := finding.TrackingKeys(matrix)
			if id == findingID {
				fmt.Fprintln(app.out, app.title("Defensive Review Finding"))
				app.printReviewFinding(finding, id, revision, records)
				return nil
			}
		}
		return fmt.Errorf("finding %q not found in the current review queue", findingID)
	}

	var rows []string
	for _, finding := range queue {
		id, revision := finding.TrackingKeys(matrix)
		status := "untracked"
		if record, found := records[id]; found {
			if record.Evidence == revision {
				continue
			}
			status = fmt.Sprintf("needs re-review (owner: %q)", record.Owner)
		}
		rows = append(rows, fmt.Sprintf("  %s [%s] %s %q: %s", id, finding.Priority, finding.Kind, strings.Join(finding.Subject, " -> "), status))
	}
	fmt.Fprintln(app.out, app.title("Pending Defensive Reviews"))
	fmt.Fprintf(app.out, "Findings: %d of %d\n", len(rows), len(queue))
	for _, row := range rows {
		fmt.Fprintln(app.out, row)
	}
	return nil
}

func (app *App) printTriageContext(impact attack.SnapshotImpact, declarations []scope.TelemetryDeclaration) {
	if len(impact.UnresolvedReferences) != 0 {
		fmt.Fprintln(app.out, "\n"+app.title("Unresolved ATT&CK References"))
		for _, ref := range impact.UnresolvedReferences {
			fmt.Fprintf(app.out, "  %s: unresolved in %s\n", triageReferenceLabel(ref.SnapshotReference), review.SnapshotSides(ref.SnapshotPresence))
		}
	}
	if len(impact.ResolvedComponents) != 0 {
		fmt.Fprintln(app.out, "\n"+app.title("Local Telemetry Inventory"))
		inventory := make(map[string]string, len(declarations))
		for _, entry := range declarations {
			inventory[entry.ComponentID] = entry.Status
		}
		for _, component := range impact.ResolvedComponents {
			status := "not inventoried (unknown)"
			if value, found := inventory[strings.ToUpper(strings.TrimSpace(component.ID))]; found {
				status = "declared " + value
			}
			fmt.Fprintf(app.out, "  %s (resolved in %s): %s\n", component.ID, review.SnapshotSides(component.SnapshotPresence), status)
		}
	}
	fmt.Fprintln(app.out, "\nTelemetry declarations are not proof of working detection coverage.")
}

func triageReferenceLabel(ref attack.SnapshotReference) string {
	label := fmt.Sprintf("%s -> [%s] %q", ref.SourceID, ref.TargetKind, ref.Reference)
	if ref.TargetID != "" && ref.TargetID != ref.Reference {
		label += fmt.Sprintf(" (%s in other snapshot)", ref.TargetID)
	}
	return label
}

func (app *App) printTriageHelp() {
	app.printCommandHint("Usage: ", "triage --profile <file> --from <old_bundle.json> --to <new_bundle.json> [--queue] [--reviews <file>] [--pending | --finding <id> | --fail-on-new-unresolved] [--matrix <matrix>] [--plain]")
	fmt.Fprintln(app.out, "Traces explicit detection paths involving watched techniques or analytics in two local bundles.")
	fmt.Fprintln(app.out, "The profile and both bundles must match the selected matrix.")
	fmt.Fprintln(app.out, "Separates unresolved references from declared and unknown local telemetry availability.")
	fmt.Fprintln(app.out, "--queue adds an evidence-linked defensive review queue.")
	fmt.Fprintln(app.out, "--reviews reads local review records and flags changed evidence without writing the file.")
	fmt.Fprintln(app.out, "--pending shows only untracked or stale findings, one line per finding.")
	fmt.Fprintln(app.out, "--finding <id> prints one exact finding and its evidence. Copy the full ID from the queue.")
	fmt.Fprintln(app.out, "--fail-on-new-unresolved appends a gate result: exit 1 for newly unresolved watched references; exit 0 otherwise on a successful comparison.")
	fmt.Fprintln(app.out, "Existing unresolved references, resolved references, and telemetry inventory do not fail the gate.")
	fmt.Fprintln(app.out, "Examples (add to a triage invocation): --reviews reviews.json --pending, or --finding F-8c2c160d1cde03755792455c")
	fmt.Fprintln(app.out, "Reads no cache or live telemetry and does not infer deployed coverage.")
}
