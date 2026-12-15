package cli

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/attack"
)

func (app *App) handleCompare(args []string) error {
	var from, to, id, format, out string
	for i := 1; i < len(args); i++ {
		var option *string
		switch args[i] {
		case "--from":
			option = &from
		case "--to":
			option = &to
		case "--id":
			option = &id
		case "--format":
			option = &format
		case "--out":
			option = &out
		default:
			return invalidUsage("unknown compare option: %s", args[i])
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
	if from == "" || to == "" {
		return invalidUsage("compare requires both --from and --to")
	}
	if format != "" && !strings.EqualFold(format, "md") {
		return invalidUsage("compare only supports Markdown export (--format md)")
	}
	if format != "" && out == "" {
		return invalidUsage("compare --format requires --out <file>")
	}

	diff, err := attack.CompareSnapshots(from, to, app.activeMatrixName()+"-attack")
	if err != nil {
		return err
	}
	if id != "" {
		id = strings.TrimSpace(id)
		diff = diff.FilterByID(id)
	}
	matrix := app.activeMatrixName()
	if out != "" {
		report := snapshotMarkdownReport(matrix, from, to, id, diff)
		if err := writeSnapshotReport(out, report); err != nil {
			return fmt.Errorf("write comparison report %q: %w", out, err)
		}
	}

	fmt.Fprintln(app.out, app.title("ATT&CK Snapshot Comparison"))
	fmt.Fprintf(app.out, "Matrix: %s\n", matrix)
	fmt.Fprintf(app.out, "From: %q (dataset version: %s)\n", from, displayDatasetVersion(diff.FromVersion))
	fmt.Fprintf(app.out, "To:   %q (dataset version: %s)\n", to, displayDatasetVersion(diff.ToVersion))
	if id != "" {
		fmt.Fprintf(app.out, "ID filter: %q\n", id)
	}
	fmt.Fprintf(app.out, "Added: %d | Removed: %d | Changed: %d\n", len(diff.Added), len(diff.Removed), len(diff.Changed))
	for _, section := range []struct {
		title   string
		changes []attack.SnapshotChange
	}{
		{"Added", diff.Added},
		{"Removed", diff.Removed},
		{"Changed", diff.Changed},
	} {
		if len(section.changes) == 0 {
			continue
		}
		fmt.Fprintln(app.out, "\n"+app.title(section.title))
		for _, change := range section.changes {
			fmt.Fprintf(app.out, "  [%s] %s", change.Kind, change.ID)
			switch {
			case section.title == "Removed":
				fmt.Fprintf(app.out, " %q", change.BeforeName)
			case section.title == "Changed" && change.BeforeName != change.AfterName:
				fmt.Fprintf(app.out, " %q -> %q", change.BeforeName, change.AfterName)
			default:
				fmt.Fprintf(app.out, " %q", change.AfterName)
			}
			if len(change.ChangedFields) != 0 {
				fmt.Fprintf(app.out, " (%s)", strings.Join(change.ChangedFields, ", "))
			}
			fmt.Fprintln(app.out)
		}
	}
	app.printSnapshotMappings(diff)
	app.printSnapshotReferenceChanges(diff)
	if out != "" {
		fmt.Fprintf(app.out, "\n%s comparison to %q\n", app.ok("Exported"), out)
	}
	return nil
}

func (app *App) printSnapshotMappings(diff attack.SnapshotDiff) {
	fmt.Fprintln(app.out, "\n"+app.title("Mappings"))
	fmt.Fprintf(app.out, "Added: %d | Removed: %d | Changed: %d\n", len(diff.AddedMappings), len(diff.RemovedMappings), len(diff.ChangedMappings))
	for _, section := range []struct {
		sign     string
		mappings []attack.SnapshotMapping
	}{
		{"+", diff.AddedMappings},
		{"-", diff.RemovedMappings},
	} {
		for _, m := range section.mappings {
			fmt.Fprintf(app.out, "  %s %s\n", section.sign, snapshotMappingLine(m))
		}
	}
	for _, change := range diff.ChangedMappings {
		fmt.Fprintf(app.out, "  ~ %s (%s)\n", snapshotMappingLine(change.SnapshotMapping), snapshotMappingFields(change))
	}
}

func snapshotMappingFields(change attack.SnapshotMappingChange) string {
	var fields []string
	if change.DescriptionChanged {
		fields = append(fields, "description")
	}
	if change.CitationsChanged {
		fields = append(fields, "citations")
	}
	return strings.Join(fields, ", ")
}

func snapshotMappingLine(m attack.SnapshotMapping) string {
	return fmt.Sprintf("[%s] %s --%s--> [%s] %s", m.SourceKind, m.SourceID, m.Type, m.TargetKind, m.TargetID)
}

func (app *App) printSnapshotReferenceChanges(diff attack.SnapshotDiff) {
	if len(diff.UnresolvedReferences)+len(diff.ResolvedReferences) == 0 {
		return
	}
	fmt.Fprintln(app.out, "\n"+app.title("Detection Reference Changes"))
	fmt.Fprintf(app.out, "Newly unresolved: %d | Resolved: %d\n", len(diff.UnresolvedReferences), len(diff.ResolvedReferences))
	for _, group := range []struct {
		label string
		refs  []attack.SnapshotReference
	}{
		{"unresolved", diff.UnresolvedReferences},
		{"resolved", diff.ResolvedReferences},
	} {
		for _, ref := range group.refs {
			fmt.Fprintf(app.out, "  [%s] %s -> [%s] %s (ref: %q)\n", group.label, ref.SourceID, ref.TargetKind, ref.TargetID, ref.Reference)
		}
	}
}
