package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mitre-explorer/internal/attack"
)

func snapshotMarkdownReport(matrix, from, to, id string, diff attack.SnapshotDiff) string {
	var report strings.Builder
	report.WriteString("# ATT&CK Snapshot Comparison\n\n")
	metadata := [][]string{
		{"Matrix", matrix},
		{"From", snapshotMarkdownText.Replace(from)},
		{"From dataset version", snapshotMarkdownText.Replace(displayDatasetVersion(diff.FromVersion))},
		{"To", snapshotMarkdownText.Replace(to)},
		{"To dataset version", snapshotMarkdownText.Replace(displayDatasetVersion(diff.ToVersion))},
	}
	if id != "" {
		metadata = append(metadata, []string{"ID filter", snapshotMarkdownText.Replace(id)})
	}
	report.WriteString(markdownTable([]string{"Field", "Value"}, metadata))

	report.WriteString("\n## Objects\n\n")
	report.WriteString(snapshotCounts(len(diff.Added), len(diff.Removed), len(diff.Changed)))
	var objects [][]string
	for _, section := range []struct {
		label   string
		changes []attack.SnapshotChange
	}{
		{"Added", diff.Added},
		{"Removed", diff.Removed},
		{"Changed", diff.Changed},
	} {
		for _, change := range section.changes {
			objects = append(objects, []string{
				section.label, change.Kind, snapshotMarkdownText.Replace(change.ID),
				snapshotMarkdownText.Replace(change.BeforeName), snapshotMarkdownText.Replace(change.AfterName),
				strings.Join(change.ChangedFields, ", "),
			})
		}
	}
	if len(objects) > 0 {
		report.WriteByte('\n')
		report.WriteString(markdownTable([]string{"Change", "Kind", "ID", "Before name", "After name", "Changed fields"}, objects))
	}

	report.WriteString("\n## Mappings\n\n")
	report.WriteString(snapshotCounts(len(diff.AddedMappings), len(diff.RemovedMappings), len(diff.ChangedMappings)))
	var mappings [][]string
	addMapping := func(label string, mapping attack.SnapshotMapping, fields string) {
		mappings = append(mappings, []string{
			label, mapping.SourceKind, snapshotMarkdownText.Replace(mapping.SourceID),
			snapshotMarkdownText.Replace(mapping.Type), mapping.TargetKind, snapshotMarkdownText.Replace(mapping.TargetID), fields,
		})
	}
	for _, mapping := range diff.AddedMappings {
		addMapping("Added", mapping, "")
	}
	for _, mapping := range diff.RemovedMappings {
		addMapping("Removed", mapping, "")
	}
	for _, change := range diff.ChangedMappings {
		addMapping("Changed", change.SnapshotMapping, snapshotMappingFields(change))
	}
	if len(mappings) > 0 {
		report.WriteByte('\n')
		report.WriteString(markdownTable([]string{"Change", "Source kind", "Source ID", "Type", "Target kind", "Target ID", "Changed fields"}, mappings))
	}

	if len(diff.UnresolvedReferences)+len(diff.ResolvedReferences) > 0 {
		report.WriteString("\n## Detection Reference Changes\n\n")
		report.WriteString(markdownTable([]string{"Newly unresolved", "Resolved"}, [][]string{
			{strconv.Itoa(len(diff.UnresolvedReferences)), strconv.Itoa(len(diff.ResolvedReferences))},
		}))
		var references [][]string
		for _, group := range []struct {
			label string
			refs  []attack.SnapshotReference
		}{
			{"Newly unresolved", diff.UnresolvedReferences},
			{"Resolved", diff.ResolvedReferences},
		} {
			for _, ref := range group.refs {
				references = append(references, []string{
					group.label, snapshotMarkdownText.Replace(ref.SourceID), ref.TargetKind,
					snapshotMarkdownText.Replace(ref.TargetID), snapshotMarkdownText.Replace(ref.Reference),
				})
			}
		}
		report.WriteByte('\n')
		report.WriteString(markdownTable([]string{"Change", "Source ID", "Target kind", "Target ID", "Stored reference"}, references))
	}
	return report.String()
}

func snapshotCounts(added, removed, changed int) string {
	return markdownTable([]string{"Added", "Removed", "Changed"}, [][]string{
		{strconv.Itoa(added), strconv.Itoa(removed), strconv.Itoa(changed)},
	})
}

// Keep snapshot content as text, not inline HTML, images, links, or formatting.
// The shared table writer escapes pipes, backslashes, and line breaks separately.
var snapshotMarkdownText = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "[", "&#91;", "]", "&#93;",
	"`", "&#96;", "*", "&#42;", "_", "&#95;", "~", "&#126;",
)

func writeSnapshotReport(path, report string) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(path)
		}
	}()
	_, err = file.WriteString(report)
	return err
}
