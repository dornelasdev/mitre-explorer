// Package review builds a local review queue from defensive snapshot metadata.
package review

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"mitre-explorer/internal/attack"
	"mitre-explorer/internal/scope"
)

type Priority int

const (
	ReviewFirst Priority = iota
	Review
	Informational
)

func (p Priority) String() string {
	switch p {
	case ReviewFirst:
		return "review first"
	case Review:
		return "review"
	default:
		return "informational"
	}
}

type Finding struct {
	Priority Priority
	Kind     string
	Subject  []string
	Reason   string
	Evidence []string
	revision string
}

// Queue ranks review work, not detection effectiveness or operational severity.
func Queue(impact attack.SnapshotImpact, declarations []scope.TelemetryDeclaration) []Finding {
	var queue []Finding
	for _, ref := range impact.UnresolvedReferences {
		priority := Informational
		if ref.After {
			priority = ReviewFirst
		}
		evidence := []string{fmt.Sprintf("%s -> [%s] %q; unresolved in %s", ref.SourceID, ref.TargetKind, ref.Reference, SnapshotSides(ref.SnapshotPresence))}
		if ref.TargetID != "" && ref.TargetID != ref.Reference {
			evidence = append(evidence, fmt.Sprintf("Target ID in the other snapshot: %s", ref.TargetID))
		}
		queue = append(queue, Finding{Priority: priority, Kind: "unresolved-reference", Subject: []string{ref.SourceID, ref.TargetKind, ref.Reference},
			Reason: "ATT&CK reference has no active target in the indicated snapshot", Evidence: evidence})
	}
	inventory := make(map[string]string, len(declarations))
	for _, entry := range declarations {
		inventory[entry.ComponentID] = entry.Status
	}
	for _, component := range impact.ResolvedComponents {
		status := inventory[strings.ToUpper(strings.TrimSpace(component.ID))]
		evidence := []string{fmt.Sprintf("%s resolves in %s", component.ID, SnapshotSides(component.SnapshotPresence))}
		switch status {
		case "unavailable":
			queue = append(queue, Finding{Priority: Review, Kind: "telemetry-unavailable", Subject: []string{component.ID},
				Reason: "Telemetry declared unavailable in the local profile", Evidence: evidence})
		case "":
			queue = append(queue, Finding{Priority: Informational, Kind: "telemetry-unknown", Subject: []string{component.ID},
				Reason: "Telemetry not inventoried (unknown)", Evidence: evidence})
		}
	}
	for _, section := range []struct {
		kind, verb string
		paths      []attack.DetectionPath
		priority   Priority
	}{
		{"removed-path", "Removed", impact.Removed, ReviewFirst},
		{"added-path", "Added", impact.Added, Review},
	} {
		for _, path := range section.paths {
			finding := Finding{Priority: section.priority, Kind: section.kind, Subject: path.IDs,
				Reason: section.verb + " explicit detection link on a watched path"}
			for _, link := range path.ChangedLinks {
				finding.Evidence = append(finding.Evidence, fmt.Sprintf("%s link: %s -> %s", section.verb, link.FromID, link.ToID))
			}
			queue = append(queue, finding)
		}
	}
	for _, path := range impact.Changed {
		finding := Finding{Priority: Informational, Kind: "changed-path", Subject: path.IDs,
			Reason: "Path still resolves; object fields or mapping evidence changed", revision: path.EvidenceRevision}
		for _, change := range path.ObjectChanges {
			finding.Evidence = append(finding.Evidence, fmt.Sprintf("%s fields: %s", change.ID, strings.Join(change.ChangedFields, ", ")))
			if change.BeforeName != change.AfterName {
				finding.Evidence = append(finding.Evidence, fmt.Sprintf("%s name: %q -> %q", change.ID, change.BeforeName, change.AfterName))
			}
		}
		if change := path.MappingChange; change != nil {
			var fields []string
			if change.DescriptionChanged {
				fields = append(fields, "description")
			}
			if change.CitationsChanged {
				fields = append(fields, "citations")
			}
			finding.Evidence = append(finding.Evidence, "detects mapping fields: "+strings.Join(fields, ", "))
		}
		queue = append(queue, finding)
	}
	for i := range queue {
		slices.Sort(queue[i].Evidence)
	}
	slices.SortFunc(queue, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.Kind, b.Kind), slices.Compare(a.Subject, b.Subject))
	})
	return queue
}

func SnapshotSides(presence attack.SnapshotPresence) string {
	switch {
	case presence.Before && presence.After:
		return "both snapshots"
	case presence.Before:
		return "the from snapshot"
	default:
		return "the to snapshot"
	}
}
