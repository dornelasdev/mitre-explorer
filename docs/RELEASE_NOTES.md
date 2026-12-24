# Release Notes

## Unreleased

- Add `profile baseline` to browse explicit detection paths for a defensive
  scope in one snapshot, distinguishing missing watched IDs from present
  objects without linked paths.
- Allow optional source/channel telemetry declarations in defensive profiles.
  Baselines show exact matches; an unlisted channel stays unknown even if the
  component is declared available.
- Focus triage with a compact pending review queue or look up one exact finding
  and its evidence without printing the full impact report.
- Browse mapped analytics from a data component in the TUI and return to the
  same list selection with Back.
- Opt in to a triage regression gate for newly unresolved watched ATT&CK
  references, without failing on existing gaps or unknown telemetry.

## v1.4.0

Changes since `v1.3.0`. The source banner is `v1.4`; the release tag uses
`v1.4.0`.

### Offline Defensive Triage

- Use `profile check` to validate a local watch list of techniques and analytics
  for one matrix, with optional analyst-declared telemetry availability.
- Use `triage` to trace explicit detection paths in two snapshots. It shows
  added and removed links as well as field and mapping-evidence changes on
  persistent paths. Unresolved ATT&CK references are distinct from telemetry
  declared unavailable and telemetry not inventoried.
- Add `--queue` for evidence-linked review priorities. Broken or removed links
  come before edits such as renames. Priorities order analyst review; they are
  not severity scores or proof that a detection is deployed or effective.
- Add `--reviews <file>` to display saved owners, statuses, and notes. Finding
  IDs do not depend on snapshot filenames. Changed evidence flags a finding
  for re-review without overwriting the saved record.

The workflow is opt-in and reads only local profiles, review records, and
same-matrix STIX snapshots. It does not collect telemetry or modify the cache.
Existing `compare` behavior and dependency declarations are unchanged. See
the [command guide](COMMANDS.md#defensive-scope-profiles) for a synthetic
offline example.

## v1.3.0

Changes since `v1.2.0`. The source banner is `v1.3`, following the project's
existing convention, while the tag uses the full version `v1.3.0`.

### Snapshot Comparison

- Compare two local raw STIX snapshots of the same matrix with `compare`. The
  command reports dataset versions and added, removed, or changed objects and
  direct mappings. Changed rows name the fields that differ; mapping evidence
  changes label descriptions and citations without printing their contents.
- Use `--id <id>` to focus on one object and the links involving it. Existing
  detection references whose targets become unavailable or resolvable are
  counted separately from direct mapping changes.
- Add `--out <file>` to save a Markdown report with the same filtered rows and
  counts as the terminal. Existing files are not overwritten. Comparison
  requires no network access or working cache.

### Exploration And Cache Metadata

- Browse direct parent and sub-technique links with
  `show <technique_id> --hierarchy`, the guided explorer, and the TUI.
- Explore tactic details and see tactics in the matrix's published order when
  the cache contains tactic metadata. `list techniques --tactic` also accepts
  tactic IDs in those caches.
- Use `data-component <id-or-name> --analytics` to see which cached analytics
  reference a component, without duplicate rows for equivalent references.
- See the cached ATT&CK dataset version in `status`, Markdown exports, and
  summary exports. Help and recovery hints now use the launch command, whether
  the explorer was run from source or as a binary.

### Compatibility

The existing dependency declarations and matrix selection are unchanged.
Older caches still load. If a cache has no stored dataset version, the
explorer reports `Unknown`. Tactic browsing falls back to names and the built-in
order when tactic metadata is absent. To populate missing metadata without
downloading a new dataset, rebuild from the local raw bundle:

```bash
go run . update --rebuild --matrix enterprise
```

See the [command guide](COMMANDS.md) for examples and the
[development guide](DEVELOPMENT.md) for release checks.
