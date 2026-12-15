# Release Notes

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
