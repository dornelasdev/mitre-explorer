package cli

import (
	"fmt"
	"strings"
)

func (app *App) handleHelp(args []string) error {
	if len(args) > 2 {
		return invalidUsage("help accepts at most one command name")
	}
	if len(args) < 2 {
		app.printGlobalHelp()
		return nil
	}

	switch args[1] {
	case "update":
		app.printUpdateHelp()
	case "search":
		app.printSearchHelp()
	case "status":
		app.printStatusHelp()
	case "compare":
		app.printCompareHelp()
	case "profile":
		app.printProfileHelp()
	case "triage":
		app.printTriageHelp()
	case "export":
		app.printExportHelp()
	case "tui":
		app.printTUIHelp()
	case "show":
		app.printShowHelp()
	case "list":
		app.printListHelp()
	case "group":
		app.printEntityHelp("group", "group_id_or_name", true, false, false)
	case "mitigation":
		app.printEntityHelp("mitigation", "mitigation_id_or_name", true, false, false)
	case "software":
		app.printEntityHelp("software", "software_id_or_name", true, false, false)
	case "campaign":
		app.printEntityHelp("campaign", "campaign_id_or_name", true, false, false)
	case "detection":
		app.printEntityHelp("detection", "detection_id_or_name", true, true, true)
	case "analytic":
		app.printEntityHelp("analytic", "analytic_id_or_name", false, false, true)
	case "data-component":
		app.printEntityHelp("data-component", "component_id_or_name", false, true, false)
	case "asset":
		app.printEntityHelp("asset", "asset_id_or_name", true, false, false)
	case "tactic":
		app.printEntityHelp("tactic", "tactic_id_or_name", true, false, false)
	default:
		return invalidUsage("unknown help target: %s", args[1])
	}
	return nil
}

func (app *App) printCommandHint(prefix, command string) {
	fmt.Fprintf(app.out, "%s%s %s\n", prefix, app.invocation, command)
}

func (app *App) printGlobalHelp() {
	app.printCommandHint("Usage: ", "<command> [arguments] [options]")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Core commands:")
	fmt.Fprintln(app.out, "  update      Download/update local cache")
	fmt.Fprintln(app.out, "  status      Show cache and dataset status")
	fmt.Fprintln(app.out, "  compare     Compare two local ATT&CK snapshots")
	fmt.Fprintln(app.out, "  profile     Validate a local defensive scope profile")
	fmt.Fprintln(app.out, "  triage      Trace changes on watched detection paths")
	fmt.Fprintln(app.out, "  search      Search techniques and cached entities")
	fmt.Fprintln(app.out, "  show        Show technique details")
	fmt.Fprintln(app.out, "  list        List targets with pagination")
	fmt.Fprintln(app.out, "  export      Export cache data as CSV or Markdown")
	fmt.Fprintln(app.out, "  tui         Open the full-screen terminal interface")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Entity commands:")
	fmt.Fprintln(app.out, "  group           Show group details")
	fmt.Fprintln(app.out, "  mitigation      Show mitigation details")
	fmt.Fprintln(app.out, "  software        Show software details")
	fmt.Fprintln(app.out, "  campaign        Show campaign details")
	fmt.Fprintln(app.out, "  detection       Show detection details")
	fmt.Fprintln(app.out, "  analytic        Show analytic details")
	fmt.Fprintln(app.out, "  data-component  Show data component details")
	fmt.Fprintln(app.out, "  asset           Show asset details (ICS only)")
	fmt.Fprintln(app.out, "  tactic          Show tactic details")
	fmt.Fprintln(app.out)
	app.printCommandHint("Use: ", "help <command>")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Global options:")
	fmt.Fprintln(app.out, "  --matrix <matrix>    Select ATT&CK matrix: enterprise, mobile, or ics")
	fmt.Fprintln(app.out, "  --plain              Disable colored output")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Exit codes: 0 success, 1 operation failed, 2 invalid usage")
}

func (app *App) printUpdateHelp() {
	app.printCommandHint("Usage: ", "update [-f|--force|--rebuild] [--matrix enterprise|mobile|ics] [--plain]")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Downloads and normalizes the ATT&CK dataset into the local cache.")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Flags:")
	fmt.Fprintln(app.out, "  -f, --force          Force dataset download and cache rebuild")
	fmt.Fprintln(app.out, "  --rebuild            Rebuild from the local raw dataset without network access")
	fmt.Fprintln(app.out, "                       Leaves update metadata unchanged; cannot be combined with -f")
	fmt.Fprintln(app.out, "  --matrix <matrix>    Select ATT&CK matrix source: enterprise, mobile, or ics")
	fmt.Fprintln(app.out, "  --plain              Disable colored output")
}

func (app *App) printCompareHelp() {
	app.printCommandHint("Usage: ", "compare --from <old_bundle.json> --to <new_bundle.json> [--id <id>] [--matrix enterprise|mobile|ics] [--out <file> [--format md]]")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Lists added, removed, and changed objects in two local raw STIX bundles.")
	fmt.Fprintln(app.out, "Changed objects name the normalized fields that differ.")
	fmt.Fprintln(app.out, "Separately lists added, removed, and changed direct mappings between active objects.")
	fmt.Fprintln(app.out, "Changed mappings name the updated fields: description, citations, or both.")
	fmt.Fprintln(app.out, "Reports existing detection references that become unresolved or resolve again.")
	fmt.Fprintln(app.out, "--id <id> keeps changes to that object and links with it as either endpoint.")
	fmt.Fprintln(app.out, "--out <file> also saves a Markdown report; --format md is optional.")
	fmt.Fprintln(app.out, "The output file must not already exist.")
	fmt.Fprintln(app.out, "Both bundles must match the selected matrix (Enterprise by default).")
	fmt.Fprintln(app.out, "Does not use the network or read or write the working cache.")
	fmt.Fprintln(app.out, "Inferred links and STIX timestamps are not compared.")
}

func (app *App) printSearchHelp() {
	app.printCommandHint("Usage: ", "search <term> [options]")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Searches techniques by default. Use --target to search other entities.")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Targets:")
	fmt.Fprintln(app.out, "  techniques, groups, mitigations, software, campaigns, detections, analytics, data-components, all")
	fmt.Fprintln(app.out, "  assets (ICS only; also included in all on ICS)")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Options:")
	fmt.Fprintln(app.out, "  --target <target>  Search a specific target")
	fmt.Fprintln(app.out, "  --name-only        Search technique names only")
	fmt.Fprintln(app.out, "  --limit <N>        Limit returned results")
	fmt.Fprintln(app.out, "  --in-detection     Search technique detection notes")
	fmt.Fprintln(app.out, "  --plain            Disable colored output")
	fmt.Fprintln(app.out, "  --detailed         Show detailed technique output")
	fmt.Fprintln(app.out, "  --matrix <matrix>  Select ATT&CK matrix")
}

func (app *App) printShowHelp() {
	fmt.Fprintln(app.out, "Usage:")
	app.printCommandHint("  ", "show <technique_id> [mapping flags]")
	app.printCommandHint("  ", "show detection <technique_id>")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Shows technique details or detection notes for a technique.")
	fmt.Fprintln(app.out, "Mapping flags: --groups, --software, --campaigns, --mitigations, --detections, --procedures, --hierarchy, --all")
	fmt.Fprintln(app.out, "Mapping flags can be combined; they apply only to show <technique_id>.")
	fmt.Fprintln(app.out, "Mappings use direct relationships to the exact technique or sub-technique.")
	fmt.Fprintln(app.out, "--procedures shows example descriptions and supplied citations; --all includes them.")
	fmt.Fprintln(app.out, "--hierarchy shows the direct parent and sub-techniques without inheriting their mappings.")
	fmt.Fprintln(app.out, "On ICS, --assets shows directly mapped assets; --all includes them.")
	app.printCommandHint("For caches created before procedure support: ", "update --rebuild --matrix <matrix>")
	fmt.Fprintln(app.out, "Global options: --matrix <matrix>, --plain")
}

func (app *App) printListHelp() {
	app.printCommandHint("Usage: ", "list <target>")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Targets:")
	fmt.Fprintln(app.out, "  techniques (aliases: tech, techs)")
	fmt.Fprintln(app.out, "  groups")
	fmt.Fprintln(app.out, "  mitigations")
	fmt.Fprintln(app.out, "  software")
	fmt.Fprintln(app.out, "  campaigns")
	fmt.Fprintln(app.out, "  detections (aliases: det, dets)")
	fmt.Fprintln(app.out, "  analytics")
	fmt.Fprintln(app.out, "  data-components (aliases: dc, dcs)")
	fmt.Fprintln(app.out, "  assets (ICS only)")
	fmt.Fprintln(app.out, "  tactics")
	fmt.Fprintln(app.out, "  platforms")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Lists supported targets with pagination.")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Technique filters:")
	app.printCommandHint("  ", "list techniques --tactic <tactic_id_or_name>")
	app.printCommandHint("  ", "list techniques --platform <platform_name>")
	app.printCommandHint("  ", "list techniques --data-component <data_component_name>")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Asset filters (ICS only):")
	app.printCommandHint("  ", "list assets --matrix ics [--sector <name>] [--platform <name>]")
	fmt.Fprintln(app.out, "  Sector and platform can be combined. Use exact names (case-insensitive).")
	fmt.Fprintln(app.out, "Global options: --matrix <matrix>, --plain")
}

func (app *App) printEntityHelp(entity, idName string, supportsTechniques, supportsAnalytics, supportsComponents bool) {
	fmt.Fprintf(app.out, "Usage: %s %s <%s> [flags]\n", app.invocation, entity, idName)
	fmt.Fprintln(app.out)
	fmt.Fprintf(app.out, "Shows %s details", entity)

	if supportsTechniques || supportsAnalytics || supportsComponents {
		fmt.Fprint(app.out, " and optionally expands mapped relationships")
	}

	fmt.Fprintln(app.out, ".")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Flags:")

	if supportsTechniques {
		fmt.Fprintln(app.out, "  -t, --techniques  Show mapped techniques")
		fmt.Fprintln(app.out, "  -d, --detailed    Show detailed mapped techniques (requires -t)")
	}
	if supportsAnalytics {
		fmt.Fprintln(app.out, "  -a, --analytics   Show mapped analytics")
	}
	if supportsComponents {
		fmt.Fprintln(app.out, "  -c, --components  Show mapped data components")
	}
	for _, choice := range entityConnectionChoices(entity) {
		fmt.Fprintf(app.out, "  --%-15s Show %s\n", choice.target, strings.ToLower(choice.title))
	}
	fmt.Fprintln(app.out, "  --plain           Disable colored output")
	fmt.Fprintln(app.out, "  --matrix <matrix> Select ATT&CK matrix")
	if len(entityConnectionChoices(entity)) > 0 {
		fmt.Fprintln(app.out, "\nConnections follow direct relationships in the selected matrix cache.")
	}
	if entity == "analytic" {
		fmt.Fprintln(app.out, "\nDetails include platforms, log sources, and mutable elements when present in the cache.")
		app.printCommandHint("For older caches: ", "update --rebuild --matrix <matrix>")
	}
	if entity == "asset" {
		fmt.Fprintln(app.out, "\nRequires --matrix ics. Details include sectors, platforms, and related asset examples.")
		app.printCommandHint("For older ICS caches: ", "update --rebuild --matrix ics")
	}
	if entity == "tactic" {
		fmt.Fprintln(app.out, "\nAccepts an ATT&CK tactic ID, display name, or short name.")
		app.printCommandHint("For older caches: ", "update --rebuild --matrix <matrix>")
	}
}

func (app *App) printStatusHelp() {
	app.printCommandHint("Usage: ", "status")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Shows the cached ATT&CK dataset version, update metadata, parsed entity counts, and tactic validation.")
	fmt.Fprintln(app.out, "A missing cache is reported as status information.")
	fmt.Fprintln(app.out, "Global options: --matrix <matrix>, --plain")
}

func (app *App) printExportHelp() {
	app.printCommandHint("Usage: ", "export <target> [--for <id_or_name>] [--format csv|md] --out <file>")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Exports cached data as CSV or Markdown. Markdown includes matrix metadata.")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Targets:")
	fmt.Fprintln(app.out, "  summary")
	fmt.Fprintln(app.out, "  techniques")
	fmt.Fprintln(app.out, "  groups")
	fmt.Fprintln(app.out, "  mitigations")
	fmt.Fprintln(app.out, "  software")
	fmt.Fprintln(app.out, "  campaigns")
	fmt.Fprintln(app.out, "  detections")
	fmt.Fprintln(app.out, "  analytics")
	fmt.Fprintln(app.out, "  data-components")
	fmt.Fprintln(app.out, "  assets (ICS only)")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Mapped relationship targets:")
	fmt.Fprintln(app.out, "  group-techniques")
	fmt.Fprintln(app.out, "  mitigation-techniques")
	fmt.Fprintln(app.out, "  software-techniques")
	fmt.Fprintln(app.out, "  campaign-techniques")
	fmt.Fprintln(app.out, "  detection-techniques")
	fmt.Fprintln(app.out, "  detection-analytics")
	fmt.Fprintln(app.out, "  detection-components")
	fmt.Fprintln(app.out, "  analytic-components")
	fmt.Fprintln(app.out, "  technique-procedures (with supplied citations)")
	fmt.Fprintln(app.out, "  asset-techniques, technique-assets (ICS only)")
	fmt.Fprintln(app.out, "  group-software, group-campaigns")
	fmt.Fprintln(app.out, "  software-groups, software-campaigns")
	fmt.Fprintln(app.out, "  campaign-software, campaign-groups")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Options:")
	fmt.Fprintln(app.out, "  --out <file>       Required output path")
	fmt.Fprintln(app.out, "  --format csv|md    Output format (default: csv)")
	fmt.Fprintln(app.out, "  --for <id_or_name> Required only for mapped relationship targets")
	fmt.Fprintln(app.out, "                     Use a technique ID for technique-procedures and technique-assets")
	fmt.Fprintln(app.out, "  --matrix <matrix>  Select ATT&CK matrix")
	fmt.Fprintln(app.out, "  --plain            Disable colored terminal messages")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Examples:")
	app.printCommandHint("  ", "export summary --matrix enterprise --format md --out reports/enterprise-summary.md")
	app.printCommandHint("  ", "export techniques --matrix mobile --format csv --out reports/mobile-techniques.csv")
	app.printCommandHint("  ", "export group-techniques --for <group_id_or_name> --matrix enterprise --format md --out reports/group-techniques.md")
	app.printCommandHint("  ", "export assets --matrix ics --out reports/ics-assets.csv")
}

func (app *App) printTUIHelp() {
	app.printCommandHint("Usage: ", "tui")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Opens the full-screen terminal interface for ATT&CK object and relationship navigation.")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Keys:")
	fmt.Fprintln(app.out, "  Up/k, Down/j        Move through lists or scroll details")
	fmt.Fprintln(app.out, "  Enter               Open the selected item")
	fmt.Fprintln(app.out, "  /                   Search cached ATT&CK objects")
	fmt.Fprintln(app.out, "  f, c                 Open or clear filters on the ICS Assets list")
	fmt.Fprintln(app.out, "  Tab, Shift+Tab      Change scope while searching")
	fmt.Fprintln(app.out, "  m                   Select an existing matrix cache")
	fmt.Fprintln(app.out, "  ?                   Show contextual keyboard help")
	fmt.Fprintln(app.out, "  b, Esc              Return to the previous screen")
	fmt.Fprintln(app.out, "  q, Ctrl+C           Exit the TUI")
	fmt.Fprintln(app.out)
	fmt.Fprintln(app.out, "Global options: --matrix <matrix>, --plain")
}
