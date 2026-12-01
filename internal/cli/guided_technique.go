package cli

import (
	"fmt"
	"strconv"
	"strings"

	"mitre-explorer/internal/attack"
)

// The bool requests the guided menu; Enter/b returns to the previous technique or list.
func (app *App) runGuidedTechnique(cache attack.CacheData, technique attack.Technique) (bool, error) {
	showDetails := func() {
		app.printSection("Technique Details")
		app.printTechniqueDetails(technique)
	}
	showDetails()
	var history []attack.Technique
	kinds := app.techniqueMappings()
	for {
		fmt.Fprintln(app.out, "\nTechnique mappings:")
		for index, kind := range kinds {
			fmt.Fprintf(app.out, "  [%d] View %s\n", index+1, strings.ToLower(kind.title))
		}
		if len(history) == 0 {
			fmt.Fprintln(app.out, "  [Enter/b] Back to the technique list")
		} else {
			fmt.Fprintln(app.out, "  [Enter/b] Back to the previous technique")
		}
		fmt.Fprintln(app.out, "  [q] Return to guided menu")
		fmt.Fprint(app.out, "> ")
		input, err := readLine(app.reader)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(input) {
		case "", "b":
			if len(history) == 0 {
				return false, nil
			}
			technique = history[len(history)-1]
			history = history[:len(history)-1]
			showDetails()
			continue
		case "q":
			return true, nil
		}
		choice, err := strconv.Atoi(input)
		if err != nil || choice < 1 || choice > len(kinds) {
			app.printInvalidSelection()
			continue
		}
		target := kinds[choice-1].target
		switch target {
		case "procedures":
			menu, err := app.runGuidedProcedures(attack.ProcedureExamplesForTechnique(cache, technique.ID))
			if menu || err != nil {
				return menu, err
			}
		case "hierarchy":
			relative, menu, err := app.pickGuidedRelative(attack.TechniqueHierarchyFor(cache, technique.ID))
			if menu || err != nil {
				return menu, err
			}
			if relative.ID != "" {
				history = append(history, technique)
				technique = relative
				showDetails()
			}
		default:
			app.printTechniqueEntities(cache, technique.ID, target)
		}
	}
}
