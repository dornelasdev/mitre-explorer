package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"mitre-explorer/internal/attack"
)

func (app *App) printTechniqueHierarchy(hierarchy attack.TechniqueHierarchy) {
	app.printSubsection("Technique Hierarchy")
	var rows [][]string
	addRows := func(relationship string, techniques []attack.Technique) {
		for _, technique := range techniques {
			rows = append(rows, []string{strconv.Itoa(len(rows) + 1), relationship, technique.ID, truncateText(technique.Name, 55)})
		}
	}
	addRows("Parent", hierarchy.Parents)
	addRows("Sub-technique", hierarchy.Children)
	if len(rows) == 0 {
		fmt.Fprintln(app.out, "No parent or sub-techniques found for this technique in this cache.")
		return
	}
	app.printEntityTable([]string{"#", "Relationship", "ID", "Name"}, rows, []int{4, 14, 12, 55})
}

func (app *App) pickGuidedRelative(hierarchy attack.TechniqueHierarchy) (attack.Technique, bool, error) {
	app.printTechniqueHierarchy(hierarchy)
	relatives := slices.Concat(hierarchy.Parents, hierarchy.Children)
	if len(relatives) == 0 {
		return attack.Technique{}, false, nil
	}
	for {
		fmt.Fprint(app.out, "Select a technique number, [Enter/b] cancel, or [q] guided menu.\n> ")
		input, err := readLine(app.reader)
		if err != nil {
			return attack.Technique{}, false, err
		}
		switch strings.ToLower(input) {
		case "", "b":
			return attack.Technique{}, false, nil
		case "q":
			return attack.Technique{}, true, nil
		}
		number, err := strconv.Atoi(input)
		if err == nil && number > 0 && number <= len(relatives) {
			return relatives[number-1], false, nil
		}
		app.printInvalidSelection()
	}
}
