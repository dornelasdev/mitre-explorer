package cli

import (
	"fmt"
	"strconv"

	"mitre-explorer/internal/attack"
)

func (app *App) handleTactic(args []string) error {
	flags, err := entityOptions("tactic", args)
	if err != nil {
		return err
	}
	cache, err := app.loadCacheForCommand()
	if err != nil {
		return err
	}
	if len(cache.Tactics) == 0 {
		return fmt.Errorf("tactic details unavailable in this cache; rebuild from the local dataset: %s update --rebuild --matrix %s", app.invocation, app.activeMatrixName())
	}
	tactic, found := attack.FindTactic(cache, args[1])
	if !found {
		return fmt.Errorf("tactic %q not found in cache", args[1])
	}
	techniques := attack.ListByTactic(cache.Techniques, tactic.ShortName)
	app.printTacticDetails(tactic, len(techniques))
	if flags.Techniques {
		app.printSubsection("Mapped Techniques")
		app.printTechniqueMapping("tactic", techniques, flags.Detailed)
	}
	return nil
}

func (app *App) printTacticDetails(tactic attack.Tactic, count int) {
	app.printSection("Tactic Details")
	app.printDetails([]DetailField{
		{"ID:", tactic.ID},
		{"Name:", tactic.Name},
		{"Short name:", tactic.ShortName},
		{"Mapped techniques:", strconv.Itoa(count)},
		{"Description:", tactic.Description},
	})
}

func (app *App) printTacticList(cache attack.CacheData, pageSize int) {
	tactics := attack.BrowseTactics(cache, app.matrix.TacticOrder)
	rows := make([][]string, 0, len(tactics))
	if len(cache.Tactics) == 0 {
		for _, tactic := range tactics {
			rows = append(rows, []string{tactic.Name})
		}
		app.printPaginatedTable("Tactics", []string{"Tactic"}, rows, []int{72}, pageSize)
		return
	}
	for _, tactic := range tactics {
		rows = append(rows, []string{tactic.ID, tactic.Name})
	}
	app.printPaginatedTable("Tactics", []string{"ID", "Tactic"}, rows, []int{10, 72}, pageSize)
}
