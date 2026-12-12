package cli

import (
	"fmt"
	"strconv"

	"mitre-explorer/internal/attack"
)

func (app *App) handleDataComponent(args []string) error {
	flags, err := entityOptions("data-component", args)
	if err != nil {
		return err
	}
	cache, err := app.loadCacheForCommand()
	if err != nil {
		return err
	}
	component, found := attack.FindDataComponent(cache, args[1])
	if !found {
		return fmt.Errorf("data component %q not found in cache", args[1])
	}
	analytics := attack.AnalyticsByDataComponent(cache, component)

	app.printSection("Data Component Details")
	app.printDetails([]DetailField{
		{"ID:", component.ID},
		{"Name:", component.Name},
		{"Mapped analytics:", strconv.Itoa(len(analytics))},
		{"Description:", component.Description},
	})
	if flags.Analytics {
		app.printSubsection("Mapped Analytics")
		app.printAnalyticMapping("data component", analytics, false)
	}
	return nil
}
