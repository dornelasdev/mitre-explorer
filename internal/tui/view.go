package tui

import (
	"fmt"
	"strings"

	"mitre-explorer/internal/attack"
	"mitre-explorer/internal/detailtext"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

const wideBanner = ` __  __ ___ _____ ____  _____    _____  __  __ ____  _      ___  ____  _____ ____
|  \/  |_ _|_   _|  _ \| ____|  | ____| \ \/ /|  _ \| |    / _ \|  _ \| ____|  _ \
| |\/| || |  | | | |_) |  _|    |  _|    \  / | |_) | |   | | | | |_) |  _| | |_) |
| |  | || |  | | |  _ <| |___   | |___   /  \ |  __/| |___| |_| |  _ <| |___|  _ <
|_|  |_|___| |_| |_| \_\_____|  |_____| /_/\_\|_|   |_____|\___/|_| \_\_____|_| \_\`

const compactBanner = "MITRE EXPLORER"

func (m model) View() tea.View {
	view := tea.NewView(m.render())
	view.AltScreen = true
	view.WindowTitle = "MITRE Explorer"
	return view
}

func (m model) render() string {
	width, height := m.width, m.height
	if width == 0 {
		width = 100
	}
	if height == 0 {
		height = 30
	}

	if width < 36 || height < 10 {
		return m.renderSmall(width, height)
	}
	if width >= 76 && height >= 18 {
		return m.renderWide(width, height)
	}
	return m.renderCompact(width, height)
}

func (m model) renderWide(width, height int) string {
	leftWidth := 34
	rightWidth := width - leftWidth - 4
	bodyHeight := max(7, height-14)

	left := m.panelStyle(leftWidth, bodyHeight).Render(m.leftPanel(bodyHeight-2, leftWidth-4))
	right := m.panelStyle(rightWidth, bodyHeight).Render(m.rightPanel(rightWidth-4, bodyHeight-2))
	header := compactBanner
	if width >= 100 && height >= 24 {
		header = wideBanner
	}

	return strings.Join([]string{
		m.titleStyle().Render(header),
		m.statusLine(),
		truncateText(m.breadcrumbLine(), width),
		"",
		lipgloss.JoinHorizontal(lipgloss.Top, left, right),
		"",
		m.footer(width),
	}, "\n")
}

func (m model) renderCompact(width, height int) string {
	panelWidth := max(30, width-4)
	panelHeight := max(5, height-8)
	return strings.Join([]string{
		m.titleStyle().Render(compactBanner),
		truncateText(m.statusLine(), width),
		truncateText(m.breadcrumbLine(), width),
		"",
		m.panelStyle(panelWidth, panelHeight).Render(m.singlePanel(panelWidth-4, panelHeight-2)),
		"",
		m.footer(width),
	}, "\n")
}

func (m model) renderSmall(width, height int) string {
	return fmt.Sprintf("%s\nTerminal too small (%dx%d). Resize to at least 36x10.\nq/Esc quit",
		compactBanner, width, height)
}

func (m model) leftPanel(maxRows, width int) string {
	if m.loading {
		return m.headingStyle().Render("LOADING CACHE")
	}
	if m.loadErr != nil {
		return m.headingStyle().Render("CACHE UNAVAILABLE")
	}

	current := m.displayListPage()
	if current == nil {
		return ""
	}
	labels := make([]string, 0, len(current.items))
	for _, item := range current.items {
		labels = append(labels, itemLabel(item))
	}
	if len(current.issues) > 0 {
		notice := fmt.Sprintf("Incomplete: %d unresolved reference(s).", len(current.issues))
		if len(labels) == 0 {
			return strings.Join([]string{m.headingStyle().Render(current.title), "", truncateText(notice, width), "No resolved items."}, "\n")
		}
		return truncateText(notice, width) + "\n\n" + m.listContent(current.title, labels, current.cursor, max(1, maxRows-2), width)
	}
	var filters []string
	if current.filters.Sector != "" {
		filters = append(filters, "Sector: "+current.filters.Sector)
	}
	if current.filters.Platform != "" {
		filters = append(filters, "Platform: "+current.filters.Platform)
	}
	if maxRows < 4 && len(filters) > 1 {
		sector := truncateText(current.filters.Sector, width/2-4)
		platform := truncateText(current.filters.Platform, width-width/2-3)
		filters = []string{"S: " + sector + " P: " + platform}
	}
	return m.listContent(current.title, labels, current.cursor, maxRows, width, filters...)
}

func (m model) rightPanel(width, height int) string {
	var content string
	offset := 0
	if m.helpVisible {
		content = m.helpContent()
		offset = m.helpOffset
	} else if m.matrixPicker.active {
		content = m.matrixPickerContent()
	} else if m.assetPicker.active {
		content = m.assetFilterPickerContent(width)
	} else if m.loading {
		matrix := m.options.Matrix
		if m.loadingMatrix != nil {
			matrix = m.loadingMatrix.Name
		}
		content = strings.Join([]string{
			m.headingStyle().Render("LOADING CACHE"),
			"",
			fmt.Sprintf("Reading the %s matrix cache...", matrix),
		}, "\n")
	} else if m.loadErr != nil {
		matrix := m.options.Matrix
		if m.failedMatrix != nil {
			matrix = m.failedMatrix.Name
		}
		lines := []string{
			m.headingStyle().Render("CACHE UNAVAILABLE"),
			"",
			fmt.Sprintf("Run: %s update --matrix %s", m.options.Invocation, matrix),
		}
		if len(m.pages) > 0 {
			lines = append(lines, "", "Press Esc to return to the current matrix.")
		}
		lines = append(lines, "", "Error:", m.loadErr.Error())
		content = strings.Join(lines, "\n")
	} else if m.search.active {
		content = m.searchContent()
	} else {
		content = m.contextContent()
		if active := m.activePage(); active != nil && active.kind == pageDetail {
			offset = active.offset
		}
	}

	return renderViewport(content, width, height, offset)
}

func (m model) singlePanel(width, height int) string {
	active := m.activePage()
	if m.loading || m.loadErr != nil || m.search.active || m.matrixPicker.active || m.assetPicker.active || m.helpVisible || (active != nil && active.kind == pageDetail) {
		return m.rightPanel(width, height)
	}
	return m.leftPanel(height, width)
}

func (m model) assetFilterPickerContent(width int) string {
	lines := []string{m.headingStyle().Render("ASSET FILTERS")}
	for i, label := range []string{"Sector", "Platform"} {
		value := m.assetPicker.values[i][m.assetPicker.selected[i]]
		if value == "" {
			value = "Any"
		}
		line := label + ": " + value
		if i == m.assetPicker.field {
			lines = append(lines, m.selectedStyle().Render(truncateText("> "+line, width)))
		} else {
			lines = append(lines, truncateText("  "+line, width))
		}
	}
	return strings.Join(lines, "\n")
}

func (m model) searchContent() string {
	scope := m.availableSearchScopes()[m.search.scope]
	lines := []string{
		m.headingStyle().Render("SEARCH"),
		"",
		"Scope: " + scope.name,
		m.search.input.View(),
		"",
	}
	query := strings.TrimSpace(m.search.input.Value())
	if query == "" {
		lines = append(lines, "Type a query to search the local cache.")
		return strings.Join(lines, "\n")
	}
	lines = append(lines, fmt.Sprintf("%d result(s)", len(m.search.results)))
	if scope.target == "assets" && len(m.cache.Assets) == 0 {
		lines = append(lines, detailtext.AssetCacheHint(m.options.Invocation))
	}
	for index := 0; index < min(4, len(m.search.results)); index++ {
		lines = append(lines, "  "+itemLabel(m.search.results[index]))
	}
	return strings.Join(lines, "\n")
}

func (m model) matrixPickerContent() string {
	lines := []string{
		m.headingStyle().Render("SELECT MATRIX"),
		"",
	}
	for index, matrix := range m.availableMatrices() {
		prefix := "  "
		if index == m.matrixPicker.cursor {
			prefix = "> "
		}
		label := prefix + strings.ToUpper(matrix.Name)
		if strings.EqualFold(matrix.Name, m.options.Matrix) {
			label += "  [active]"
		}
		if index == m.matrixPicker.cursor {
			label = m.selectedStyle().Render(label)
		}
		lines = append(lines, label)
	}
	lines = append(lines, "", "Enter loads an existing local cache.")
	return strings.Join(lines, "\n")
}

func (m model) helpContent() string {
	context := "No active page"
	if active := m.activePage(); active != nil {
		context = active.title
		if active.kind == pageDetail {
			context = itemKindTitle(active.detail.kind) + " DETAILS"
		}
	}
	lines := []string{
		m.headingStyle().Render("KEYBOARD HELP"),
		"",
		"Context: " + context,
		"",
		"up/k, down/j   Move lists or scroll details",
		"Enter          Open an item or its mappings",
		"b, Esc         Return one level",
		"/              Search cached objects",
		"m              Select a matrix cache",
		"?              Open or close this help",
		"q, Ctrl+C      Exit the TUI",
		"",
		"Search: Tab and Shift+Tab change scope.",
	}
	if m.options.Matrix == "ics" && len(m.cache.Assets) == 0 {
		lines = append(lines, "", detailtext.AssetCacheHint(m.options.Invocation))
	}
	if m.canFilterAssets(m.activePage()) {
		lines = append(lines, "", "Assets: f opens filters; c clears them.",
			"Tab changes field; Left/Right changes value.",
			"Enter applies; Esc cancels.")
	}
	return strings.Join(lines, "\n")
}

func (m model) missingAssetList(title string) bool {
	return m.options.Matrix == "ics" && len(m.cache.Assets) == 0 && (title == "ASSETS" || title == "TARGETED ASSETS")
}

func (m model) contextContent() string {
	active := m.activePage()
	if active == nil {
		return m.headingStyle().Render("NO CONTENT")
	}
	if active.kind == pageDetail {
		return m.itemDetails(active.detail, active.relations)
	}

	item, ok := selectedPageItem(*active)
	if !ok {
		if m.missingAssetList(active.title) {
			return m.headingStyle().Render("NO CACHED ASSETS") + "\n\n" + detailtext.AssetCacheHint(m.options.Invocation)
		}
		if active.assetList && active.filters != (attack.AssetFilters{}) {
			return m.headingStyle().Render("NO MATCHING ASSETS") + "\n\nPress f to change filters or c to clear them."
		}
		if len(active.issues) > 0 {
			return m.headingStyle().Render("MAPPING INCOMPLETE") + "\n\n" + referenceIssueText(active.issues)
		}
		return m.headingStyle().Render("NO ITEMS") + "\n\nNothing is available in this section."
	}
	if item.kind == itemCategory || item.kind == itemTactic || item.kind == itemRelation {
		unit := "item(s)"
		if item.kind == itemTactic {
			unit = "technique(s)"
		}
		lines := []string{
			m.headingStyle().Render(item.name),
			"",
			fmt.Sprintf("%d %s", item.count, unit),
		}
		if len(item.issues) > 0 {
			lines = append(lines, "", referenceIssueText(item.issues))
		}
		return strings.Join(append(lines, "", "Press Enter to browse."), "\n")
	}

	content := strings.Join([]string{
		m.headingStyle().Render(item.name),
		"",
		"ID: " + item.id,
		"",
		"Press Enter for full details.",
	}, "\n")
	if len(active.issues) > 0 {
		content = referenceIssueText(active.issues) + "\n\n" + content
	}
	return content
}

func (m model) itemDetails(item browseItem, relations []browseItem) string {
	description := strings.TrimSpace(item.description)
	if description == "" {
		description = "Not available"
	}
	lines := []string{
		m.headingStyle().Render(itemKindTitle(item.kind) + " DETAILS"),
		"",
		item.id + "  " + item.name,
	}
	for _, field := range item.fields {
		value := strings.TrimSpace(field.value)
		if value == "" {
			value = "Not available"
		}
		lines = append(lines, field.label+": "+value)
	}
	if len(item.issues) > 0 {
		lines = append(lines, "", m.headingStyle().Render("UNRESOLVED REFERENCES"), referenceIssueText(item.issues))
	}
	lines = append(lines,
		"",
		"Description:",
		description,
	)
	for _, section := range item.sections {
		lines = append(lines, "", section.Title+":")
		for _, entry := range section.Entries {
			lines = append(lines, "- "+strings.ReplaceAll(entry, "\n", "\n  "))
		}
	}
	if item.kind == itemProcedure {
		lines = append(lines, "", "Citations:")
		if len(item.citations) == 0 {
			lines = append(lines, "No citation metadata supplied.")
		}
		for index, reference := range item.citations {
			lines = append(lines, fmt.Sprintf("[%d] %s", index+1, reference.SourceName))
			if reference.Description != "" {
				lines = append(lines, reference.Description)
			}
			if reference.URL != "" {
				lines = append(lines, "URL: "+reference.URL)
			}
			if reference.ExternalID != "" {
				lines = append(lines, "External ID: "+reference.ExternalID)
			}
		}
	}
	if len(relations) == 1 {
		lines = append(lines, "", fmt.Sprintf("Enter: %s (%d)", relations[0].name, relations[0].count))
	} else if len(relations) > 1 {
		lines = append(lines, "", "Enter: view mappings")
	}
	return strings.Join(lines, "\n")
}

func referenceIssueText(issues []attack.ReferenceIssue) string {
	if len(issues) == 0 {
		return ""
	}
	lines := []string{fmt.Sprintf("Incomplete mapping: %d unresolved reference(s).", len(issues))}
	for _, issue := range issues {
		lines = append(lines, issue.String())
	}
	return strings.Join(lines, "\n")
}

func (m model) displayListPage() *page {
	if len(m.pages) == 0 {
		return nil
	}
	index := len(m.pages) - 1
	if m.pages[index].kind == pageDetail {
		index--
	}
	if index < 0 || m.pages[index].kind != pageList {
		return nil
	}
	return &m.pages[index]
}

func itemLabel(item browseItem) string {
	switch item.kind {
	case itemCategory, itemTactic, itemRelation:
		name := item.name
		if item.kind == itemTactic && item.id != "" {
			name = item.id + "  " + name
		}
		if len(item.issues) > 0 {
			return fmt.Sprintf("%s (%d resolved; incomplete)", name, item.count)
		}
		return fmt.Sprintf("%s (%d)", name, item.count)
	default:
		return strings.TrimSpace(item.id + "  " + item.name)
	}
}

func itemKindTitle(kind itemKind) string {
	switch kind {
	case itemTactic:
		return "TACTIC"
	case itemTechnique:
		return "TECHNIQUE"
	case itemGroup:
		return "GROUP"
	case itemMitigation:
		return "MITIGATION"
	case itemSoftware:
		return "SOFTWARE"
	case itemCampaign:
		return "CAMPAIGN"
	case itemDetection:
		return "DETECTION STRATEGY"
	case itemAnalytic:
		return "ANALYTIC"
	case itemDataComponent:
		return "DATA COMPONENT"
	case itemAsset:
		return "ASSET"
	case itemProcedure:
		return "PROCEDURE EXAMPLE"
	default:
		return "ITEM"
	}
}

func (m model) listContent(title string, items []string, cursor, maxRows, width int, filters ...string) string {
	heading := title
	if len(items) > 0 {
		heading = fmt.Sprintf("%s  %d/%d", title, cursor+1, len(items))
	}
	lines := []string{m.headingStyle().Render(truncateText(heading, width))}
	for _, filter := range filters {
		lines = append(lines, m.mutedStyle().Render(truncateText(filter, width)))
	}
	if len(filters) == 0 {
		lines = append(lines, "")
	}
	if len(items) == 0 {
		if m.missingAssetList(title) {
			return strings.Join(append(lines, "No cached assets.", "Press ? for rebuild help."), "\n")
		}
		if len(filters) > 0 {
			return strings.Join(append(lines, "No assets match filters."), "\n")
		}
		return strings.Join(append(lines, "No items found."), "\n")
	}

	available := max(1, maxRows-len(lines))
	start, end := visibleRange(len(items), cursor, available)
	for index := start; index < end; index++ {
		prefix := "  "
		if index == cursor {
			prefix = "> "
		}
		line := fmt.Sprintf("%s%2d  %s", prefix, index+1, items[index])
		line = truncateText(line, width)
		if index == cursor {
			line = m.selectedStyle().Render(line)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func visibleRange(length, cursor, size int) (int, int) {
	if length <= size {
		return 0, length
	}
	start := cursor - size/2
	start = min(max(start, 0), length-size)
	return start, start + size
}

func truncateText(value string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 3 {
		return string(runes[:width])
	}
	return string(runes[:width-3]) + "..."
}

func joinedOrUnavailable(values []string) string {
	if len(values) == 0 {
		return "Not available"
	}
	return strings.Join(values, ", ")
}

func (m model) statusLine() string {
	return fmt.Sprintf("Matrix: %s  Cache: %s  Version: %s",
		m.options.Matrix, m.options.CachePath, m.options.Version)
}

func (m model) breadcrumbLine() string {
	parts := make([]string, 0, len(m.pages)+1)
	for _, current := range m.pages {
		if current.kind == pageDetail {
			parts = append(parts, current.detail.id)
			continue
		}
		parts = append(parts, current.title)
	}
	switch {
	case m.helpVisible:
		parts = append(parts, "HELP")
	case m.matrixPicker.active:
		parts = append(parts, "MATRIX")
	case m.assetPicker.active:
		parts = append(parts, "FILTERS")
	case m.search.active:
		parts = append(parts, "SEARCH")
	}
	if len(parts) == 0 {
		return "Path: loading"
	}
	return "Path: " + strings.Join(parts, " > ")
}

func (m model) footer(width int) string {
	var text string
	active := m.activePage()
	switch {
	case m.helpVisible:
		text = fmt.Sprintf("help %d/%d    up/k down/j scroll    ?/b/Esc close    q quit",
			m.helpOffset+1, m.helpMaxOffset()+1)
	case m.matrixPicker.active:
		text = "up/k down/j  move    Enter  load    m/b/Esc  cancel    q  quit"
	case m.assetPicker.active:
		text = "Tab field  Left/Right value  Enter apply  Esc cancel"
		if width < len(text) {
			text = "Tab field  arrows  Enter  Esc"
		}
	case m.loading:
		text = "q / Esc / Ctrl+C  quit"
	case m.loadErr != nil && len(m.pages) > 0:
		text = "m  select matrix    Esc  return    q  quit"
	case m.loadErr != nil:
		text = "m  select matrix    q / Esc  quit"
	case m.search.active:
		text = "Tab / Shift+Tab  scope    Enter  results    Esc  cancel    Ctrl+C  quit"
	case len(m.pages) <= 1:
		text = "up/k down/j  move    Enter  open    / search    m matrix    ? help    q/Esc quit"
	case active != nil && active.kind == pageDetail && len(active.relations) == 0:
		text = fmt.Sprintf("scroll %d/%d    up/k down/j    b/Esc back    / search    ? help    q quit",
			active.offset+1, m.detailMaxOffset(*active)+1)
	case active != nil && active.kind == pageDetail:
		text = fmt.Sprintf("scroll %d/%d    up/k down/j    Enter mappings    b/Esc back    q quit",
			active.offset+1, m.detailMaxOffset(*active)+1)
	case m.canFilterAssets(active):
		text = "f filters  c clear  Enter open  b/Esc back  / search  ? help  q quit"
	default:
		text = "up/k down/j  move    Enter open    b/Esc back    / search    m matrix    ? help    q quit"
	}
	return m.mutedStyle().MaxWidth(width).Render(text)
}

func (m model) detailMaxOffset(current page) int {
	width, height := m.detailViewportSize()
	content := m.itemDetails(current.detail, current.relations)
	wrapped := lipgloss.NewStyle().Width(width).MaxWidth(width).Render(content)
	return max(0, len(strings.Split(wrapped, "\n"))-height)
}

func (m model) helpMaxOffset() int {
	width, height := m.detailViewportSize()
	wrapped := lipgloss.NewStyle().Width(width).MaxWidth(width).Render(m.helpContent())
	return max(0, len(strings.Split(wrapped, "\n"))-height)
}

func (m model) detailViewportSize() (int, int) {
	width, height := m.width, m.height
	if width == 0 {
		width = 100
	}
	if height == 0 {
		height = 30
	}
	if width >= 76 && height >= 18 {
		leftWidth := 34
		rightWidth := width - leftWidth - 4
		return rightWidth - 4, max(7, height-14) - 2
	}
	panelWidth := max(30, width-4)
	panelHeight := max(5, height-8)
	return panelWidth - 4, panelHeight - 2
}

func renderViewport(content string, width, height, offset int) string {
	wrapped := lipgloss.NewStyle().Width(width).MaxWidth(width).Render(content)
	lines := strings.Split(wrapped, "\n")
	offset = min(max(offset, 0), max(0, len(lines)-height))
	end := min(offset+height, len(lines))
	return strings.Join(lines[offset:end], "\n")
}

func (m model) titleStyle() lipgloss.Style {
	style := lipgloss.NewStyle()
	if !m.options.Plain {
		style = style.Bold(true).Foreground(lipgloss.Color("#58C7D9"))
	}
	return style
}

func (m model) headingStyle() lipgloss.Style {
	style := lipgloss.NewStyle()
	if !m.options.Plain {
		style = style.Bold(true).Foreground(lipgloss.Color("#E8B04A"))
	}
	return style
}

func (m model) selectedStyle() lipgloss.Style {
	style := lipgloss.NewStyle()
	if !m.options.Plain {
		style = style.Bold(true).Foreground(lipgloss.Color("#58C7D9"))
	}
	return style
}

func (m model) mutedStyle() lipgloss.Style {
	style := lipgloss.NewStyle()
	if !m.options.Plain {
		style = style.Foreground(lipgloss.Color("#80878F"))
	}
	return style
}

func (m model) panelStyle(width, height int) lipgloss.Style {
	style := lipgloss.NewStyle().
		Border(lipgloss.ASCIIBorder()).
		Padding(0, 1).
		Width(width).
		Height(height).
		MaxWidth(width).
		MaxHeight(height)
	if !m.options.Plain {
		style = style.BorderForeground(lipgloss.Color("#3B8793"))
	}
	return style
}
