package scope

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

type TelemetrySourceKey struct {
	ComponentID string
	Source      string
	Channel     string
}

type TelemetrySourceDeclaration struct {
	TelemetrySourceKey
	Status string
}

func NewTelemetrySourceKey(component, source, channel string) TelemetrySourceKey {
	return TelemetrySourceKey{
		ComponentID: strings.ToUpper(strings.TrimSpace(component)),
		Source:      strings.ToLower(strings.TrimSpace(source)),
		Channel:     strings.ToLower(strings.TrimSpace(channel)),
	}
}

// TelemetrySourceInventory does not fall back to component-level declarations.
func (profile Profile) TelemetrySourceInventory() map[TelemetrySourceKey]string {
	inventory := make(map[TelemetrySourceKey]string, len(profile.TelemetrySources))
	for _, entry := range profile.TelemetrySources {
		inventory[entry.TelemetrySourceKey] = entry.Status
	}
	return inventory
}

func parseTelemetrySources(raw json.RawMessage) ([]TelemetrySourceDeclaration, error) {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("telemetry_sources must be an array of declarations")
	}
	inventory := make(map[TelemetrySourceKey]string)
	for i, row := range rows {
		key, value, err := parseTelemetrySource(row)
		if err != nil {
			return nil, fmt.Errorf("telemetry_sources[%d]: %w", i, err)
		}
		if previous, found := inventory[key]; found && previous != value {
			return nil, fmt.Errorf("conflicting telemetry source declarations for %s / %q / %q", key.ComponentID, key.Source, key.Channel)
		}
		inventory[key] = value
	}
	var result []TelemetrySourceDeclaration
	for key, value := range inventory {
		result = append(result, TelemetrySourceDeclaration{TelemetrySourceKey: key, Status: value})
	}
	slices.SortFunc(result, func(a, b TelemetrySourceDeclaration) int {
		return cmp.Or(cmp.Compare(a.ComponentID, b.ComponentID), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Channel, b.Channel))
	})
	return result, nil
}

func parseTelemetrySource(raw json.RawMessage) (TelemetrySourceKey, string, error) {
	var component, source, channel, status string
	err := readProfileObject(raw, func(key string, raw json.RawMessage) error {
		var value *string
		switch key {
		case "component":
			value = &component
		case "source":
			value = &source
		case "channel":
			value = &channel
		case "status":
			value = &status
		default:
			return fmt.Errorf("unknown field %q", key)
		}
		if err := json.Unmarshal(raw, value); err != nil || strings.TrimSpace(*value) == "" || strings.ContainsFunc(*value, unicode.IsControl) {
			return fmt.Errorf("%s must be nonempty text without control characters", key)
		}
		return nil
	})
	if err != nil {
		return TelemetrySourceKey{}, "", err
	}
	key := NewTelemetrySourceKey(component, source, channel)
	if !componentID.MatchString(key.ComponentID) {
		return TelemetrySourceKey{}, "", fmt.Errorf("invalid data component ID %q", component)
	}
	if key.Source == "" || key.Channel == "" {
		return TelemetrySourceKey{}, "", fmt.Errorf("source and channel are required")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "available" && status != "unavailable" {
		return TelemetrySourceKey{}, "", fmt.Errorf("status must be available or unavailable")
	}
	return key, status, nil
}
