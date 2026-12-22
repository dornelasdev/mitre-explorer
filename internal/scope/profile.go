// Package scope validates local defensive watch lists and telemetry declarations.
package scope

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

const maxProfileBytes = 256 * 1024

type Profile struct {
	Matrix           string
	Techniques       []string
	Analytics        []string
	Telemetry        []TelemetryDeclaration
	TelemetrySources []TelemetrySourceDeclaration
}

// TelemetryDeclaration is supplied by the analyst, not verified by the explorer.
type TelemetryDeclaration struct {
	ComponentID string
	Status      string
}

var (
	techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	analyticID  = regexp.MustCompile(`^AN[0-9]{4}$`)
	componentID = regexp.MustCompile(`^DC[0-9]{4}$`)
)

// LoadProfile reads a bounded local file without accessing any ATT&CK data.
func LoadProfile(path string) (Profile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Profile{}, err
	}
	if !info.Mode().IsRegular() {
		return Profile{}, fmt.Errorf("expected a regular JSON file")
	}
	file, err := os.Open(path)
	if err != nil {
		return Profile{}, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxProfileBytes+1))
	if err != nil {
		return Profile{}, err
	}
	if len(data) > maxProfileBytes {
		return Profile{}, fmt.Errorf("profile exceeds %d KiB", maxProfileBytes/1024)
	}
	return parseProfile(data)
}

func parseProfile(data []byte) (Profile, error) {
	var profile Profile
	err := readProfileObject(data, func(key string, raw json.RawMessage) error {
		var err error
		switch key {
		case "matrix":
			if err := json.Unmarshal(raw, &profile.Matrix); err != nil {
				return fmt.Errorf("matrix must be a string")
			}
			profile.Matrix = strings.ToLower(strings.TrimSpace(profile.Matrix))
		case "techniques":
			profile.Techniques, err = parseWatchIDs(raw, "techniques", techniqueID)
		case "analytics":
			profile.Analytics, err = parseWatchIDs(raw, "analytics", analyticID)
		case "telemetry":
			profile.Telemetry, err = parseTelemetry(raw)
		case "telemetry_sources":
			profile.TelemetrySources, err = parseTelemetrySources(raw)
		default:
			return fmt.Errorf("unknown profile field %q", key)
		}
		return err
	})
	if err != nil {
		return Profile{}, err
	}
	switch profile.Matrix {
	case "enterprise", "mobile", "ics":
	case "":
		return Profile{}, fmt.Errorf("matrix is required")
	default:
		return Profile{}, fmt.Errorf("unsupported matrix %q (expected enterprise, mobile, or ics)", profile.Matrix)
	}
	if len(profile.Techniques)+len(profile.Analytics) == 0 {
		return Profile{}, fmt.Errorf("at least one watched technique or analytic ID is required")
	}
	return profile, nil
}

func parseWatchIDs(raw json.RawMessage, field string, pattern *regexp.Regexp) ([]string, error) {
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil || ids == nil {
		return nil, fmt.Errorf("%s must be an array of ATT&CK IDs", field)
	}
	for i, value := range ids {
		ids[i] = strings.ToUpper(strings.TrimSpace(value))
		if !pattern.MatchString(ids[i]) {
			return nil, fmt.Errorf("%s[%d]: invalid ATT&CK ID %q", field, i, value)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func parseTelemetry(raw json.RawMessage) ([]TelemetryDeclaration, error) {
	inventory := make(map[string]string)
	err := readProfileObject(raw, func(key string, value json.RawMessage) error {
		id := strings.ToUpper(strings.TrimSpace(key))
		if !componentID.MatchString(id) {
			return fmt.Errorf("invalid data component ID %q", key)
		}
		var status string
		if err := json.Unmarshal(value, &status); err != nil {
			return fmt.Errorf("%s status must be available or unavailable", id)
		}
		status = strings.ToLower(strings.TrimSpace(status))
		if status != "available" && status != "unavailable" {
			return fmt.Errorf("%s status must be available or unavailable", id)
		}
		if previous, found := inventory[id]; found && previous != status {
			return fmt.Errorf("conflicting telemetry declarations for %s", id)
		}
		inventory[id] = status
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}
	var result []TelemetryDeclaration
	for id, status := range inventory {
		result = append(result, TelemetryDeclaration{ComponentID: id, Status: status})
	}
	slices.SortFunc(result, func(a, b TelemetryDeclaration) int {
		return strings.Compare(a.ComponentID, b.ComponentID)
	})
	return result, nil
}

// Tokenize object keys to reject duplicates rather than silently accepting a
// last-value-wins declaration.
func readProfileObject(data []byte, visit func(string, json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil {
		return err
	}
	if first != json.Delim('{') {
		return fmt.Errorf("expected a JSON object")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok {
			return fmt.Errorf("expected a JSON object key")
		}
		if _, found := seen[name]; found {
			return fmt.Errorf("duplicate JSON key %q", name)
		}
		seen[name] = struct{}{}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if err := visit(name, raw); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("expected only one JSON object")
	}
	return nil
}
