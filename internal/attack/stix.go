package attack

import (
	"encoding/json"
	"strings"
	"unicode"
)

type stixBundle struct {
	Type    string       `json:"type"`
	Objects []stixObject `json:"objects"`
}

type stixObject struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`

	KillChainPhases []struct {
		PhaseName string `json:"phase_name"`
	} `json:"kill_chain_phases"`

	XMitrePlatforms           []string        `json:"x_mitre_platforms"`
	XMitreDataSources         []string        `json:"x_mitre_data_sources"`
	XMitreDetection           string          `json:"x_mitre_detection"`
	XMitreAliases             []string        `json:"x_mitre_aliases"`
	XMitreDeprecated          bool            `json:"x_mitre_deprecated"`
	XMitreDataComponents      []string        `json:"x_mitre_data_components"`
	XMitreAnalyticRefs        []string        `json:"x_mitre_analytic_refs"`
	XMitreShortName           string          `json:"x_mitre_shortname"`
	XMitreDomains             []string        `json:"x_mitre_domains"`
	TacticRefs                []string        `json:"tactic_refs"`
	XMitreVersion             json.RawMessage `json:"x_mitre_version"`
	XMitreLogSourceReferences []struct {
		XMitreDataComponentRef string `json:"x_mitre_data_component_ref"`
		Name                   string `json:"name"`
		Channel                string `json:"channel"`
	} `json:"x_mitre_log_source_references"`
	XMitreMutableElements []MutableElement `json:"x_mitre_mutable_elements"`
	Revoked               bool             `json:"revoked"`

	XMitreSectors       []string `json:"x_mitre_sectors"`
	XMitreRelatedAssets []struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Sectors     []string `json:"related_asset_sectors"`
	} `json:"x_mitre_related_assets"`

	ID               string   `json:"id"`
	RelationshipType string   `json:"relationship_type"`
	SourceRef        string   `json:"source_ref"`
	TargetRef        string   `json:"target_ref"`
	ObjectRefs       []string `json:"object_refs"`

	ExternalReferences []ExternalReference `json:"external_references"`
}

// BuildCacheDataFromSTIX normalizes supported objects and enriches techniques
// with detection notes and data-component relationships.
func BuildCacheDataFromSTIX(path string) (CacheData, error) {
	var bundle stixBundle
	if err := loadJSON(path, &bundle); err != nil {
		return CacheData{}, err
	}
	return normalizeSTIXBundle(bundle, true), nil
}

func normalizeSTIXBundle(bundle stixBundle, enrichDetectionNotes bool) CacheData {
	stixToExternal := make(map[string]string, len(bundle.Objects))
	stixToType := make(map[string]string, len(bundle.Objects))
	tacticsByRef := make(map[string]Tactic)
	var tacticRefs []string

	for _, obj := range bundle.Objects {
		extID := extractExternalID(obj.ExternalReferences)
		if extID != "" {
			stixToExternal[obj.ID] = extID
		}

		if obj.XMitreDeprecated || obj.Revoked {
			continue
		}

		switch obj.Type {
		case "x-mitre-matrix":
			tacticRefs = append(tacticRefs, obj.TacticRefs...)
		case "x-mitre-tactic":
			if obj.ID != "" && hasIDPrefix(extID, "TA") && strings.TrimSpace(obj.Name) != "" && strings.TrimSpace(obj.XMitreShortName) != "" {
				tacticsByRef[obj.ID] = Tactic{ID: extID, Name: obj.Name, ShortName: obj.XMitreShortName, Description: obj.Description}
			}
		case "attack-pattern":
			stixToType[obj.ID] = "technique"
		case "intrusion-set":
			stixToType[obj.ID] = "group"
		case "course-of-action":
			stixToType[obj.ID] = "mitigation"
		case "malware", "tool":
			stixToType[obj.ID] = "software"
		case "campaign":
			stixToType[obj.ID] = "campaign"
		case "x-mitre-data-component":
			stixToType[obj.ID] = "data_component"
		case "x-mitre-detection-strategy":
			stixToType[obj.ID] = "detection_strategy"
		case "x-mitre-analytic":
			stixToType[obj.ID] = "analytic"
		case "x-mitre-asset":
			stixToType[obj.ID] = "asset"
		}

	}
	techniques := make([]Technique, 0)
	groups := make([]Group, 0)
	mitigations := make([]Mitigation, 0)
	relationships := make([]Relationship, 0)
	softwares := make([]Software, 0)
	campaigns := make([]Campaign, 0)
	dataComponents := make([]DataComponent, 0)
	dsToComponentRefs := make(map[string][]string)
	analyticToComponentRefs := make(map[string][]string)
	dsToAnalyticRefs := make(map[string][]string)
	dsDetectionText := make(map[string][]string)
	analyticDetectionText := make(map[string][]string)
	techDetectionText := make(map[string][]string)
	detectionStrategies := make([]DetectionStrategy, 0)
	analytics := make([]Analytic, 0)
	var assets []Asset

	for _, obj := range bundle.Objects {
		if obj.XMitreDeprecated || obj.Revoked {
			continue
		}
		if obj.Type != "x-mitre-analytic" {
			continue
		}

		for _, ls := range obj.XMitreLogSourceReferences {
			ref := strings.TrimSpace(ls.XMitreDataComponentRef)
			if ref == "" || !strings.HasPrefix(ref, "x-mitre-data-component--") {
				continue
			}
			analyticToComponentRefs[obj.ID] = append(analyticToComponentRefs[obj.ID], ref)
		}
		analyticDetectionText[obj.ID] = appendUniqueText(analyticDetectionText[obj.ID], obj.Name)
		analyticDetectionText[obj.ID] = appendUniqueText(analyticDetectionText[obj.ID], obj.Description)
	}

	for _, obj := range bundle.Objects {
		if obj.XMitreDeprecated || obj.Revoked {
			continue
		}
		if obj.Type != "x-mitre-detection-strategy" {
			continue
		}

		dsDetectionText[obj.ID] = appendUniqueText(dsDetectionText[obj.ID], obj.Name)
		dsDetectionText[obj.ID] = appendUniqueText(dsDetectionText[obj.ID], obj.Description)

		for _, ref := range obj.XMitreAnalyticRefs {
			if strings.HasPrefix(ref, "x-mitre-analytic--") {
				dsToAnalyticRefs[obj.ID] = append(dsToAnalyticRefs[obj.ID], ref)
			}
		}

		for _, ref := range obj.ObjectRefs {
			if strings.HasPrefix(ref, "x-mitre-data-component--") {
				dsToComponentRefs[obj.ID] = append(dsToComponentRefs[obj.ID], ref)
			}
		}

		for _, analyticRef := range dsToAnalyticRefs[obj.ID] {
			for _, dcRef := range analyticToComponentRefs[analyticRef] {
				dsToComponentRefs[obj.ID] = append(dsToComponentRefs[obj.ID], dcRef)
			}
		}
	}

	for _, obj := range bundle.Objects {
		if obj.XMitreDeprecated || obj.Revoked {
			continue
		}

		switch obj.Type {
		case "attack-pattern":
			tid := stixToExternal[obj.ID]
			if tid == "" || !hasIDPrefix(tid, "T") {
				continue
			}

			var tactics []string
			for _, p := range obj.KillChainPhases {
				if p.PhaseName != "" {
					tactics = append(tactics, p.PhaseName)
				}
			}

			techniques = append(techniques, Technique{
				ID:             tid,
				Name:           obj.Name,
				Description:    obj.Description,
				Tactics:        tactics,
				Platforms:      obj.XMitrePlatforms,
				DataSources:    obj.XMitreDataSources,
				DetectionNotes: obj.XMitreDetection,
				DataComponents: obj.XMitreDataComponents,
			})

			for _, ref := range obj.ObjectRefs {
				if !strings.HasPrefix(ref, "x-mitre-data-component--") {
					continue
				}

				targetID := stixToExternal[ref]
				if targetID == "" {
					targetID = ref
				}

				relationships = append(relationships, Relationship{
					Type:       "has_data_component",
					SourceType: "technique",
					SourceID:   tid,
					TargetType: "data_component",
					TargetID:   targetID,
				})
			}

		case "intrusion-set":
			gid := stixToExternal[obj.ID]
			if gid == "" || !hasIDPrefix(gid, "G") {
				continue
			}
			groups = append(groups, Group{
				ID:          gid,
				Name:        obj.Name,
				Description: obj.Description,
				Aliases:     obj.XMitreAliases,
			})

		case "course-of-action":
			mid := stixToExternal[obj.ID]
			if mid == "" || !hasIDPrefix(mid, "M") {
				continue
			}

			mitigations = append(mitigations, Mitigation{
				ID:          mid,
				Name:        obj.Name,
				Description: obj.Description,
			})
		case "x-mitre-asset":
			id := stixToExternal[obj.ID]
			if !hasIDPrefix(id, "A") {
				continue
			}
			var related []RelatedAsset
			for _, entry := range obj.XMitreRelatedAssets {
				related = append(related, RelatedAsset{
					Name:        entry.Name,
					Description: entry.Description,
					Sectors:     entry.Sectors,
				})
			}
			assets = append(assets, Asset{
				ID: id, StixID: obj.ID, Name: obj.Name, Description: obj.Description,
				Platforms: obj.XMitrePlatforms, Sectors: obj.XMitreSectors, RelatedAssets: related,
			})
		case "relationship":
			sourceID := stixToExternal[obj.SourceRef]
			targetID := stixToExternal[obj.TargetRef]
			sourceType := stixToType[obj.SourceRef]
			targetType := stixToType[obj.TargetRef]

			if sourceType == "detection_strategy" && sourceID == "" {
				sourceID = obj.SourceRef
			}

			if targetID == "" || sourceType == "" || targetType == "" {
				continue
			}

			switch sourceType {
			case "asset":
				continue
			case "technique":
				if !hasIDPrefix(sourceID, "T") {
					continue
				}
			case "group":
				if !hasIDPrefix(sourceID, "G") {
					continue
				}
			case "mitigation":
				if !hasIDPrefix(sourceID, "M") {
					continue
				}
			case "software":
				if !hasIDPrefix(sourceID, "S") {
					continue
				}
			case "campaign":
				if !hasIDPrefix(sourceID, "C") {
					continue
				}
			case "data_component":

			case "detection_strategy":

			}

			switch targetType {
			case "asset":
				if obj.RelationshipType != "targets" || sourceType != "technique" || !hasIDPrefix(targetID, "A") {
					continue
				}
			case "technique":
				if !hasIDPrefix(targetID, "T") {
					continue
				}
			case "group":
				if !hasIDPrefix(targetID, "G") {
					continue
				}
			case "mitigation":
				if !hasIDPrefix(targetID, "M") {
					continue
				}
			case "software":
				if !hasIDPrefix(targetID, "S") {
					continue
				}
			case "campaign":
				if !hasIDPrefix(targetID, "C") {
					continue
				}
			case "data_component":

			}

			relationships = append(relationships, Relationship{
				Type:        obj.RelationshipType,
				SourceType:  sourceType,
				SourceID:    sourceID,
				TargetType:  targetType,
				TargetID:    targetID,
				StixID:      obj.ID,
				Description: obj.Description,
				References:  obj.ExternalReferences,
			})
		case "malware", "tool":
			sid := stixToExternal[obj.ID]
			if sid == "" || !hasIDPrefix(sid, "S") {
				continue
			}

			softwares = append(softwares, Software{
				ID:          sid,
				Name:        obj.Name,
				Type:        obj.Type,
				Description: obj.Description,
				Aliases:     obj.XMitreAliases,
			})
		case "campaign":
			cid := stixToExternal[obj.ID]
			if cid == "" || !hasIDPrefix(cid, "C") {
				continue
			}

			campaigns = append(campaigns, Campaign{
				ID:          cid,
				Name:        obj.Name,
				Description: obj.Description,
				Aliases:     obj.XMitreAliases,
			})
		case "x-mitre-data-component":
			dcid := stixToExternal[obj.ID]
			if dcid == "" {
				dcid = obj.ID
			}

			dataComponents = append(dataComponents, DataComponent{
				ID:          dcid,
				StixID:      obj.ID,
				Name:        obj.Name,
				Description: obj.Description,
			})
		case "x-mitre-detection-strategy":
			detID := stixToExternal[obj.ID]
			if detID == "" {
				detID = obj.ID
			}

			detectionStrategies = append(detectionStrategies, DetectionStrategy{
				ID:          detID,
				StixID:      obj.ID,
				Name:        obj.Name,
				Description: obj.Description,
				Analytics:   obj.XMitreAnalyticRefs,
			})
		case "x-mitre-analytic":
			analyticID := stixToExternal[obj.ID]
			if analyticID == "" {
				analyticID = obj.ID
			}

			componentIDs := make([]string, 0)
			seenComponents := make(map[string]struct{})

			for _, ref := range analyticToComponentRefs[obj.ID] {
				componentID := stixToExternal[ref]
				if componentID == "" {
					componentID = ref
				}

				if _, exists := seenComponents[componentID]; exists {
					continue
				}

				seenComponents[componentID] = struct{}{}
				componentIDs = append(componentIDs, componentID)
			}

			var logSources []AnalyticLogSource
			for _, source := range obj.XMitreLogSourceReferences {
				logSources = append(logSources, AnalyticLogSource{
					DataComponentRef: strings.TrimSpace(source.XMitreDataComponentRef),
					Name:             source.Name,
					Channel:          source.Channel,
				})
			}

			analytics = append(analytics, Analytic{
				ID:              analyticID,
				StixID:          obj.ID,
				Name:            obj.Name,
				Description:     obj.Description,
				DataComponents:  componentIDs,
				Platforms:       obj.XMitrePlatforms,
				LogSources:      logSources,
				MutableElements: obj.XMitreMutableElements,
			})
		}
	}

	derivedSeen := make(map[string]struct{})

	for _, obj := range bundle.Objects {
		if obj.XMitreDeprecated || obj.Revoked {
			continue
		}
		if obj.Type != "relationship" || obj.RelationshipType != "detects" {
			continue
		}

		dsRef := obj.SourceRef
		techRef := obj.TargetRef

		if !strings.HasPrefix(dsRef, "x-mitre-detection-strategy--") {
			continue
		}
		if !strings.HasPrefix(techRef, "attack-pattern--") {
			continue
		}
		techID := stixToExternal[techRef]
		if techID == "" || !hasIDPrefix(techID, "T") {
			continue
		}

		if enrichDetectionNotes {
			for _, text := range dsDetectionText[dsRef] {
				techDetectionText[techID] = appendUniqueText(techDetectionText[techID], text)
			}
			for _, analyticRef := range dsToAnalyticRefs[dsRef] {
				for _, text := range analyticDetectionText[analyticRef] {
					techDetectionText[techID] = appendUniqueText(techDetectionText[techID], text)
				}
			}
		}

		componentRefs := dsToComponentRefs[dsRef]
		for _, dcRef := range componentRefs {
			dcID := stixToExternal[dcRef]
			if dcID == "" {
				dcID = dcRef
			}

			key := techID + "|" + dcID
			if _, ok := derivedSeen[key]; ok {
				continue
			}
			derivedSeen[key] = struct{}{}

			relationships = append(relationships, Relationship{
				Type:       "has_data_component",
				SourceType: "technique",
				SourceID:   techID,
				TargetType: "data_component",
				TargetID:   dcID,
			})
		}
	}

	for i := range techniques {
		parts := techDetectionText[techniques[i].ID]
		if len(parts) == 0 {
			continue
		}

		enriched := strings.Join(parts, "\n\n")
		if strings.TrimSpace(techniques[i].DetectionNotes) == "" {
			techniques[i].DetectionNotes = enriched
		} else {
			techniques[i].DetectionNotes += "\n\n" + enriched
		}
	}

	return CacheData{
		DatasetVersion:      collectionVersion(bundle.Objects),
		Tactics:             orderSTIXTactics(tacticsByRef, tacticRefs),
		Techniques:          techniques,
		Groups:              groups,
		Mitigations:         mitigations,
		Relationships:       relationships,
		Softwares:           softwares,
		Campaigns:           campaigns,
		DataComponents:      dataComponents,
		DetectionStrategies: detectionStrategies,
		Analytics:           analytics,
		Assets:              assets,
	}
}

// Only collection versions describe the bundle. If multiple active collections
// disagree, the cache has no single dataset version to report.
func collectionVersion(objects []stixObject) string {
	var version string
	for _, obj := range objects {
		if obj.Type != "x-mitre-collection" || obj.Revoked || obj.XMitreDeprecated {
			continue
		}
		var candidate string
		if err := json.Unmarshal(obj.XMitreVersion, &candidate); err != nil {
			continue
		}
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.ContainsFunc(candidate, unicode.IsControl) {
			continue
		}
		if version != "" && version != candidate {
			return ""
		}
		version = candidate
	}
	return version
}

func extractExternalID(refs []ExternalReference) string {
	for _, r := range refs {
		if r.SourceName == "mitre-attack" && r.ExternalID != "" {
			return r.ExternalID
		}
	}
	return ""
}

func hasIDPrefix(id, prefix string) bool {
	id = strings.ToUpper(strings.TrimSpace(id))
	prefix = strings.ToUpper(strings.TrimSpace(prefix))
	return strings.HasPrefix(id, prefix)
}

func appendUniqueText(parts []string, text string) []string {
	text = strings.TrimSpace(text)
	if text == "" {
		return parts
	}

	for _, p := range parts {
		if p == text {
			return parts
		}
	}

	return append(parts, text)
}
