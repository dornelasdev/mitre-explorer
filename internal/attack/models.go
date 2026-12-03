// Package attack provides ATT&CK models, dataset normalization, and local storage.
package attack

// Tactic is an ATT&CK tactic; its short name links it to techniques' phase names.
type Tactic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ShortName   string `json:"short_name"`
	Description string `json:"description,omitempty"`
}

type Technique struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tactics        []string `json:"tactics"`
	Platforms      []string `json:"platforms"`
	DataSources    []string `json:"data_sources"`
	DetectionNotes string   `json:"detection_notes"`
	DataComponents []string `json:"data_components"`
}

type Group struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases"`
}

type Mitigation struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type Relationship struct {
	Type        string              `json:"type"`
	SourceType  string              `json:"source_type"`
	SourceID    string              `json:"source_id"`
	TargetType  string              `json:"target_type"`
	TargetID    string              `json:"target_id"`
	StixID      string              `json:"stix_id,omitempty"`
	Description string              `json:"description,omitempty"`
	References  []ExternalReference `json:"references,omitempty"`
}

// ExternalReference retains the citation key and available source metadata.
type ExternalReference struct {
	SourceName  string `json:"source_name"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	ExternalID  string `json:"external_id,omitempty"`
}

type Software struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases"`
}

type Campaign struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases"`
}

type DataComponent struct {
	ID          string `json:"id"` // DC if available, else STIX ID fallback
	StixID      string `json:"stix_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Asset represents an ATT&CK for ICS asset class.
type Asset struct {
	ID            string         `json:"id"`
	StixID        string         `json:"stix_id"`
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	Platforms     []string       `json:"platforms,omitempty"`
	Sectors       []string       `json:"sectors,omitempty"`
	RelatedAssets []RelatedAsset `json:"related_assets,omitempty"`
}

// RelatedAsset is descriptive metadata, not a reference to another asset object.
type RelatedAsset struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Sectors     []string `json:"sectors,omitempty"`
}

type DetectionStrategy struct {
	ID          string   `json:"id"`
	StixID      string   `json:"stix_id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Analytics   []string `json:"analytics"`
}

type Analytic struct {
	ID              string              `json:"id"`
	StixID          string              `json:"stix_id"`
	Name            string              `json:"name"`
	Description     string              `json:"description"`
	DataComponents  []string            `json:"data_components"`
	Platforms       []string            `json:"platforms,omitempty"`
	LogSources      []AnalyticLogSource `json:"log_sources,omitempty"`
	MutableElements []MutableElement    `json:"mutable_elements,omitempty"`
}

// AnalyticLogSource retains each source/channel pair and its original STIX
// component reference, even when the component is absent from this matrix.
type AnalyticLogSource struct {
	DataComponentRef string `json:"data_component_ref,omitempty"`
	Name             string `json:"name,omitempty"`
	Channel          string `json:"channel,omitempty"`
}

// MutableElement describes an analytic field that can be tuned by the user.
type MutableElement struct {
	Field       string `json:"field,omitempty"`
	Description string `json:"description,omitempty"`
}

type CacheData struct {
	DatasetVersion      string              `json:"dataset_version,omitempty"`
	Tactics             []Tactic            `json:"tactics,omitempty"`
	Techniques          []Technique         `json:"techniques"`
	Groups              []Group             `json:"groups"`
	Mitigations         []Mitigation        `json:"mitigations"`
	Softwares           []Software          `json:"softwares"`
	Campaigns           []Campaign          `json:"campaigns"`
	Relationships       []Relationship      `json:"relationships"`
	DataComponents      []DataComponent     `json:"data_components"`
	DetectionStrategies []DetectionStrategy `json:"detection_strategies"`
	Analytics           []Analytic          `json:"analytics"`
	Assets              []Asset             `json:"assets,omitempty"`
}

type UpdateMeta struct {
	ETag         string `json:"etag"`
	LastModified string `json:"last_modified"`
}
