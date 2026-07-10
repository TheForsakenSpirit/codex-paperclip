package model

import "time"

type Incident struct {
	ID           string      `json:"id"`
	Fingerprint  string      `json:"fingerprint"`
	Workspace    string      `json:"workspace"`
	Category     string      `json:"category"`
	ProblemKey   string      `json:"problem_key"`
	Summary      string      `json:"summary"`
	Expected     string      `json:"expected"`
	Actual       string      `json:"actual"`
	Workaround   string      `json:"workaround,omitempty"`
	Evidence     string      `json:"evidence,omitempty"`
	Occurrences  int         `json:"occurrences"`
	ObservedAt   []time.Time `json:"observed_at"`
	FirstSeen    time.Time   `json:"first_seen"`
	LastSeen     time.Time   `json:"last_seen"`
	Resolved     bool        `json:"resolved"`
	ResolvedAt   *time.Time  `json:"resolved_at,omitempty"`
	Resolution   string      `json:"resolution,omitempty"`
	RawSignalIDs []string    `json:"raw_signal_ids,omitempty"`
}

type RecordInput struct {
	Workspace  string `json:"workspace" jsonschema:"absolute repository or workspace path"`
	Category   string `json:"category" jsonschema:"short incident category such as tool, package, script, configuration, permission, or behavior"`
	ProblemKey string `json:"problem_key" jsonschema:"stable semantic key for the underlying problem"`
	Summary    string `json:"summary" jsonschema:"brief sanitized incident summary"`
	Expected   string `json:"expected" jsonschema:"what was expected to work or exist"`
	Actual     string `json:"actual" jsonschema:"what actually happened"`
	Workaround string `json:"workaround,omitempty" jsonschema:"optional workaround"`
	Evidence   string `json:"evidence,omitempty" jsonschema:"optional short sanitized evidence snippet"`
	RawSignal  string `json:"raw_signal_id,omitempty" jsonschema:"optional Paperclip raw signal ID to promote"`
}

type RawSignal struct {
	ID          string      `json:"id"`
	Fingerprint string      `json:"fingerprint"`
	Workspace   string      `json:"workspace"`
	ToolName    string      `json:"tool_name"`
	Summary     string      `json:"summary"`
	Snippet     string      `json:"snippet"`
	Occurrences int         `json:"occurrences"`
	ObservedAt  []time.Time `json:"observed_at"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	PromotedTo  string      `json:"promoted_to,omitempty"`
}

type SignalGroup struct {
	Workspace   string    `json:"workspace"`
	ToolName    string    `json:"tool_name"`
	Fingerprint string    `json:"fingerprint"`
	Summary     string    `json:"summary"`
	Occurrences int       `json:"occurrences"`
	LastSeen    time.Time `json:"last_seen"`
	SignalID    string    `json:"signal_id"`
}

type TodayResult struct {
	Date             string        `json:"date"`
	IncidentEvents   []Incident    `json:"incident_events"`
	UntriagedSignals []SignalGroup `json:"untriaged_signals"`
	IncidentCount    int           `json:"incident_count"`
	RawSignalCount   int           `json:"raw_signal_count"`
}
