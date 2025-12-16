package models

import (
	"time"
)

// Alert represents a security alert
type Alert struct {
	ID             string       `json:"id"`
	AlertID        string       `json:"alert_id"`
	Timestamp      time.Time    `json:"timestamp"`
	Severity       Severity     `json:"severity"`
	Status         AlertStatus  `json:"status"`
	Source         string       `json:"source"`
	Destination    string       `json:"destination"`
	ThreatType     string       `json:"threat_type"`
	RiskScore      float64      `json:"risk_score"`
	Description    string       `json:"description"`
	MitreTechnique string       `json:"mitre_technique,omitempty"`
	MitreTactic    string       `json:"mitre_tactic,omitempty"`
	FlowID         string       `json:"flow_id,omitempty"`
	PolicyID       string       `json:"policy_id,omitempty"`
	Evidence       []Evidence   `json:"evidence,omitempty"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
	AcknowledgedBy string       `json:"acknowledged_by,omitempty"`
	ResolvedBy     string       `json:"resolved_by,omitempty"`
	Comments       []Comment    `json:"comments,omitempty"`
	Metadata       map[string]interface{} `json:"metadata,omitempty"`
}

// Severity represents alert severity levels
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// AlertStatus represents the lifecycle status of an alert
type AlertStatus string

const (
	StatusNew           AlertStatus = "NEW"
	StatusAcknowledged  AlertStatus = "ACKNOWLEDGED"
	StatusInvestigating AlertStatus = "INVESTIGATING"
	StatusResolved      AlertStatus = "RESOLVED"
	StatusFalsePositive AlertStatus = "FALSE_POSITIVE"
	StatusEscalated     AlertStatus = "ESCALATED"
)

// Evidence represents supporting evidence for an alert
type Evidence struct {
	Type        string    `json:"type"`
	Value       string    `json:"value"`
	Description string    `json:"description"`
	Timestamp   time.Time `json:"timestamp"`
}

// Comment represents a comment on an alert
type Comment struct {
	ID        string    `json:"id"`
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	Timestamp time.Time `json:"timestamp"`
}

// GraphAlert represents an alert from graph analysis
type GraphAlert struct {
	Alert
	Pattern         string         `json:"pattern"`
	NodeCount       int            `json:"node_count"`
	EdgeCount       int            `json:"edge_count"`
	AttackChain     []AttackStep   `json:"attack_chain,omitempty"`
	AffectedEntities []GraphEntity `json:"affected_entities"`
}

// AttackStep represents a step in an attack chain
type AttackStep struct {
	Step        int       `json:"step"`
	Description string    `json:"description"`
	EntityFrom  string    `json:"entity_from"`
	EntityTo    string    `json:"entity_to"`
	Action      string    `json:"action"`
	Timestamp   time.Time `json:"timestamp"`
}

// GraphEntity represents an entity in the network graph
type GraphEntity struct {
	ID         string                 `json:"id"`
	Type       string                 `json:"type"` // "User", "Device", "IP", "Process"
	Label      string                 `json:"label"`
	Properties map[string]interface{} `json:"properties"`
	RiskScore  float64               `json:"risk_score"`
	FirstSeen  time.Time             `json:"first_seen"`
	LastSeen   time.Time             `json:"last_seen"`
}

// GraphEdge represents a connection in the network graph
type GraphEdge struct {
	ID         string                 `json:"id"`
	Source     string                 `json:"source"`
	Target     string                 `json:"target"`
	Type       string                 `json:"type"` // "network_connection", "authentication", "file_access"
	Properties map[string]interface{} `json:"properties"`
	Timestamp  time.Time             `json:"timestamp"`
	ByteCount  int                   `json:"byte_count,omitempty"`
	Protocol   string                `json:"protocol,omitempty"`
}

// MitreMapping represents a MITRE ATT&CK mapping
type MitreMapping struct {
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name"`
	TacticID      string   `json:"tactic_id"`
	TacticName    string   `json:"tactic_name"`
	Description   string   `json:"description"`
	Severity      string   `json:"severity"`
	Indicators    []string `json:"indicators"`
	Detections    []string `json:"detections"`
	Frequency     int      `json:"frequency"`
}
