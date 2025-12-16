package models

import (
	"time"
)

// Policy represents a security policy
type Policy struct {
	ID          string         `json:"id" yaml:"id"`
	PolicyID    string         `json:"policy_id" yaml:"policy_id"`
	Name        string         `json:"name" yaml:"name"`
	Priority    int            `json:"priority" yaml:"priority"`
	Enabled     bool           `json:"enabled" yaml:"enabled"`
	Conditions  []Condition    `json:"conditions" yaml:"conditions"`
	Actions     []Action       `json:"actions" yaml:"actions"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	Description string         `json:"description,omitempty" yaml:"description"`
}

// Condition represents a policy condition
type Condition struct {
	Field    string      `json:"field" yaml:"field"`
	Operator string      `json:"operator" yaml:"operator"`
	Value    interface{} `json:"value" yaml:"value"`
}

// Action represents a policy action
type Action struct {
	Type   ActionType         `json:"type" yaml:"type"`
	Params map[string]string  `json:"params,omitempty" yaml:"params"`
}

// ActionType represents the type of policy action
type ActionType string

const (
	ActionAllow        ActionType = "ALLOW"
	ActionDeny         ActionType = "DENY"
	ActionRateLimit    ActionType = "RATE_LIMIT"
	ActionQuarantine   ActionType = "QUARANTINE"
	ActionNotifySOC    ActionType = "NOTIFY_SOC"
	ActionRequireMFA   ActionType = "REQUIRE_MFA"
	ActionLog          ActionType = "LOG"
)

// PolicyDecision represents the result of policy evaluation
type PolicyDecision struct {
	ID           string      `json:"id"`
	FlowID       string      `json:"flow_id"`
	PolicyID     string      `json:"policy_id"`
	PolicyName   string      `json:"policy_name"`
	Decision     ActionType  `json:"decision"`
	Actions      []Action    `json:"actions"`
	RiskScore    float64     `json:"risk_score"`
	Reason       string      `json:"reason"`
	Timestamp    time.Time   `json:"timestamp"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// RiskScore represents the risk assessment of an entity
type RiskScore struct {
	EntityID        string    `json:"entity_id"`
	EntityType      string    `json:"entity_type"` // "user", "device", "ip"
	Score           float64   `json:"score"`
	MLScore         float64   `json:"ml_score"`
	AnomalyScore    float64   `json:"anomaly_score"`
	IdentityRisk    float64   `json:"identity_risk"`
	DevicePosture   float64   `json:"device_posture"`
	LastUpdated     time.Time `json:"last_updated"`
	FailedLogins    int       `json:"failed_logins"`
	GeoAnomaly      bool      `json:"geo_anomaly"`
	DaysSincePatch  int       `json:"days_since_patch"`
	AntivirusStatus string    `json:"antivirus_status"`
}
