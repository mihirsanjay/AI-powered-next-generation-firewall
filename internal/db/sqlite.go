package db

import (
	"database/sql"
	"fmt"
	"time"
	
	_ "github.com/mattn/go-sqlite3"
	"github.com/aegisforge/ngfw/internal/models"
)

// SQLiteDB handles all SQLite database operations
type SQLiteDB struct {
	db *sql.DB
}

// NewSQLiteDB creates a new SQLite database connection
func NewSQLiteDB(dbPath string) (*SQLiteDB, error) {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	
	// Set connection pool settings
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(5 * time.Minute)
	
	sqliteDB := &SQLiteDB{db: db}
	if err := sqliteDB.createTables(); err != nil {
		return nil, fmt.Errorf("failed to create tables: %w", err)
	}
	
	return sqliteDB, nil
}

// createTables creates all necessary tables
func (s *SQLiteDB) createTables() error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS flows (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			flow_id TEXT UNIQUE NOT NULL,
			src_ip TEXT NOT NULL,
			dst_ip TEXT NOT NULL,
			src_port INTEGER,
			dst_port INTEGER,
			protocol TEXT,
			start_time TIMESTAMP,
			duration_ms INTEGER,
			packet_count INTEGER,
			byte_count INTEGER,
			threat_class TEXT,
			confidence REAL,
			risk_score REAL,
			user_id TEXT,
			device_id TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flows(start_time)`,
		`CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip)`,
		`CREATE INDEX IF NOT EXISTS idx_flows_dst_ip ON flows(dst_ip)`,
		`CREATE INDEX IF NOT EXISTS idx_flows_threat_class ON flows(threat_class)`,
		`CREATE INDEX IF NOT EXISTS idx_flows_risk_score ON flows(risk_score)`,
		
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			alert_id TEXT UNIQUE NOT NULL,
			timestamp TIMESTAMP NOT NULL,
			severity TEXT NOT NULL,
			status TEXT NOT NULL,
			source TEXT,
			destination TEXT,
			threat_type TEXT,
			risk_score REAL,
			description TEXT,
			mitre_technique TEXT,
			mitre_tactic TEXT,
			flow_id TEXT,
			policy_id TEXT,
			evidence TEXT,
			acknowledged_by TEXT,
			resolved_by TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_risk_score ON alerts(risk_score)`,
		
		`CREATE TABLE IF NOT EXISTS policies (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			policy_id TEXT UNIQUE NOT NULL,
			name TEXT NOT NULL,
			priority INTEGER,
			enabled BOOLEAN DEFAULT 1,
			conditions TEXT,
			actions TEXT,
			description TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_policies_priority ON policies(priority)`,
		`CREATE INDEX IF NOT EXISTS idx_policies_enabled ON policies(enabled)`,
		
		`CREATE TABLE IF NOT EXISTS policy_decisions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			decision_id TEXT UNIQUE NOT NULL,
			flow_id TEXT NOT NULL,
			policy_id TEXT NOT NULL,
			policy_name TEXT,
			decision TEXT NOT NULL,
			risk_score REAL,
			reason TEXT,
			timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_policy_decisions_flow_id ON policy_decisions(flow_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_decisions_timestamp ON policy_decisions(timestamp)`,
		
		`CREATE TABLE IF NOT EXISTS mitre_mappings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			technique_id TEXT NOT NULL,
			technique_name TEXT NOT NULL,
			tactic_id TEXT,
			tactic_name TEXT,
			description TEXT,
			severity TEXT,
			frequency INTEGER DEFAULT 0,
			last_seen TIMESTAMP,
			UNIQUE(technique_id)
		)`,
		
		`CREATE TABLE IF NOT EXISTS risk_scores (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			entity_id TEXT NOT NULL,
			entity_type TEXT NOT NULL,
			score REAL NOT NULL,
			ml_score REAL,
			anomaly_score REAL,
			identity_risk REAL,
			device_posture REAL,
			failed_logins INTEGER DEFAULT 0,
			geo_anomaly BOOLEAN DEFAULT 0,
			days_since_patch INTEGER,
			antivirus_status TEXT,
			last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(entity_id, entity_type)
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_risk_scores_entity ON risk_scores(entity_id)`,
		`CREATE INDEX IF NOT EXISTS idx_risk_scores_score ON risk_scores(score DESC)`,
		
		`CREATE TABLE IF NOT EXISTS metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			metric_name TEXT NOT NULL,
			value REAL NOT NULL,
			metadata TEXT
		)`,
		
		`CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON metrics(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_metrics_name ON metrics(metric_name)`,
		
		// FTS5 table for full-text search on alerts
		`CREATE VIRTUAL TABLE IF NOT EXISTS alerts_fts USING fts5(
			alert_id,
			description,
			threat_type,
			source,
			destination,
			content=alerts,
			content_rowid=id
		)`,
		
		// Trigger to keep FTS table in sync
		`CREATE TRIGGER IF NOT EXISTS alerts_ai AFTER INSERT ON alerts BEGIN
			INSERT INTO alerts_fts(alert_id, description, threat_type, source, destination) 
			VALUES(new.alert_id, new.description, new.threat_type, new.source, new.destination);
		END`,
	}
	
	for _, query := range queries {
		if _, err := s.db.Exec(query); err != nil {
			return fmt.Errorf("failed to execute query: %w", err)
		}
	}
	
	// Insert default MITRE mappings
	if err := s.insertDefaultMitreMappings(); err != nil {
		return fmt.Errorf("failed to insert MITRE mappings: %w", err)
	}
	
	return nil
}

// insertDefaultMitreMappings inserts default MITRE ATT&CK mappings
func (s *SQLiteDB) insertDefaultMitreMappings() error {
	mappings := []struct {
		techniqueID   string
		techniqueName string
		tacticID      string
		tacticName    string
		severity      string
	}{
		{"T1071", "Application Layer Protocol", "TA0011", "Command and Control", "HIGH"},
		{"T1041", "Exfiltration Over C2 Channel", "TA0010", "Exfiltration", "HIGH"},
		{"T1048", "Exfiltration Over Alternative Protocol", "TA0010", "Exfiltration", "HIGH"},
		{"T1570", "Lateral Tool Transfer", "TA0008", "Lateral Movement", "MEDIUM"},
		{"T1021", "Remote Services", "TA0008", "Lateral Movement", "MEDIUM"},
		{"T1078", "Valid Accounts", "TA0001", "Initial Access", "HIGH"},
		{"T1190", "Exploit Public-Facing Application", "TA0001", "Initial Access", "CRITICAL"},
		{"T1210", "Exploitation of Remote Services", "TA0008", "Lateral Movement", "HIGH"},
		{"T1090", "Proxy", "TA0011", "Command and Control", "MEDIUM"},
		{"T1572", "Protocol Tunneling", "TA0011", "Command and Control", "HIGH"},
	}
	
	stmt, err := s.db.Prepare(`
		INSERT OR IGNORE INTO mitre_mappings 
		(technique_id, technique_name, tactic_id, tactic_name, severity) 
		VALUES (?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	
	for _, m := range mappings {
		if _, err := stmt.Exec(m.techniqueID, m.techniqueName, m.tacticID, m.tacticName, m.severity); err != nil {
			return err
		}
	}
	
	return nil
}

// InsertFlow inserts a new flow record
func (s *SQLiteDB) InsertFlow(flow *models.Flow) error {
	query := `
		INSERT INTO flows (
			flow_id, src_ip, dst_ip, src_port, dst_port, protocol,
			start_time, duration_ms, packet_count, byte_count,
			threat_class, confidence, risk_score, user_id, device_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	
	_, err := s.db.Exec(query,
		flow.FlowID, flow.SrcIP, flow.DstIP, flow.SrcPort, flow.DstPort, flow.Protocol,
		flow.Timestamp, flow.Duration, flow.PacketCount, flow.ByteCount,
		flow.ThreatClass, flow.Confidence, flow.RiskScore, flow.UserID, flow.DeviceID,
	)
	
	return err
}

// InsertAlert inserts a new alert
func (s *SQLiteDB) InsertAlert(alert *models.Alert) error {
	query := `
		INSERT INTO alerts (
			alert_id, timestamp, severity, status, source, destination,
			threat_type, risk_score, description, mitre_technique, mitre_tactic,
			flow_id, policy_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	
	_, err := s.db.Exec(query,
		alert.AlertID, alert.Timestamp, alert.Severity, alert.Status,
		alert.Source, alert.Destination, alert.ThreatType, alert.RiskScore,
		alert.Description, alert.MitreTechnique, alert.MitreTactic,
		alert.FlowID, alert.PolicyID,
	)
	
	return err
}

// GetAlerts retrieves alerts with optional filters
func (s *SQLiteDB) GetAlerts(severity, status string, limit, offset int) ([]models.Alert, error) {
	query := `
		SELECT alert_id, timestamp, severity, status, source, destination,
		       threat_type, risk_score, description, mitre_technique, mitre_tactic,
		       flow_id, policy_id, created_at, updated_at
		FROM alerts
		WHERE 1=1
	`
	
	args := []interface{}{}
	
	if severity != "" {
		query += " AND severity = ?"
		args = append(args, severity)
	}
	
	if status != "" {
		query += " AND status = ?"
		args = append(args, status)
	}
	
	query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)
	
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var alerts []models.Alert
	for rows.Next() {
		var alert models.Alert
		var mitreT, mitreTA, flowID, policyID sql.NullString
		
		err := rows.Scan(
			&alert.AlertID, &alert.Timestamp, &alert.Severity, &alert.Status,
			&alert.Source, &alert.Destination, &alert.ThreatType, &alert.RiskScore,
			&alert.Description, &mitreT, &mitreTA, &flowID, &policyID,
			&alert.CreatedAt, &alert.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		
		if mitreT.Valid {
			alert.MitreTechnique = mitreT.String
		}
		if mitreTA.Valid {
			alert.MitreTactic = mitreTA.String
		}
		if flowID.Valid {
			alert.FlowID = flowID.String
		}
		if policyID.Valid {
			alert.PolicyID = policyID.String
		}
		
		alerts = append(alerts, alert)
	}
	
	return alerts, nil
}

// UpdateAlertStatus updates the status of an alert
func (s *SQLiteDB) UpdateAlertStatus(alertID string, status models.AlertStatus, userID string) error {
	query := `UPDATE alerts SET status = ?, updated_at = CURRENT_TIMESTAMP`
	args := []interface{}{status}
	
	if status == models.StatusAcknowledged {
		query += ", acknowledged_by = ?"
		args = append(args, userID)
	} else if status == models.StatusResolved || status == models.StatusFalsePositive {
		query += ", resolved_by = ?"
		args = append(args, userID)
	}
	
	query += " WHERE alert_id = ?"
	args = append(args, alertID)
	
	_, err := s.db.Exec(query, args...)
	return err
}

// InsertPolicy inserts a new policy
func (s *SQLiteDB) InsertPolicy(policy *models.Policy) error {
	// Note: In production, you'd serialize conditions and actions to JSON
	query := `
		INSERT INTO policies (
			policy_id, name, priority, enabled, conditions, actions, description
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`
	
	_, err := s.db.Exec(query,
		policy.PolicyID, policy.Name, policy.Priority, policy.Enabled,
		"", "", policy.Description,
	)
	
	return err
}

// GetPolicies retrieves all policies
func (s *SQLiteDB) GetPolicies() ([]models.Policy, error) {
	query := `
		SELECT policy_id, name, priority, enabled, description, created_at, updated_at
		FROM policies
		ORDER BY priority ASC
	`
	
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var policies []models.Policy
	for rows.Next() {
		var policy models.Policy
		err := rows.Scan(
			&policy.PolicyID, &policy.Name, &policy.Priority,
			&policy.Enabled, &policy.Description,
			&policy.CreatedAt, &policy.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		policies = append(policies, policy)
	}
	
	return policies, nil
}

// InsertPolicyDecision records a policy decision
func (s *SQLiteDB) InsertPolicyDecision(decision *models.PolicyDecision) error {
	query := `
		INSERT INTO policy_decisions (
			decision_id, flow_id, policy_id, policy_name, decision, risk_score, reason
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`
	
	_, err := s.db.Exec(query,
		decision.ID, decision.FlowID, decision.PolicyID, decision.PolicyName,
		decision.Decision, decision.RiskScore, decision.Reason,
	)
	
	return err
}

// UpsertRiskScore updates or inserts a risk score for an entity
func (s *SQLiteDB) UpsertRiskScore(risk *models.RiskScore) error {
	query := `
		INSERT INTO risk_scores (
			entity_id, entity_type, score, ml_score, anomaly_score, 
			identity_risk, device_posture, failed_logins, geo_anomaly,
			days_since_patch, antivirus_status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(entity_id, entity_type) DO UPDATE SET
			score = excluded.score,
			ml_score = excluded.ml_score,
			anomaly_score = excluded.anomaly_score,
			identity_risk = excluded.identity_risk,
			device_posture = excluded.device_posture,
			failed_logins = excluded.failed_logins,
			geo_anomaly = excluded.geo_anomaly,
			days_since_patch = excluded.days_since_patch,
			antivirus_status = excluded.antivirus_status,
			last_updated = CURRENT_TIMESTAMP
	`
	
	_, err := s.db.Exec(query,
		risk.EntityID, risk.EntityType, risk.Score,
		risk.MLScore, risk.AnomalyScore, risk.IdentityRisk,
		risk.DevicePosture, risk.FailedLogins, risk.GeoAnomaly,
		risk.DaysSincePatch, risk.AntivirusStatus,
	)
	
	return err
}

// GetHighRiskEntities retrieves entities with high risk scores
func (s *SQLiteDB) GetHighRiskEntities(entityType string, limit int) ([]models.RiskScore, error) {
	query := `
		SELECT entity_id, entity_type, score, ml_score, anomaly_score,
		       identity_risk, device_posture, failed_logins, geo_anomaly,
		       days_since_patch, antivirus_status, last_updated
		FROM risk_scores
		WHERE 1=1
	`
	
	args := []interface{}{}
	
	if entityType != "" {
		query += " AND entity_type = ?"
		args = append(args, entityType)
	}
	
	query += " ORDER BY score DESC LIMIT ?"
	args = append(args, limit)
	
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var risks []models.RiskScore
	for rows.Next() {
		var risk models.RiskScore
		var daysPatch sql.NullInt64
		var antivirusStatus sql.NullString
		
		err := rows.Scan(
			&risk.EntityID, &risk.EntityType, &risk.Score,
			&risk.MLScore, &risk.AnomalyScore, &risk.IdentityRisk,
			&risk.DevicePosture, &risk.FailedLogins, &risk.GeoAnomaly,
			&daysPatch, &antivirusStatus, &risk.LastUpdated,
		)
		if err != nil {
			return nil, err
		}
		
		if daysPatch.Valid {
			risk.DaysSincePatch = int(daysPatch.Int64)
		}
		if antivirusStatus.Valid {
			risk.AntivirusStatus = antivirusStatus.String
		}
		
		risks = append(risks, risk)
	}
	
	return risks, nil
}

// InsertMetric records a metric value
func (s *SQLiteDB) InsertMetric(name string, value float64) error {
	query := `INSERT INTO metrics (metric_name, value) VALUES (?, ?)`
	_, err := s.db.Exec(query, name, value)
	return err
}

// GetMetrics retrieves metrics within a time range
func (s *SQLiteDB) GetMetrics(name string, start, end time.Time) ([]struct {
	Timestamp time.Time
	Value     float64
}, error) {
	query := `
		SELECT timestamp, value
		FROM metrics
		WHERE metric_name = ? AND timestamp BETWEEN ? AND ?
		ORDER BY timestamp ASC
	`
	
	rows, err := s.db.Query(query, name, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var metrics []struct {
		Timestamp time.Time
		Value     float64
	}
	
	for rows.Next() {
		var m struct {
			Timestamp time.Time
			Value     float64
		}
		if err := rows.Scan(&m.Timestamp, &m.Value); err != nil {
			return nil, err
		}
		metrics = append(metrics, m)
	}
	
	return metrics, nil
}

// Close closes the database connection
func (s *SQLiteDB) Close() error {
	return s.db.Close()
}
