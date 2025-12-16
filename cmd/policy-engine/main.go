package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
	
	"github.com/aegisforge/ngfw/internal/db"
	"github.com/aegisforge/ngfw/internal/messaging"
	"github.com/aegisforge/ngfw/internal/models"
	"github.com/aegisforge/ngfw/internal/utils"
)

type PolicyEngine struct {
	nats      *messaging.NATSClient
	redis     *db.RedisCache
	sqlite    *db.SQLiteDB
	logger    *logrus.Logger
	config    *utils.Config
	policies  []models.Policy
	policyMux sync.RWMutex
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func NewPolicyEngine(config *utils.Config) (*PolicyEngine, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&logrus.JSONFormatter{})
	
	// Initialize NATS
	natsClient, err := messaging.NewNATSClient(config.NATSUrl, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to NATS: %w", err)
	}
	
	// Initialize Redis
	redisCache, err := db.NewRedisCache(config.RedisURL, config.RedisPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}
	
	// Initialize SQLite
	sqliteDB, err := db.NewSQLiteDB(config.SQLitePath)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SQLite: %w", err)
	}
	
	engine := &PolicyEngine{
		nats:   natsClient,
		redis:  redisCache,
		sqlite: sqliteDB,
		logger: logger,
		config: config,
		stopCh: make(chan struct{}),
	}
	
	// Load policies
	if err := engine.loadPolicies(); err != nil {
		logger.Warnf("Failed to load policies: %v", err)
		// Initialize with default policies
		engine.initializeDefaultPolicies()
	}
	
	return engine, nil
}

func (pe *PolicyEngine) Start() error {
	pe.logger.Info("Starting policy engine")
	
	// Subscribe to enriched flows
	sub, err := pe.nats.Subscribe(messaging.SubjectFlowsEnriched, pe.evaluateFlow)
	if err != nil {
		return fmt.Errorf("failed to subscribe to enriched flows: %w", err)
	}
	defer sub.Unsubscribe()
	
	// Start policy reload goroutine
	pe.wg.Add(1)
	go pe.policyReloader()
	
	// Wait for shutdown
	<-pe.stopCh
	pe.wg.Wait()
	
	return nil
}

func (pe *PolicyEngine) evaluateFlow(data []byte) error {
	var flow models.Flow
	if err := json.Unmarshal(data, &flow); err != nil {
		pe.logger.Errorf("Failed to unmarshal flow: %v", err)
		return err
	}
	
	// Check cache for recent decision
	cachedDecision, err := pe.redis.GetPolicyDecision(flow.FlowID)
	if err == nil && cachedDecision != nil {
		pe.logger.Debugf("Using cached decision for flow %s", flow.FlowID)
		return nil
	}
	
	// Call ML inference
	mlScore, threatClass := pe.getMLInference(&flow)
	
	// Calculate comprehensive risk score
	riskScore := pe.calculateRiskScore(&flow, mlScore)
	
	// Evaluate against policies
	decision := pe.evaluatePolicies(&flow, riskScore, threatClass)
	
	// Store decision
	if err := pe.storeDecision(&flow, decision); err != nil {
		pe.logger.Errorf("Failed to store decision: %v", err)
	}
	
	// Cache decision
	if err := pe.redis.SetPolicyDecision(flow.FlowID, decision, pe.config.CacheTTL); err != nil {
		pe.logger.Errorf("Failed to cache decision: %v", err)
	}
	
	// Publish decision
	if err := pe.nats.Publish(messaging.SubjectPolicyDecisions, decision); err != nil {
		pe.logger.Errorf("Failed to publish decision: %v", err)
	}
	
	// Generate alerts if needed
	if decision.Decision == models.ActionDeny || decision.Decision == models.ActionQuarantine {
		pe.generateAlert(&flow, decision)
	}
	
	return nil
}

func (pe *PolicyEngine) getMLInference(flow *models.Flow) (float64, string) {
	// Call ML inference API
	reqBody := map[string]interface{}{
		"features":   flow.Features,
		"request_id": flow.FlowID,
	}
	
	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		pe.logger.Errorf("Failed to marshal ML request: %v", err)
		return 0.5, "unknown"
	}
	
	// Make HTTP request to ML service
	url := fmt.Sprintf("%s/predict", pe.config.MLInferenceURL)
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		pe.logger.Errorf("Failed to call ML service: %v", err)
		return 0.5, "unknown"
	}
	defer resp.Body.Close()
	
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		pe.logger.Errorf("Failed to read ML response: %v", err)
		return 0.5, "unknown"
	}
	
	var result models.MLPrediction
	if err := json.Unmarshal(body, &result); err != nil {
		pe.logger.Errorf("Failed to unmarshal ML response: %v", err)
		return 0.5, "unknown"
	}
	
	// Get confidence score for malicious classes
	maliciousScore := 0.0
	for class, prob := range result.Probabilities {
		if class == "c2_traffic" || class == "data_exfil" || class == "malware" {
			maliciousScore += prob
		}
	}
	
	return maliciousScore, result.PredictedClass
}

func (pe *PolicyEngine) calculateRiskScore(flow *models.Flow, mlScore float64) float64 {
	// Weighted risk calculation
	weights := map[string]float64{
		"ml":       0.4,
		"anomaly":  0.3,
		"identity": 0.2,
		"device":   0.1,
	}
	
	// ML risk
	risk := mlScore * weights["ml"]
	
	// Anomaly score (based on flow characteristics)
	anomalyScore := pe.calculateAnomalyScore(flow)
	risk += anomalyScore * weights["anomaly"]
	
	// Identity risk
	identityRisk := pe.calculateIdentityRisk(flow)
	risk += identityRisk * weights["identity"]
	
	// Device posture risk
	deviceRisk := pe.calculateDeviceRisk(flow)
	risk += deviceRisk * weights["device"]
	
	// Normalize to 0-100
	return risk * 100
}

func (pe *PolicyEngine) calculateAnomalyScore(flow *models.Flow) float64 {
	score := 0.0
	
	// Check for unusual patterns
	if flow.Duration > 60000 { // Connection longer than 1 minute
		score += 0.2
	}
	
	// Large data transfer to external IP
	if flow.ByteCount > 1000000 && flow.DstGeo != nil && flow.DstGeo.Country != "Internal" {
		score += 0.3
	}
	
	// Unusual port
	if flow.DstPort > 10000 && flow.DstPort != 443 && flow.DstPort != 8443 {
		score += 0.2
	}
	
	// High-risk destination
	if flow.DstGeo != nil && flow.DstGeo.RiskLevel == "HIGH" {
		score += 0.3
	}
	
	if score > 1.0 {
		score = 1.0
	}
	
	return score
}

func (pe *PolicyEngine) calculateIdentityRisk(flow *models.Flow) float64 {
	risk := 0.0
	
	// No MFA
	if !flow.MFAEnabled {
		risk += 0.4
	}
	
	// No user context
	if flow.UserID == "" {
		risk += 0.3
	}
	
	// Check for failed logins (simulated)
	failedLogins := utils.RandomInt(5)
	risk += float64(failedLogins) * 0.1
	
	// Geo anomaly
	if flow.SrcGeo != nil && flow.DstGeo != nil {
		if flow.DstGeo.RiskLevel == "HIGH" {
			risk += 0.3
		}
	}
	
	if risk > 1.0 {
		risk = 1.0
	}
	
	return risk
}

func (pe *PolicyEngine) calculateDeviceRisk(flow *models.Flow) float64 {
	risk := 0.0
	
	// No device context
	if flow.DeviceID == "" {
		risk += 0.5
	}
	
	// Simulate patch status
	daysSincePatch := utils.RandomInt(60)
	if daysSincePatch > 30 {
		risk += 0.3
	} else if daysSincePatch > 14 {
		risk += 0.1
	}
	
	// Simulate antivirus status
	if utils.RandomFloat(0, 1) < 0.1 { // 10% chance of no antivirus
		risk += 0.4
	}
	
	if risk > 1.0 {
		risk = 1.0
	}
	
	return risk
}

func (pe *PolicyEngine) evaluatePolicies(flow *models.Flow, riskScore float64, threatClass string) *models.PolicyDecision {
	pe.policyMux.RLock()
	defer pe.policyMux.RUnlock()
	
	decision := &models.PolicyDecision{
		ID:        utils.GenerateID("decision"),
		FlowID:    flow.FlowID,
		RiskScore: riskScore,
		Timestamp: time.Now(),
		Decision:  models.ActionAllow, // Default allow
	}
	
	// Evaluate each policy in priority order
	for _, policy := range pe.policies {
		if !policy.Enabled {
			continue
		}
		
		if pe.matchesConditions(flow, riskScore, threatClass, policy.Conditions) {
			decision.PolicyID = policy.PolicyID
			decision.PolicyName = policy.Name
			decision.Actions = policy.Actions
			
			// Get primary action
			if len(policy.Actions) > 0 {
				decision.Decision = policy.Actions[0].Type
			}
			
			decision.Reason = fmt.Sprintf("Matched policy: %s (risk_score=%.2f, threat=%s)",
				policy.Name, riskScore, threatClass)
			
			pe.logger.Infof("Flow %s matched policy %s, decision: %s",
				flow.FlowID, policy.Name, decision.Decision)
			
			break // First matching policy wins
		}
	}
	
	return decision
}

func (pe *PolicyEngine) matchesConditions(flow *models.Flow, riskScore float64, threatClass string, conditions []models.Condition) bool {
	for _, condition := range conditions {
		if !pe.evaluateCondition(flow, riskScore, threatClass, condition) {
			return false // All conditions must match
		}
	}
	return true
}

func (pe *PolicyEngine) evaluateCondition(flow *models.Flow, riskScore float64, threatClass string, condition models.Condition) bool {
	switch condition.Field {
	case "risk_score":
		value := condition.Value.(float64)
		switch condition.Operator {
		case ">=":
			return riskScore >= value
		case ">":
			return riskScore > value
		case "<=":
			return riskScore <= value
		case "<":
			return riskScore < value
		case "==":
			return riskScore == value
		}
		
	case "threat_class":
		value := condition.Value.(string)
		switch condition.Operator {
		case "==":
			return threatClass == value
		case "!=":
			return threatClass != value
		case "in":
			// Check if threat class is in a list
			if list, ok := condition.Value.([]string); ok {
				for _, v := range list {
					if threatClass == v {
						return true
					}
				}
			}
		}
		
	case "destination.is_external":
		isExternal := flow.DstGeo != nil && flow.DstGeo.Country != "Internal"
		value := condition.Value.(bool)
		return isExternal == value
		
	case "user.mfa_enabled":
		value := condition.Value.(bool)
		return flow.MFAEnabled == value
		
	case "dst_port":
		value := condition.Value.(int)
		switch condition.Operator {
		case "==":
			return flow.DstPort == value
		case "!=":
			return flow.DstPort != value
		case ">":
			return flow.DstPort > value
		case "<":
			return flow.DstPort < value
		}
	}
	
	return false
}

func (pe *PolicyEngine) generateAlert(flow *models.Flow, decision *models.PolicyDecision) {
	alert := models.Alert{
		ID:          utils.GenerateID("alert"),
		AlertID:     uuid.New().String(),
		Timestamp:   time.Now(),
		Severity:    pe.getSeverityFromScore(decision.RiskScore),
		Status:      models.StatusNew,
		Source:      flow.SrcIP,
		Destination: flow.DstIP,
		ThreatType:  flow.ThreatClass,
		RiskScore:   decision.RiskScore,
		Description: fmt.Sprintf("Policy violation: %s", decision.Reason),
		FlowID:      flow.FlowID,
		PolicyID:    decision.PolicyID,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	
	// Add MITRE mapping
	alert.MitreTechnique, alert.MitreTactic = pe.getMitreMapping(flow.ThreatClass)
	
	// Store alert
	if err := pe.sqlite.InsertAlert(&alert); err != nil {
		pe.logger.Errorf("Failed to store alert: %v", err)
	}
	
	// Publish alert
	if err := pe.nats.Publish(messaging.SubjectAlerts, alert); err != nil {
		pe.logger.Errorf("Failed to publish alert: %v", err)
	}
	
	// Publish to Redis for real-time updates
	if err := pe.redis.PublishAlert(alert); err != nil {
		pe.logger.Errorf("Failed to publish alert to Redis: %v", err)
	}
}

func (pe *PolicyEngine) getSeverityFromScore(score float64) models.Severity {
	switch {
	case score >= 80:
		return models.SeverityCritical
	case score >= 60:
		return models.SeverityHigh
	case score >= 40:
		return models.SeverityMedium
	case score >= 20:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}

func (pe *PolicyEngine) getMitreMapping(threatClass string) (string, string) {
	mappings := map[string]struct {
		technique string
		tactic    string
	}{
		"c2_traffic":   {"T1071", "TA0011"}, // Command and Control
		"data_exfil":   {"T1041", "TA0010"}, // Exfiltration
		"tunnel":       {"T1572", "TA0011"}, // Protocol Tunneling
		"malware":      {"T1204", "TA0002"}, // User Execution
		"lateral_move": {"T1021", "TA0008"}, // Lateral Movement
	}
	
	if mapping, ok := mappings[threatClass]; ok {
		return mapping.technique, mapping.tactic
	}
	
	return "", ""
}

func (pe *PolicyEngine) storeDecision(flow *models.Flow, decision *models.PolicyDecision) error {
	// Store in SQLite
	if err := pe.sqlite.InsertPolicyDecision(decision); err != nil {
		return err
	}
	
	// Update risk score for entity
	riskScore := models.RiskScore{
		EntityID:     flow.SrcIP,
		EntityType:   "ip",
		Score:        decision.RiskScore,
		MLScore:      flow.Confidence * 100,
		LastUpdated:  time.Now(),
	}
	
	return pe.sqlite.UpsertRiskScore(&riskScore)
}

func (pe *PolicyEngine) loadPolicies() error {
	// Try to load from database first
	policies, err := pe.sqlite.GetPolicies()
	if err == nil && len(policies) > 0 {
		pe.policyMux.Lock()
		pe.policies = policies
		pe.policyMux.Unlock()
		pe.logger.Infof("Loaded %d policies from database", len(policies))
		return nil
	}
	
	// Load from YAML file if database is empty
	policyFile := os.Getenv("POLICY_FILE")
	if policyFile == "" {
		policyFile = "./configs/policies.yaml"
	}
	
	data, err := ioutil.ReadFile(policyFile)
	if err != nil {
		return err
	}
	
	var policies []models.Policy
	if err := yaml.Unmarshal(data, &policies); err != nil {
		return err
	}
	
	pe.policyMux.Lock()
	pe.policies = policies
	pe.policyMux.Unlock()
	
	// Store in database
	for _, policy := range policies {
		pe.sqlite.InsertPolicy(&policy)
	}
	
	pe.logger.Infof("Loaded %d policies from file", len(policies))
	return nil
}

func (pe *PolicyEngine) initializeDefaultPolicies() {
	pe.policies = []models.Policy{
		{
			PolicyID: "default-001",
			Name:     "Block High Risk External Connections",
			Priority: 100,
			Enabled:  true,
			Conditions: []models.Condition{
				{Field: "risk_score", Operator: ">=", Value: 70.0},
				{Field: "destination.is_external", Operator: "==", Value: true},
				{Field: "user.mfa_enabled", Operator: "==", Value: false},
			},
			Actions: []models.Action{
				{Type: models.ActionDeny},
				{Type: models.ActionNotifySOC, Params: map[string]string{"severity": "high"}},
				{Type: models.ActionLog},
			},
		},
		{
			PolicyID: "default-002",
			Name:     "Quarantine C2 Traffic",
			Priority: 90,
			Enabled:  true,
			Conditions: []models.Condition{
				{Field: "threat_class", Operator: "==", Value: "c2_traffic"},
				{Field: "risk_score", Operator: ">=", Value: 50.0},
			},
			Actions: []models.Action{
				{Type: models.ActionQuarantine},
				{Type: models.ActionNotifySOC, Params: map[string]string{"severity": "critical"}},
			},
		},
		{
			PolicyID: "default-003",
			Name:     "Rate Limit Suspicious Traffic",
			Priority: 80,
			Enabled:  true,
			Conditions: []models.Condition{
				{Field: "risk_score", Operator: ">=", Value: 40.0},
				{Field: "risk_score", Operator: "<", Value: 70.0},
			},
			Actions: []models.Action{
				{Type: models.ActionRateLimit, Params: map[string]string{"limit": "100/min"}},
				{Type: models.ActionLog},
			},
		},
		{
			PolicyID: "default-004",
			Name:     "Allow Benign Traffic",
			Priority: 10,
			Enabled:  true,
			Conditions: []models.Condition{
				{Field: "risk_score", Operator: "<", Value: 20.0},
			},
			Actions: []models.Action{
				{Type: models.ActionAllow},
			},
		},
	}
	
	// Store default policies
	for _, policy := range pe.policies {
		policy.CreatedAt = time.Now()
		policy.UpdatedAt = time.Now()
		pe.sqlite.InsertPolicy(&policy)
	}
	
	pe.logger.Info("Initialized default policies")
}

func (pe *PolicyEngine) policyReloader() {
	defer pe.wg.Done()
	
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			if err := pe.loadPolicies(); err != nil {
				pe.logger.Errorf("Failed to reload policies: %v", err)
			}
		case <-pe.stopCh:
			return
		}
	}
}

func (pe *PolicyEngine) Stop() {
	close(pe.stopCh)
	pe.wg.Wait()
	pe.nats.Close()
	pe.redis.Close()
	pe.sqlite.Close()
}

func main() {
	config := utils.LoadConfig()
	
	// Create data directory if it doesn't exist
	dataDir := "./data"
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		logrus.Fatalf("Failed to create data directory: %v", err)
	}
	
	engine, err := NewPolicyEngine(config)
	if err != nil {
		logrus.Fatalf("Failed to create policy engine: %v", err)
	}
	
	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		engine.logger.Info("Received shutdown signal")
		engine.Stop()
		os.Exit(0)
	}()
	
	// Start engine
	if err := engine.Start(); err != nil {
		logrus.Fatalf("Policy engine failed: %v", err)
	}
}
