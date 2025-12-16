package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	
	"github.com/sirupsen/logrus"
	
	"github.com/aegisforge/ngfw/internal/db"
	"github.com/aegisforge/ngfw/internal/messaging"
	"github.com/aegisforge/ngfw/internal/models"
	"github.com/aegisforge/ngfw/internal/utils"
)

type GraphAnalyzer struct {
	neo4j     *db.Neo4jDB
	nats      *messaging.NATSClient
	redis     *db.RedisCache
	logger    *logrus.Logger
	config    *utils.Config
	stopCh    chan struct{}
	wg        sync.WaitGroup
	metrics   *AnalyzerMetrics
}

type AnalyzerMetrics struct {
	mu                    sync.RWMutex
	NodesProcessed        int64
	EdgesCreated          int64
	PatternsDetected      int64
	LateralMovements      int64
	PrivilegeEscalations  int64
	SuspiciousSubgraphs   int64
	LastAnalysisTime      time.Time
}

func NewGraphAnalyzer(config *utils.Config) (*GraphAnalyzer, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&logrus.JSONFormatter{})
	
	// Initialize Neo4j
	neo4jDB, err := db.NewNeo4jDB(config.Neo4jURL, config.Neo4jUsername, config.Neo4jPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Neo4j: %w", err)
	}
	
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
	
	return &GraphAnalyzer{
		neo4j:   neo4jDB,
		nats:    natsClient,
		redis:   redisCache,
		logger:  logger,
		config:  config,
		stopCh:  make(chan struct{}),
		metrics: &AnalyzerMetrics{LastAnalysisTime: time.Now()},
	}, nil
}

func (ga *GraphAnalyzer) Start() error {
	ga.logger.Info("Starting graph analyzer")
	
	// Subscribe to enriched flows
	flowSub, err := ga.nats.Subscribe(messaging.SubjectFlowsEnriched, ga.processFlow)
	if err != nil {
		return fmt.Errorf("failed to subscribe to flows: %w", err)
	}
	defer flowSub.Unsubscribe()
	
	// Start analysis workers
	ga.wg.Add(3)
	go ga.patternDetector()
	go ga.graphCleaner()
	go ga.metricsReporter()
	
	// Wait for shutdown
	<-ga.stopCh
	ga.wg.Wait()
	
	return nil
}

func (ga *GraphAnalyzer) processFlow(data []byte) error {
	var flow models.Flow
	if err := json.Unmarshal(data, &flow); err != nil {
		ga.logger.Errorf("Failed to unmarshal flow: %v", err)
		return err
	}
	
	// Add network connection to graph
	if err := ga.neo4j.AddNetworkConnection(flow.SrcIP, flow.DstIP, &flow); err != nil {
		ga.logger.Errorf("Failed to add network connection: %v", err)
		return err
	}
	
	// Add user activity if available
	if flow.UserID != "" && flow.DeviceID != "" {
		if err := ga.neo4j.AddUserActivity(flow.UserID, flow.DeviceID, flow.SrcIP, flow.Timestamp); err != nil {
			ga.logger.Errorf("Failed to add user activity: %v", err)
		}
	}
	
	// Update metrics
	ga.updateMetrics(1, 1, 0)
	
	// Check for immediate threats
	if flow.RiskScore > 70 {
		ga.analyzeHighRiskConnection(&flow)
	}
	
	return nil
}

func (ga *GraphAnalyzer) analyzeHighRiskConnection(flow *models.Flow) {
	ga.logger.Infof("Analyzing high-risk connection from %s to %s (risk: %.2f)",
		flow.SrcIP, flow.DstIP, flow.RiskScore)
	
	// Check for lateral movement patterns around this connection
	// This is a simplified version - in production would be more sophisticated
	if patterns := ga.checkLateralMovement(flow.SrcIP, 5*time.Minute); len(patterns) > 0 {
		ga.generateGraphAlert("lateral_movement", flow, patterns)
	}
	
	// Check for data exfiltration patterns
	if flow.ThreatClass == "data_exfil" || flow.ByteCount > 10000000 {
		ga.checkDataExfiltration(flow)
	}
}

func (ga *GraphAnalyzer) checkLateralMovement(sourceIP string, timeWindow time.Duration) []map[string]interface{} {
	patterns, err := ga.neo4j.DetectLateralMovement(timeWindow)
	if err != nil {
		ga.logger.Errorf("Failed to detect lateral movement: %v", err)
		return nil
	}
	
	// Filter patterns involving the source IP
	var relevantPatterns []map[string]interface{}
	for _, pattern := range patterns {
		if addresses, ok := pattern["addresses"].([]interface{}); ok {
			for _, addr := range addresses {
				if addr == sourceIP {
					relevantPatterns = append(relevantPatterns, pattern)
					break
				}
			}
		}
	}
	
	if len(relevantPatterns) > 0 {
		ga.updateMetrics(0, 0, int64(len(relevantPatterns)))
		ga.metrics.mu.Lock()
		ga.metrics.LateralMovements += int64(len(relevantPatterns))
		ga.metrics.mu.Unlock()
	}
	
	return relevantPatterns
}

func (ga *GraphAnalyzer) checkDataExfiltration(flow *models.Flow) {
	// Analyze data flow patterns for exfiltration
	alert := models.GraphAlert{
		Alert: models.Alert{
			ID:          utils.GenerateID("graph-alert"),
			AlertID:     utils.GenerateID("alert"),
			Timestamp:   time.Now(),
			Severity:    models.SeverityHigh,
			Status:      models.StatusNew,
			Source:      flow.SrcIP,
			Destination: flow.DstIP,
			ThreatType:  "data_exfiltration",
			RiskScore:   flow.RiskScore,
			Description: fmt.Sprintf("Potential data exfiltration: %d bytes transferred", flow.ByteCount),
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
		},
		Pattern:   "data_exfiltration",
		NodeCount: 2,
		EdgeCount: 1,
	}
	
	// Add evidence
	alert.Evidence = []models.Evidence{
		{
			Type:        "flow_data",
			Value:       fmt.Sprintf("Flow ID: %s", flow.FlowID),
			Description: fmt.Sprintf("Large data transfer: %d bytes", flow.ByteCount),
			Timestamp:   flow.Timestamp,
		},
	}
	
	// Publish alert
	if err := ga.nats.Publish(messaging.SubjectGraphAlerts, alert); err != nil {
		ga.logger.Errorf("Failed to publish graph alert: %v", err)
	}
}

func (ga *GraphAnalyzer) patternDetector() {
	defer ga.wg.Done()
	
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			ga.detectSuspiciousPatterns()
			
		case <-ga.stopCh:
			return
		}
	}
}

func (ga *GraphAnalyzer) detectSuspiciousPatterns() {
	ga.logger.Debug("Running pattern detection")
	startTime := time.Now()
	
	// Detect lateral movement
	lateralPatterns, err := ga.neo4j.DetectLateralMovement(10 * time.Minute)
	if err != nil {
		ga.logger.Errorf("Failed to detect lateral movement: %v", err)
	} else if len(lateralPatterns) > 0 {
		ga.logger.Infof("Detected %d lateral movement patterns", len(lateralPatterns))
		ga.processLateralMovementPatterns(lateralPatterns)
	}
	
	// Detect privilege escalation
	privEscPatterns, err := ga.neo4j.DetectPrivilegeEscalation()
	if err != nil {
		ga.logger.Errorf("Failed to detect privilege escalation: %v", err)
	} else if len(privEscPatterns) > 0 {
		ga.logger.Infof("Detected %d privilege escalation patterns", len(privEscPatterns))
		ga.processPrivilegeEscalationPatterns(privEscPatterns)
	}
	
	// Detect attack paths
	attackPaths, err := ga.neo4j.GetAttackPaths()
	if err != nil {
		ga.logger.Errorf("Failed to get attack paths: %v", err)
	} else if len(attackPaths) > 0 {
		ga.logger.Infof("Found %d potential attack paths", len(attackPaths))
		ga.processAttackPaths(attackPaths)
	}
	
	ga.metrics.mu.Lock()
	ga.metrics.LastAnalysisTime = startTime
	ga.metrics.mu.Unlock()
	
	ga.logger.Debugf("Pattern detection completed in %v", time.Since(startTime))
}

func (ga *GraphAnalyzer) processLateralMovementPatterns(patterns []map[string]interface{}) {
	for _, pattern := range patterns {
		alert := ga.createGraphAlert(
			"lateral_movement",
			"Lateral Movement Detected",
			pattern,
			models.SeverityHigh,
		)
		
		// Add attack chain
		if addresses, ok := pattern["addresses"].([]interface{}); ok {
			attackChain := make([]models.AttackStep, 0, len(addresses)-1)
			for i := 0; i < len(addresses)-1; i++ {
				step := models.AttackStep{
					Step:        i + 1,
					EntityFrom:  fmt.Sprintf("%v", addresses[i]),
					EntityTo:    fmt.Sprintf("%v", addresses[i+1]),
					Action:      "network_connection",
					Description: fmt.Sprintf("Connection from %v to %v", addresses[i], addresses[i+1]),
					Timestamp:   time.Now(),
				}
				attackChain = append(attackChain, step)
			}
			alert.AttackChain = attackChain
			alert.NodeCount = len(addresses)
			alert.EdgeCount = len(addresses) - 1
		}
		
		if err := ga.nats.Publish(messaging.SubjectGraphAlerts, alert); err != nil {
			ga.logger.Errorf("Failed to publish lateral movement alert: %v", err)
		}
		
		ga.metrics.mu.Lock()
		ga.metrics.LateralMovements++
		ga.metrics.SuspiciousSubgraphs++
		ga.metrics.mu.Unlock()
	}
}

func (ga *GraphAnalyzer) processPrivilegeEscalationPatterns(patterns []map[string]interface{}) {
	for _, pattern := range patterns {
		alert := ga.createGraphAlert(
			"privilege_escalation",
			"Potential Privilege Escalation",
			pattern,
			models.SeverityCritical,
		)
		
		// Add affected entities
		if userID, ok := pattern["user_id"].(string); ok {
			if deviceIDs, ok := pattern["device_ids"].([]interface{}); ok {
				entities := make([]models.GraphEntity, 0, len(deviceIDs)+1)
				
				// Add user entity
				entities = append(entities, models.GraphEntity{
					ID:    userID,
					Type:  "User",
					Label: userID,
				})
				
				// Add device entities
				for _, deviceID := range deviceIDs {
					entities = append(entities, models.GraphEntity{
						ID:    fmt.Sprintf("%v", deviceID),
						Type:  "Device",
						Label: fmt.Sprintf("%v", deviceID),
					})
				}
				
				alert.AffectedEntities = entities
				alert.NodeCount = len(entities)
			}
		}
		
		if err := ga.nats.Publish(messaging.SubjectGraphAlerts, alert); err != nil {
			ga.logger.Errorf("Failed to publish privilege escalation alert: %v", err)
		}
		
		ga.metrics.mu.Lock()
		ga.metrics.PrivilegeEscalations++
		ga.metrics.SuspiciousSubgraphs++
		ga.metrics.mu.Unlock()
	}
}

func (ga *GraphAnalyzer) processAttackPaths(paths []db.AttackPath) {
	for _, path := range paths {
		if path.TotalRisk > 5.0 { // High-risk path threshold
			alert := models.GraphAlert{
				Alert: models.Alert{
					ID:             utils.GenerateID("graph-alert"),
					AlertID:        utils.GenerateID("alert"),
					Timestamp:      time.Now(),
					Severity:       models.SeverityCritical,
					Status:         models.StatusNew,
					ThreatType:     "attack_path",
					RiskScore:      path.TotalRisk * 10, // Scale to 0-100
					Description:    fmt.Sprintf("High-risk attack path detected with %d steps", path.PathLength),
					MitreTechnique: "T1210",
					MitreTactic:    "TA0008",
					CreatedAt:      time.Now(),
					UpdatedAt:      time.Now(),
				},
				Pattern:     "attack_path",
				AttackChain: path.Steps,
				NodeCount:   path.PathLength + 1,
				EdgeCount:   path.PathLength,
			}
			
			if err := ga.nats.Publish(messaging.SubjectGraphAlerts, alert); err != nil {
				ga.logger.Errorf("Failed to publish attack path alert: %v", err)
			}
			
			ga.metrics.mu.Lock()
			ga.metrics.SuspiciousSubgraphs++
			ga.metrics.mu.Unlock()
		}
	}
}

func (ga *GraphAnalyzer) createGraphAlert(alertType, description string, pattern map[string]interface{}, severity models.Severity) models.GraphAlert {
	riskScore := 50.0
	if avgRisk, ok := pattern["avg_risk"].(float64); ok {
		riskScore = avgRisk * 100
	}
	
	return models.GraphAlert{
		Alert: models.Alert{
			ID:          utils.GenerateID("graph-alert"),
			AlertID:     utils.GenerateID("alert"),
			Timestamp:   time.Now(),
			Severity:    severity,
			Status:      models.StatusNew,
			ThreatType:  alertType,
			RiskScore:   riskScore,
			Description: description,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
		},
		Pattern: alertType,
	}
}

func (ga *GraphAnalyzer) generateGraphAlert(pattern string, flow *models.Flow, data []map[string]interface{}) {
	alert := models.GraphAlert{
		Alert: models.Alert{
			ID:          utils.GenerateID("graph-alert"),
			AlertID:     utils.GenerateID("alert"),
			Timestamp:   time.Now(),
			Severity:    models.SeverityHigh,
			Status:      models.StatusNew,
			Source:      flow.SrcIP,
			Destination: flow.DstIP,
			ThreatType:  pattern,
			RiskScore:   flow.RiskScore,
			Description: fmt.Sprintf("Graph pattern detected: %s", pattern),
			FlowID:      flow.FlowID,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
		},
		Pattern: pattern,
	}
	
	// Add pattern data as evidence
	if len(data) > 0 {
		evidence := make([]models.Evidence, 0, len(data))
		for i, item := range data {
			itemData, _ := json.Marshal(item)
			evidence = append(evidence, models.Evidence{
				Type:        "pattern_data",
				Value:       string(itemData),
				Description: fmt.Sprintf("Pattern %d", i+1),
				Timestamp:   time.Now(),
			})
		}
		alert.Evidence = evidence
	}
	
	// Publish alert
	if err := ga.nats.Publish(messaging.SubjectGraphAlerts, alert); err != nil {
		ga.logger.Errorf("Failed to publish graph alert: %v", err)
	}
	
	ga.updateMetrics(0, 0, 1)
}

func (ga *GraphAnalyzer) graphCleaner() {
	defer ga.wg.Done()
	
	// Clean old graph data every hour
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			ga.logger.Info("Cleaning old graph data")
			if err := ga.neo4j.CleanOldData(48 * time.Hour); err != nil {
				ga.logger.Errorf("Failed to clean graph data: %v", err)
			}
			
		case <-ga.stopCh:
			return
		}
	}
}

func (ga *GraphAnalyzer) metricsReporter() {
	defer ga.wg.Done()
	
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			ga.reportMetrics()
			
		case <-ga.stopCh:
			return
		}
	}
}

func (ga *GraphAnalyzer) reportMetrics() {
	ga.metrics.mu.RLock()
	metrics := map[string]interface{}{
		"nodes_processed":       ga.metrics.NodesProcessed,
		"edges_created":         ga.metrics.EdgesCreated,
		"patterns_detected":     ga.metrics.PatternsDetected,
		"lateral_movements":     ga.metrics.LateralMovements,
		"privilege_escalations": ga.metrics.PrivilegeEscalations,
		"suspicious_subgraphs":  ga.metrics.SuspiciousSubgraphs,
		"last_analysis":         ga.metrics.LastAnalysisTime.Unix(),
	}
	ga.metrics.mu.RUnlock()
	
	// Publish metrics
	if err := ga.nats.Publish(messaging.SubjectMetrics, metrics); err != nil {
		ga.logger.Errorf("Failed to publish metrics: %v", err)
	}
	
	// Store in Redis for API access
	if err := ga.redis.SetRealtimeMetrics(metrics); err != nil {
		ga.logger.Errorf("Failed to store metrics in Redis: %v", err)
	}
	
	ga.logger.Debugf("Graph analyzer metrics: %+v", metrics)
}

func (ga *GraphAnalyzer) updateMetrics(nodes, edges, patterns int64) {
	ga.metrics.mu.Lock()
	ga.metrics.NodesProcessed += nodes
	ga.metrics.EdgesCreated += edges
	ga.metrics.PatternsDetected += patterns
	ga.metrics.mu.Unlock()
}

func (ga *GraphAnalyzer) Stop() {
	close(ga.stopCh)
	ga.wg.Wait()
	ga.neo4j.Close()
	ga.nats.Close()
	ga.redis.Close()
}

func main() {
	config := utils.LoadConfig()
	
	analyzer, err := NewGraphAnalyzer(config)
	if err != nil {
		logrus.Fatalf("Failed to create graph analyzer: %v", err)
	}
	
	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		analyzer.logger.Info("Received shutdown signal")
		analyzer.Stop()
		os.Exit(0)
	}()
	
	// Start analyzer
	if err := analyzer.Start(); err != nil {
		logrus.Fatalf("Graph analyzer failed: %v", err)
	}
}
