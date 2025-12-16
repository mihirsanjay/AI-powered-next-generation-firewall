package main

import (
	"crypto/md5"
	"encoding/hex"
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

type AlertManager struct {
	nats            *messaging.NATSClient
	redis           *db.RedisCache
	sqlite          *db.SQLiteDB
	logger          *logrus.Logger
	config          *utils.Config
	alertQueue      chan models.Alert
	graphAlertQueue chan models.GraphAlert
	stopCh          chan struct{}
	wg              sync.WaitGroup
	metrics         *AlertMetrics
}

type AlertMetrics struct {
	mu               sync.RWMutex
	TotalAlerts      int64
	CriticalAlerts   int64
	HighAlerts       int64
	MediumAlerts     int64
	LowAlerts        int64
	DuplicatesDropped int64
	AlertsPerMinute  float64
	LastUpdate       time.Time
}

func NewAlertManager(config *utils.Config) (*AlertManager, error) {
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
	
	return &AlertManager{
		nats:            natsClient,
		redis:           redisCache,
		sqlite:          sqliteDB,
		logger:          logger,
		config:          config,
		alertQueue:      make(chan models.Alert, 1000),
		graphAlertQueue: make(chan models.GraphAlert, 100),
		stopCh:          make(chan struct{}),
		metrics:         &AlertMetrics{LastUpdate: time.Now()},
	}, nil
}

func (am *AlertManager) Start() error {
	am.logger.Info("Starting alert manager")
	
	// Subscribe to alert topics
	alertSub, err := am.nats.Subscribe(messaging.SubjectAlerts, am.handleAlert)
	if err != nil {
		return fmt.Errorf("failed to subscribe to alerts: %w", err)
	}
	defer alertSub.Unsubscribe()
	
	graphAlertSub, err := am.nats.Subscribe(messaging.SubjectGraphAlerts, am.handleGraphAlert)
	if err != nil {
		return fmt.Errorf("failed to subscribe to graph alerts: %w", err)
	}
	defer graphAlertSub.Unsubscribe()
	
	// Start workers
	am.wg.Add(3)
	go am.alertProcessor()
	go am.graphAlertProcessor()
	go am.metricsUpdater()
	
	// Wait for shutdown
	<-am.stopCh
	am.wg.Wait()
	
	return nil
}

func (am *AlertManager) handleAlert(data []byte) error {
	var alert models.Alert
	if err := json.Unmarshal(data, &alert); err != nil {
		am.logger.Errorf("Failed to unmarshal alert: %v", err)
		return err
	}
	
	select {
	case am.alertQueue <- alert:
	default:
		am.logger.Warn("Alert queue full, dropping alert")
	}
	
	return nil
}

func (am *AlertManager) handleGraphAlert(data []byte) error {
	var alert models.GraphAlert
	if err := json.Unmarshal(data, &alert); err != nil {
		am.logger.Errorf("Failed to unmarshal graph alert: %v", err)
		return err
	}
	
	select {
	case am.graphAlertQueue <- alert:
	default:
		am.logger.Warn("Graph alert queue full, dropping alert")
	}
	
	return nil
}

func (am *AlertManager) alertProcessor() {
	defer am.wg.Done()
	
	for {
		select {
		case alert := <-am.alertQueue:
			if err := am.processAlert(&alert); err != nil {
				am.logger.Errorf("Failed to process alert: %v", err)
			}
			
		case <-am.stopCh:
			return
		}
	}
}

func (am *AlertManager) graphAlertProcessor() {
	defer am.wg.Done()
	
	for {
		select {
		case alert := <-am.graphAlertQueue:
			if err := am.processGraphAlert(&alert); err != nil {
				am.logger.Errorf("Failed to process graph alert: %v", err)
			}
			
		case <-am.stopCh:
			return
		}
	}
}

func (am *AlertManager) processAlert(alert *models.Alert) error {
	// Generate alert hash for deduplication
	alertHash := am.generateAlertHash(alert)
	
	// Check for duplicate within time window
	isDuplicate, err := am.redis.AlertDedupExists(alertHash)
	if err != nil {
		am.logger.Errorf("Failed to check alert dedup: %v", err)
	}
	
	if isDuplicate {
		am.updateMetrics(alert, true)
		am.logger.Debugf("Duplicate alert dropped: %s", alertHash)
		return nil
	}
	
	// Set deduplication key (5-minute window)
	if err := am.redis.SetAlertDedup(alertHash, 5*time.Minute); err != nil {
		am.logger.Errorf("Failed to set alert dedup: %v", err)
	}
	
	// Enrich alert
	am.enrichAlert(alert)
	
	// Prioritize alert
	am.prioritizeAlert(alert)
	
	// Store alert
	if err := am.sqlite.InsertAlert(alert); err != nil {
		return fmt.Errorf("failed to store alert: %w", err)
	}
	
	// Update metrics
	am.updateMetrics(alert, false)
	
	// Send notifications based on severity
	am.sendNotifications(alert)
	
	// Publish to Redis for real-time updates
	if err := am.redis.PublishAlert(alert); err != nil {
		am.logger.Errorf("Failed to publish alert to Redis: %v", err)
	}
	
	// Update real-time metrics
	am.updateRealtimeMetrics()
	
	am.logger.Infof("Processed alert %s: %s (%s)", 
		alert.AlertID, alert.Description, alert.Severity)
	
	return nil
}

func (am *AlertManager) processGraphAlert(alert *models.GraphAlert) error {
	// Convert to regular alert with additional context
	baseAlert := alert.Alert
	
	// Add graph-specific information to description
	baseAlert.Description = fmt.Sprintf("%s | Pattern: %s | Nodes: %d | Edges: %d",
		baseAlert.Description, alert.Pattern, alert.NodeCount, alert.EdgeCount)
	
	// Add attack chain information
	if len(alert.AttackChain) > 0 {
		evidence := make([]models.Evidence, 0, len(alert.AttackChain))
		for _, step := range alert.AttackChain {
			evidence = append(evidence, models.Evidence{
				Type:        "attack_step",
				Value:       fmt.Sprintf("%s -> %s", step.EntityFrom, step.EntityTo),
				Description: fmt.Sprintf("Step %d: %s via %s", step.Step, step.Description, step.Action),
				Timestamp:   step.Timestamp,
			})
		}
		baseAlert.Evidence = evidence
	}
	
	// Process as regular alert
	return am.processAlert(&baseAlert)
}

func (am *AlertManager) generateAlertHash(alert *models.Alert) string {
	// Create hash based on key alert fields
	data := fmt.Sprintf("%s:%s:%s:%s:%.0f",
		alert.Source,
		alert.Destination,
		alert.ThreatType,
		alert.Severity,
		alert.RiskScore,
	)
	
	hash := md5.Sum([]byte(data))
	return hex.EncodeToString(hash[:])
}

func (am *AlertManager) enrichAlert(alert *models.Alert) {
	// Add contextual information
	
	// Add time-based context
	hour := alert.Timestamp.Hour()
	if hour >= 0 && hour <= 6 {
		alert.Metadata = map[string]interface{}{
			"time_context": "off_hours",
			"risk_modifier": 1.2,
		}
	}
	
	// Add historical context (check for previous alerts from same source)
	previousAlerts, err := am.sqlite.GetAlerts("", "", 10, 0)
	if err == nil {
		sameSourceCount := 0
		for _, prev := range previousAlerts {
			if prev.Source == alert.Source {
				sameSourceCount++
			}
		}
		
		if alert.Metadata == nil {
			alert.Metadata = make(map[string]interface{})
		}
		alert.Metadata["previous_alerts_count"] = sameSourceCount
		
		// Escalate if repeat offender
		if sameSourceCount > 5 {
			am.escalateSeverity(alert)
		}
	}
}

func (am *AlertManager) prioritizeAlert(alert *models.Alert) {
	// Calculate priority based on multiple factors
	priority := 0.0
	
	// Severity weight
	switch alert.Severity {
	case models.SeverityCritical:
		priority += 100
	case models.SeverityHigh:
		priority += 75
	case models.SeverityMedium:
		priority += 50
	case models.SeverityLow:
		priority += 25
	case models.SeverityInfo:
		priority += 10
	}
	
	// Risk score weight
	priority += alert.RiskScore * 0.5
	
	// Threat type weight
	threatWeights := map[string]float64{
		"c2_traffic":   30,
		"data_exfil":   25,
		"malware":      35,
		"lateral_move": 20,
		"tunnel":       15,
	}
	
	if weight, ok := threatWeights[alert.ThreatType]; ok {
		priority += weight
	}
	
	// MITRE technique weight
	if alert.MitreTechnique != "" {
		priority += 10
	}
	
	// Store priority in metadata
	if alert.Metadata == nil {
		alert.Metadata = make(map[string]interface{})
	}
	alert.Metadata["priority_score"] = priority
	
	// Auto-escalate high-priority alerts
	if priority > 150 {
		alert.Status = models.StatusEscalated
	}
}

func (am *AlertManager) escalateSeverity(alert *models.Alert) {
	switch alert.Severity {
	case models.SeverityInfo:
		alert.Severity = models.SeverityLow
	case models.SeverityLow:
		alert.Severity = models.SeverityMedium
	case models.SeverityMedium:
		alert.Severity = models.SeverityHigh
	case models.SeverityHigh:
		alert.Severity = models.SeverityCritical
	}
	
	am.logger.Infof("Escalated alert %s severity to %s", alert.AlertID, alert.Severity)
}

func (am *AlertManager) sendNotifications(alert *models.Alert) {
	// Send notifications based on severity
	switch alert.Severity {
	case models.SeverityCritical:
		am.sendCriticalNotification(alert)
	case models.SeverityHigh:
		am.sendHighPriorityNotification(alert)
	default:
		// Log only for lower severity
		am.logger.Infof("Alert logged: %s", alert.AlertID)
	}
}

func (am *AlertManager) sendCriticalNotification(alert *models.Alert) {
	// In production, this would send to multiple channels
	notification := map[string]interface{}{
		"type":        "CRITICAL_ALERT",
		"alert_id":    alert.AlertID,
		"timestamp":   alert.Timestamp,
		"source":      alert.Source,
		"destination": alert.Destination,
		"threat":      alert.ThreatType,
		"risk_score":  alert.RiskScore,
		"description": alert.Description,
		"action":      "IMMEDIATE_RESPONSE_REQUIRED",
	}
	
	// Mock webhook call
	am.logger.WithFields(logrus.Fields{
		"notification": notification,
	}).Error("CRITICAL ALERT - Immediate response required")
	
	// Store notification in Redis for API access
	notifKey := fmt.Sprintf("notification:critical:%s", alert.AlertID)
	if data, err := json.Marshal(notification); err == nil {
		am.redis.SetHash(notifKey, map[string]interface{}{
			"data":      string(data),
			"timestamp": time.Now().Unix(),
		})
	}
}

func (am *AlertManager) sendHighPriorityNotification(alert *models.Alert) {
	notification := map[string]interface{}{
		"type":        "HIGH_PRIORITY_ALERT",
		"alert_id":    alert.AlertID,
		"timestamp":   alert.Timestamp,
		"source":      alert.Source,
		"destination": alert.Destination,
		"threat":      alert.ThreatType,
		"risk_score":  alert.RiskScore,
		"description": alert.Description,
		"action":      "INVESTIGATION_REQUIRED",
	}
	
	am.logger.WithFields(logrus.Fields{
		"notification": notification,
	}).Warn("HIGH PRIORITY ALERT - Investigation required")
	
	// Store notification in Redis
	notifKey := fmt.Sprintf("notification:high:%s", alert.AlertID)
	if data, err := json.Marshal(notification); err == nil {
		am.redis.SetHash(notifKey, map[string]interface{}{
			"data":      string(data),
			"timestamp": time.Now().Unix(),
		})
	}
}

func (am *AlertManager) updateMetrics(alert *models.Alert, isDuplicate bool) {
	am.metrics.mu.Lock()
	defer am.metrics.mu.Unlock()
	
	if isDuplicate {
		am.metrics.DuplicatesDropped++
		return
	}
	
	am.metrics.TotalAlerts++
	
	switch alert.Severity {
	case models.SeverityCritical:
		am.metrics.CriticalAlerts++
	case models.SeverityHigh:
		am.metrics.HighAlerts++
	case models.SeverityMedium:
		am.metrics.MediumAlerts++
	case models.SeverityLow:
		am.metrics.LowAlerts++
	}
	
	// Calculate alerts per minute
	timeSinceLastUpdate := time.Since(am.metrics.LastUpdate).Minutes()
	if timeSinceLastUpdate > 0 {
		am.metrics.AlertsPerMinute = float64(am.metrics.TotalAlerts) / timeSinceLastUpdate
	}
}

func (am *AlertManager) updateRealtimeMetrics() {
	am.metrics.mu.RLock()
	metrics := map[string]interface{}{
		"total_alerts":       am.metrics.TotalAlerts,
		"critical_alerts":    am.metrics.CriticalAlerts,
		"high_alerts":        am.metrics.HighAlerts,
		"medium_alerts":      am.metrics.MediumAlerts,
		"low_alerts":         am.metrics.LowAlerts,
		"duplicates_dropped": am.metrics.DuplicatesDropped,
		"alerts_per_minute":  am.metrics.AlertsPerMinute,
		"last_update":        am.metrics.LastUpdate.Unix(),
	}
	am.metrics.mu.RUnlock()
	
	// Store in Redis for API access
	if err := am.redis.SetRealtimeMetrics(metrics); err != nil {
		am.logger.Errorf("Failed to update realtime metrics: %v", err)
	}
}

func (am *AlertManager) metricsUpdater() {
	defer am.wg.Done()
	
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			am.updateRealtimeMetrics()
			am.publishMetricsSummary()
			
		case <-am.stopCh:
			return
		}
	}
}

func (am *AlertManager) publishMetricsSummary() {
	am.metrics.mu.RLock()
	summary := map[string]interface{}{
		"timestamp":          time.Now().Unix(),
		"total_alerts":       am.metrics.TotalAlerts,
		"critical_alerts":    am.metrics.CriticalAlerts,
		"high_alerts":        am.metrics.HighAlerts,
		"medium_alerts":      am.metrics.MediumAlerts,
		"low_alerts":         am.metrics.LowAlerts,
		"duplicates_dropped": am.metrics.DuplicatesDropped,
		"alerts_per_minute":  am.metrics.AlertsPerMinute,
	}
	am.metrics.mu.RUnlock()
	
	// Publish to NATS for other services
	if err := am.nats.Publish(messaging.SubjectMetrics, summary); err != nil {
		am.logger.Errorf("Failed to publish metrics summary: %v", err)
	}
	
	// Store in SQLite for historical tracking
	for name, value := range summary {
		if name != "timestamp" {
			if val, ok := value.(int64); ok {
				am.sqlite.InsertMetric(fmt.Sprintf("alert_%s", name), float64(val))
			} else if val, ok := value.(float64); ok {
				am.sqlite.InsertMetric(fmt.Sprintf("alert_%s", name), val)
			}
		}
	}
}

func (am *AlertManager) Stop() {
	close(am.stopCh)
	am.wg.Wait()
	am.nats.Close()
	am.redis.Close()
	am.sqlite.Close()
}

// API methods for external access

func (am *AlertManager) GetAlertStats() map[string]interface{} {
	am.metrics.mu.RLock()
	defer am.metrics.mu.RUnlock()
	
	return map[string]interface{}{
		"total":     am.metrics.TotalAlerts,
		"critical":  am.metrics.CriticalAlerts,
		"high":      am.metrics.HighAlerts,
		"medium":    am.metrics.MediumAlerts,
		"low":       am.metrics.LowAlerts,
		"rate":      am.metrics.AlertsPerMinute,
		"duplicate": am.metrics.DuplicatesDropped,
	}
}

func (am *AlertManager) AcknowledgeAlert(alertID, userID string) error {
	return am.sqlite.UpdateAlertStatus(alertID, models.StatusAcknowledged, userID)
}

func (am *AlertManager) ResolveAlert(alertID, userID string) error {
	return am.sqlite.UpdateAlertStatus(alertID, models.StatusResolved, userID)
}

func (am *AlertManager) MarkFalsePositive(alertID, userID string) error {
	return am.sqlite.UpdateAlertStatus(alertID, models.StatusFalsePositive, userID)
}

func main() {
	config := utils.LoadConfig()
	
	// Ensure data directory exists
	dataDir := "./data"
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		logrus.Fatalf("Failed to create data directory: %v", err)
	}
	
	manager, err := NewAlertManager(config)
	if err != nil {
		logrus.Fatalf("Failed to create alert manager: %v", err)
	}
	
	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		manager.logger.Info("Received shutdown signal")
		manager.Stop()
		os.Exit(0)
	}()
	
	// Start processing
	if err := manager.Start(); err != nil {
		logrus.Fatalf("Alert manager failed: %v", err)
	}
}
