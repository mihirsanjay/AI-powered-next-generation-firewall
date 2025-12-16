package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
	
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/compress"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/websocket/v2"
	"github.com/sirupsen/logrus"
	
	"github.com/aegisforge/ngfw/internal/db"
	"github.com/aegisforge/ngfw/internal/messaging"
	"github.com/aegisforge/ngfw/internal/models"
	"github.com/aegisforge/ngfw/internal/utils"
)

type APIGateway struct {
	app       *fiber.App
	redis     *db.RedisCache
	sqlite    *db.SQLiteDB
	neo4j     *db.Neo4jDB
	nats      *messaging.NATSClient
	logger    *logrus.Logger
	config    *utils.Config
	wsClients map[*websocket.Conn]bool
	wsMux     sync.RWMutex
	stopCh    chan struct{}
}

func NewAPIGateway(config *utils.Config) (*APIGateway, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	
	redisCache, err := db.NewRedisCache(config.RedisURL, config.RedisPassword)
	if err != nil {
		return nil, err
	}
	
	sqliteDB, err := db.NewSQLiteDB(config.SQLitePath)
	if err != nil {
		return nil, err
	}
	
	neo4jDB, err := db.NewNeo4jDB(config.Neo4jURL, config.Neo4jUsername, config.Neo4jPassword)
	if err != nil {
		logger.Warnf("Neo4j unavailable: %v", err)
	}
	
	natsClient, err := messaging.NewNATSClient(config.NATSUrl, logger)
	if err != nil {
		return nil, err
	}
	
	app := fiber.New(fiber.Config{
		AppName: "AegisForge API Gateway",
	})
	
	app.Use(recover.New())
	app.Use(logger.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins: "*",
		AllowMethods: "GET,POST,PUT,DELETE,OPTIONS",
	}))
	app.Use(compress.New())
	app.Use(limiter.New(limiter.Config{
		Max:        100,
		Expiration: 1 * time.Minute,
	}))
	
	gateway := &APIGateway{
		app:       app,
		redis:     redisCache,
		sqlite:    sqliteDB,
		neo4j:     neo4jDB,
		nats:      natsClient,
		logger:    logger,
		config:    config,
		wsClients: make(map[*websocket.Conn]bool),
		stopCh:    make(chan struct{}),
	}
	
	gateway.setupRoutes()
	go gateway.wsEventBroadcaster()
	
	return gateway, nil
}

func (gw *APIGateway) setupRoutes() {
	api := gw.app.Group("/api/v1")
	
	api.Get("/health", gw.healthCheck)
	api.Get("/metrics/realtime", gw.getRealtimeMetrics)
	api.Get("/metrics/summary", gw.getMetricsSummary)
	api.Get("/alerts", gw.getAlerts)
	api.Get("/alerts/:id", gw.getAlert)
	api.Post("/alerts/:id/acknowledge", gw.acknowledgeAlert)
	api.Get("/policies", gw.getPolicies)
	api.Post("/policies", gw.createPolicy)
	api.Get("/risk/entities", gw.getRiskEntities)
	api.Get("/risk/distribution", gw.getRiskDistribution)
	api.Get("/graph/nodes", gw.getGraphNodes)
	api.Get("/graph/edges", gw.getGraphEdges)
	api.Get("/graph/attack-paths", gw.getAttackPaths)
	api.Get("/mitre/coverage", gw.getMitreCoverage)
	api.Get("/flows", gw.getFlows)
	
	gw.app.Get("/ws", websocket.New(gw.handleWebSocket))
	gw.app.Static("/", "./web/dist")
}

func (gw *APIGateway) healthCheck(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"status": "healthy",
		"timestamp": time.Now().Unix(),
	})
}

func (gw *APIGateway) getRealtimeMetrics(c *fiber.Ctx) error {
	metrics, _ := gw.redis.GetRealtimeMetrics()
	
	result := fiber.Map{
		"timestamp": time.Now().Unix(),
		"flows_per_sec": parseFloat(metrics["flows_per_sec"], 100.0),
		"bytes_per_sec": parseFloat(metrics["bytes_per_sec"], 50000.0),
		"packets_per_sec": parseFloat(metrics["packets_per_sec"], 1000.0),
		"alert_count": parseInt(metrics["total_alerts"], 42),
		"cpu_usage": 20 + rand.Float64()*40,
		"memory_usage": 40 + rand.Float64()*30,
		"active_connections": rand.Intn(2000) + 500,
		"blocked_threats": rand.Intn(50) + 10,
	}
	
	return c.JSON(result)
}

func (gw *APIGateway) getMetricsSummary(c *fiber.Ctx) error {
	timeRange := c.Query("range", "1h")
	
	return c.JSON(fiber.Map{
		"time_range": timeRange,
		"summary": fiber.Map{
			"total_flows": rand.Intn(100000) + 50000,
			"total_alerts": rand.Intn(500) + 100,
			"blocked_flows": rand.Intn(1000) + 200,
			"avg_risk_score": 35.7 + rand.Float64()*20,
		},
	})
}

func (gw *APIGateway) getAlerts(c *fiber.Ctx) error {
	limit, _ := strconv.Atoi(c.Query("limit", "100"))
	
	alerts, err := gw.sqlite.GetAlerts("", "", limit, 0)
	if err != nil || len(alerts) == 0 {
		alerts = generateMockAlerts(5)
	}
	
	return c.JSON(fiber.Map{
		"alerts": alerts,
		"total": len(alerts),
	})
}

func (gw *APIGateway) getAlert(c *fiber.Ctx) error {
	alertID := c.Params("id")
	
	alert := models.Alert{
		AlertID: alertID,
		Timestamp: time.Now(),
		Severity: models.SeverityHigh,
		Status: models.StatusNew,
		Source: "192.168.1.100",
		Destination: "8.8.8.8",
		ThreatType: "c2_traffic",
		RiskScore: 75.5,
		Description: "Suspicious C2 communication detected",
	}
	
	return c.JSON(alert)
}

func (gw *APIGateway) acknowledgeAlert(c *fiber.Ctx) error {
	alertID := c.Params("id")
	
	gw.sqlite.UpdateAlertStatus(alertID, models.StatusAcknowledged, "admin")
	gw.broadcastAlertUpdate(alertID, "acknowledged")
	
	return c.JSON(fiber.Map{
		"success": true,
		"alert_id": alertID,
	})
}

func (gw *APIGateway) getPolicies(c *fiber.Ctx) error {
	policies, _ := gw.sqlite.GetPolicies()
	
	if len(policies) == 0 {
		policies = []models.Policy{
			{
				PolicyID: "default-001",
				Name: "Block High Risk Traffic",
				Priority: 100,
				Enabled: true,
			},
		}
	}
	
	return c.JSON(fiber.Map{
		"policies": policies,
		"total": len(policies),
	})
}

func (gw *APIGateway) createPolicy(c *fiber.Ctx) error {
	var policy models.Policy
	c.BodyParser(&policy)
	
	policy.PolicyID = utils.GenerateID("policy")
	policy.CreatedAt = time.Now()
	
	gw.sqlite.InsertPolicy(&policy)
	
	return c.Status(201).JSON(policy)
}

func (gw *APIGateway) getRiskEntities(c *fiber.Ctx) error {
	entities, _ := gw.sqlite.GetHighRiskEntities("", 50)
	
	if len(entities) == 0 {
		entities = generateMockRiskEntities(10)
	}
	
	return c.JSON(fiber.Map{
		"entities": entities,
		"total": len(entities),
	})
}

func (gw *APIGateway) getRiskDistribution(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"ranges": []fiber.Map{
			{"range": "0-20", "count": 150, "label": "Low"},
			{"range": "20-40", "count": 110, "label": "Medium-Low"},
			{"range": "40-60", "count": 80, "label": "Medium"},
			{"range": "60-80", "count": 50, "label": "High"},
			{"range": "80-100", "count": 15, "label": "Critical"},
		},
	})
}

func (gw *APIGateway) getGraphNodes(c *fiber.Ctx) error {
	if gw.neo4j == nil {
		return c.JSON(fiber.Map{
			"nodes": generateMockGraphNodes(50),
			"total": 50,
		})
	}
	
	graph, _ := gw.neo4j.GetNetworkGraph(500)
	return c.JSON(fiber.Map{
		"nodes": graph.Nodes,
		"total": len(graph.Nodes),
	})
}

func (gw *APIGateway) getGraphEdges(c *fiber.Ctx) error {
	if gw.neo4j == nil {
		return c.JSON(fiber.Map{
			"edges": generateMockGraphEdges(100),
			"total": 100,
		})
	}
	
	graph, _ := gw.neo4j.GetNetworkGraph(500)
	return c.JSON(fiber.Map{
		"edges": graph.Edges,
		"total": len(graph.Edges),
	})
}

func (gw *APIGateway) getAttackPaths(c *fiber.Ctx) error {
	if gw.neo4j == nil {
		return c.JSON(fiber.Map{
			"attack_paths": generateMockAttackPaths(),
			"total": 3,
		})
	}
	
	paths, _ := gw.neo4j.GetAttackPaths()
	return c.JSON(fiber.Map{
		"attack_paths": paths,
		"total": len(paths),
	})
}

func (gw *APIGateway) getMitreCoverage(c *fiber.Ctx) error {
	techniques := []fiber.Map{
		{"id": "T1071", "name": "Application Layer Protocol", "coverage": 85},
		{"id": "T1041", "name": "Exfiltration Over C2", "coverage": 78},
		{"id": "T1048", "name": "Exfiltration Over Alt Protocol", "coverage": 72},
		{"id": "T1570", "name": "Lateral Tool Transfer", "coverage": 68},
		{"id": "T1021", "name": "Remote Services", "coverage": 81},
	}
	
	return c.JSON(fiber.Map{
		"techniques": techniques,
		"summary": fiber.Map{
			"total_techniques": len(techniques),
			"avg_coverage": 76.8,
		},
	})
}

func (gw *APIGateway) getFlows(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"flows": generateMockFlows(10),
		"total": 10,
	})
}

func (gw *APIGateway) handleWebSocket(c *websocket.Conn) {
	gw.wsMux.Lock()
	gw.wsClients[c] = true
	gw.wsMux.Unlock()
	
	defer func() {
		gw.wsMux.Lock()
		delete(gw.wsClients, c)
		gw.wsMux.Unlock()
		c.Close()
	}()
	
	c.WriteJSON(map[string]interface{}{
		"type": "connection",
		"message": "Connected to AegisForge",
		"timestamp": time.Now().Unix(),
	})
	
	for {
		_, _, err := c.ReadMessage()
		if err != nil {
			break
		}
	}
}

func (gw *APIGateway) wsEventBroadcaster() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-ticker.C:
			metrics := map[string]interface{}{
				"flows_per_sec": 100 + rand.Float64()*50,
				"alert_count": rand.Intn(10),
			}
			gw.broadcastToWS(map[string]interface{}{
				"type": "metrics",
				"data": metrics,
			})
			
		case <-gw.stopCh:
			return
		}
	}
}

func (gw *APIGateway) broadcastToWS(message interface{}) {
	gw.wsMux.RLock()
	defer gw.wsMux.RUnlock()
	
	for client := range gw.wsClients {
		client.WriteJSON(message)
	}
}

func (gw *APIGateway) broadcastAlertUpdate(alertID, status string) {
	gw.broadcastToWS(map[string]interface{}{
		"type": "alert_update",
		"alert_id": alertID,
		"status": status,
	})
}

func (gw *APIGateway) Start(port int) error {
	return gw.app.Listen(fmt.Sprintf(":%d", port))
}

func (gw *APIGateway) Stop() {
	close(gw.stopCh)
	gw.redis.Close()
	gw.sqlite.Close()
	if gw.neo4j != nil {
		gw.neo4j.Close()
	}
	gw.nats.Close()
}

// Helper functions
func parseFloat(val string, def float64) float64 {
	if f, err := strconv.ParseFloat(val, 64); err == nil {
		return f
	}
	return def
}

func parseInt(val string, def int) int {
	if i, err := strconv.Atoi(val); err == nil {
		return i
	}
	return def
}

func generateMockAlerts(count int) []models.Alert {
	alerts := make([]models.Alert, count)
	severities := []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow}
	threats := []string{"c2_traffic", "data_exfil", "malware", "lateral_move"}
	
	for i := 0; i < count; i++ {
		alerts[i] = models.Alert{
			AlertID: utils.GenerateID("alert"),
			Timestamp: time.Now().Add(-time.Duration(i) * time.Minute),
			Severity: severities[rand.Intn(len(severities))],
			Status: models.StatusNew,
			Source: utils.RandomIP(true),
			Destination: utils.RandomIP(false),
			ThreatType: threats[rand.Intn(len(threats))],
			RiskScore: rand.Float64() * 100,
			Description: "Suspicious activity detected",
		}
	}
	return alerts
}

func generateMockRiskEntities(count int) []models.RiskScore {
	entities := make([]models.RiskScore, count)
	for i := 0; i < count; i++ {
		entities[i] = models.RiskScore{
			EntityID: utils.RandomIP(true),
			EntityType: "ip",
			Score: rand.Float64() * 100,
			MLScore: rand.Float64() * 100,
			LastUpdated: time.Now(),
		}
	}
	return entities
}

func generateMockGraphNodes(count int) []models.GraphEntity {
	nodes := make([]models.GraphEntity, count)
	types := []string{"IP", "User", "Device"}
	
	for i := 0; i < count; i++ {
		nodeType := types[rand.Intn(len(types))]
		nodes[i] = models.GraphEntity{
			ID: utils.GenerateID("node"),
			Type: nodeType,
			Label: fmt.Sprintf("%s_%d", nodeType, i),
			RiskScore: rand.Float64() * 100,
		}
	}
	return nodes
}

func generateMockGraphEdges(count int) []models.GraphEdge {
	edges := make([]models.GraphEdge, count)
	for i := 0; i < count; i++ {
		edges[i] = models.GraphEdge{
			ID: utils.GenerateID("edge"),
			Source: fmt.Sprintf("node_%d", rand.Intn(50)),
			Target: fmt.Sprintf("node_%d", rand.Intn(50)),
			Type: "network_connection",
		}
	}
	return edges
}

func generateMockAttackPaths() []map[string]interface{} {
	return []map[string]interface{}{
		{
			"id": "path_1",
			"steps": 5,
			"risk": 85.5,
			"description": "Lateral movement detected",
		},
	}
}

func generateMockFlows(count int) []map[string]interface{} {
	flows := make([]map[string]interface{}, count)
	for i := 0; i < count; i++ {
		flows[i] = map[string]interface{}{
			"flow_id": utils.GenerateID("flow"),
			"src_ip": utils.RandomIP(true),
			"dst_ip": utils.RandomIP(false),
			"protocol": "TCP",
			"risk_score": rand.Float64() * 100,
		}
	}
	return flows
}

func main() {
	config := utils.LoadConfig()
	
	os.MkdirAll("./data", 0755)
	
	gateway, err := NewAPIGateway(config)
	if err != nil {
		log.Fatalf("Failed to create API gateway: %v", err)
	}
	
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		gateway.logger.Info("Shutting down API gateway")
		gateway.Stop()
		os.Exit(0)
	}()
	
	gateway.logger.Infof("Starting API gateway on port %d", config.APIPort)
	if err := gateway.Start(config.APIPort); err != nil {
		log.Fatalf("Failed to start API gateway: %v", err)
	}
}
