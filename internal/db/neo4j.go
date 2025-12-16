package db

import (
	"context"
	"fmt"
	"time"
	
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/aegisforge/ngfw/internal/models"
)

// Neo4jDB handles all Neo4j graph database operations
type Neo4jDB struct {
	driver neo4j.DriverWithContext
	ctx    context.Context
}

// NewNeo4jDB creates a new Neo4j connection
func NewNeo4jDB(uri, username, password string) (*Neo4jDB, error) {
	driver, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(username, password, ""))
	if err != nil {
		return nil, fmt.Errorf("failed to create Neo4j driver: %w", err)
	}
	
	ctx := context.Background()
	
	// Verify connectivity
	err = driver.VerifyConnectivity(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to verify Neo4j connectivity: %w", err)
	}
	
	neo4jDB := &Neo4jDB{
		driver: driver,
		ctx:    ctx,
	}
	
	// Create indexes
	if err := neo4jDB.createIndexes(); err != nil {
		return nil, fmt.Errorf("failed to create indexes: %w", err)
	}
	
	return neo4jDB, nil
}

// createIndexes creates necessary indexes for performance
func (n *Neo4jDB) createIndexes() error {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	indexes := []string{
		"CREATE INDEX IF NOT EXISTS FOR (u:User) ON (u.id)",
		"CREATE INDEX IF NOT EXISTS FOR (d:Device) ON (d.id)",
		"CREATE INDEX IF NOT EXISTS FOR (i:IP) ON (i.address)",
		"CREATE INDEX IF NOT EXISTS FOR (p:Process) ON (p.name)",
		"CREATE INDEX IF NOT EXISTS FOR ()-[r:CONNECTED_TO]-() ON (r.timestamp)",
		"CREATE INDEX IF NOT EXISTS FOR ()-[r:AUTHENTICATED_FROM]-() ON (r.timestamp)",
	}
	
	for _, query := range indexes {
		_, err := session.Run(n.ctx, query, nil)
		if err != nil {
			return err
		}
	}
	
	return nil
}

// AddNetworkConnection adds a network connection to the graph
func (n *Neo4jDB) AddNetworkConnection(srcIP, dstIP string, flow *models.Flow) error {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	query := `
		MERGE (src:IP {address: $srcIP})
		ON CREATE SET src.first_seen = datetime(), src.activity_count = 1
		ON MATCH SET src.activity_count = src.activity_count + 1, src.last_seen = datetime()
		
		MERGE (dst:IP {address: $dstIP})
		ON CREATE SET dst.first_seen = datetime(), dst.activity_count = 1
		ON MATCH SET dst.activity_count = dst.activity_count + 1, dst.last_seen = datetime()
		
		CREATE (src)-[r:CONNECTED_TO {
			timestamp: datetime($timestamp),
			protocol: $protocol,
			src_port: $srcPort,
			dst_port: $dstPort,
			bytes: $bytes,
			packets: $packets,
			risk_score: $riskScore,
			threat_class: $threatClass
		}]->(dst)
		
		RETURN id(r) as relationshipId
	`
	
	params := map[string]interface{}{
		"srcIP":       srcIP,
		"dstIP":       dstIP,
		"timestamp":   flow.Timestamp,
		"protocol":    flow.Protocol,
		"srcPort":     flow.SrcPort,
		"dstPort":     flow.DstPort,
		"bytes":       flow.ByteCount,
		"packets":     flow.PacketCount,
		"riskScore":   flow.RiskScore,
		"threatClass": flow.ThreatClass,
	}
	
	_, err := session.Run(n.ctx, query, params)
	return err
}

// AddUserActivity adds user activity to the graph
func (n *Neo4jDB) AddUserActivity(userID, deviceID, ipAddress string, timestamp time.Time) error {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	query := `
		MERGE (u:User {id: $userID})
		ON CREATE SET u.first_seen = datetime(), u.activity_count = 1
		ON MATCH SET u.activity_count = u.activity_count + 1, u.last_seen = datetime()
		
		MERGE (d:Device {id: $deviceID})
		ON CREATE SET d.first_seen = datetime()
		ON MATCH SET d.last_seen = datetime()
		
		MERGE (i:IP {address: $ipAddress})
		ON CREATE SET i.first_seen = datetime()
		ON MATCH SET i.last_seen = datetime()
		
		CREATE (u)-[:AUTHENTICATED_FROM {timestamp: datetime($timestamp)}]->(d)
		CREATE (d)-[:USED_IP {timestamp: datetime($timestamp)}]->(i)
	`
	
	params := map[string]interface{}{
		"userID":    userID,
		"deviceID":  deviceID,
		"ipAddress": ipAddress,
		"timestamp": timestamp,
	}
	
	_, err := session.Run(n.ctx, query, params)
	return err
}

// DetectLateralMovement detects potential lateral movement patterns
func (n *Neo4jDB) DetectLateralMovement(timeWindow time.Duration) ([]map[string]interface{}, error) {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	// Look for rapid connections between multiple internal IPs
	query := `
		MATCH path = (src:IP)-[r:CONNECTED_TO*2..5]->(dst:IP)
		WHERE ALL(rel IN relationships(path) WHERE 
			rel.timestamp > datetime() - duration({seconds: $window})
			AND rel.risk_score > 0.5
		)
		AND src <> dst
		AND SIZE(nodes(path)) >= 3
		WITH path, 
			[node IN nodes(path) | node.address] AS addresses,
			[rel IN relationships(path) | rel.risk_score] AS risk_scores,
			REDUCE(s = 0, r IN relationships(path) | s + r.risk_score) / SIZE(relationships(path)) AS avg_risk
		WHERE avg_risk > 0.6
		RETURN addresses, risk_scores, avg_risk, SIZE(nodes(path)) AS hop_count
		ORDER BY avg_risk DESC
		LIMIT 10
	`
	
	params := map[string]interface{}{
		"window": int64(timeWindow.Seconds()),
	}
	
	result, err := session.Run(n.ctx, query, params)
	if err != nil {
		return nil, err
	}
	
	var patterns []map[string]interface{}
	for result.Next(n.ctx) {
		record := result.Record()
		pattern := map[string]interface{}{
			"addresses":  record.Values[0],
			"risk_scores": record.Values[1],
			"avg_risk":   record.Values[2],
			"hop_count":  record.Values[3],
		}
		patterns = append(patterns, pattern)
	}
	
	return patterns, result.Err()
}

// DetectPrivilegeEscalation detects potential privilege escalation
func (n *Neo4jDB) DetectPrivilegeEscalation() ([]map[string]interface{}, error) {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	query := `
		MATCH (u:User)-[r1:AUTHENTICATED_FROM]->(d1:Device),
		      (u)-[r2:AUTHENTICATED_FROM]->(d2:Device)
		WHERE d1 <> d2
		AND r2.timestamp > r1.timestamp
		AND r2.timestamp < r1.timestamp + duration({hours: 1})
		WITH u, collect(DISTINCT d1) + collect(DISTINCT d2) AS devices, 
		     count(DISTINCT d1) + count(DISTINCT d2) AS device_count
		WHERE device_count > 2
		RETURN u.id AS user_id, 
		       [d IN devices | d.id] AS device_ids,
		       device_count
		ORDER BY device_count DESC
		LIMIT 10
	`
	
	result, err := session.Run(n.ctx, query, nil)
	if err != nil {
		return nil, err
	}
	
	var patterns []map[string]interface{}
	for result.Next(n.ctx) {
		record := result.Record()
		pattern := map[string]interface{}{
			"user_id":      record.Values[0],
			"device_ids":   record.Values[1],
			"device_count": record.Values[2],
		}
		patterns = append(patterns, pattern)
	}
	
	return patterns, result.Err()
}

// GetNetworkGraph retrieves nodes and edges for visualization
func (n *Neo4jDB) GetNetworkGraph(limit int) (*NetworkGraph, error) {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	graph := &NetworkGraph{
		Nodes: []models.GraphEntity{},
		Edges: []models.GraphEdge{},
	}
	
	// Get nodes
	nodeQuery := `
		MATCH (n)
		WHERE n:User OR n:Device OR n:IP OR n:Process
		RETURN id(n) AS id, labels(n)[0] AS type, 
		       COALESCE(n.id, n.address, n.name) AS label,
		       n AS properties
		ORDER BY n.activity_count DESC
		LIMIT $limit
	`
	
	result, err := session.Run(n.ctx, nodeQuery, map[string]interface{}{"limit": limit})
	if err != nil {
		return nil, err
	}
	
	nodeMap := make(map[int64]bool)
	for result.Next(n.ctx) {
		record := result.Record()
		nodeID := record.Values[0].(int64)
		
		node := models.GraphEntity{
			ID:    fmt.Sprintf("%d", nodeID),
			Type:  record.Values[1].(string),
			Label: record.Values[2].(string),
		}
		
		// Convert properties
		if props, ok := record.Values[3].(map[string]interface{}); ok {
			node.Properties = props
		}
		
		graph.Nodes = append(graph.Nodes, node)
		nodeMap[nodeID] = true
	}
	
	// Get edges between these nodes
	edgeQuery := `
		MATCH (n1)-[r]->(n2)
		WHERE id(n1) IN $nodeIds AND id(n2) IN $nodeIds
		RETURN id(r) AS id, id(n1) AS source, id(n2) AS target,
		       type(r) AS type, r AS properties
		LIMIT $limit
	`
	
	nodeIds := make([]int64, 0, len(nodeMap))
	for id := range nodeMap {
		nodeIds = append(nodeIds, id)
	}
	
	result, err = session.Run(n.ctx, edgeQuery, map[string]interface{}{
		"nodeIds": nodeIds,
		"limit":   limit * 2,
	})
	if err != nil {
		return nil, err
	}
	
	for result.Next(n.ctx) {
		record := result.Record()
		
		edge := models.GraphEdge{
			ID:     fmt.Sprintf("%d", record.Values[0].(int64)),
			Source: fmt.Sprintf("%d", record.Values[1].(int64)),
			Target: fmt.Sprintf("%d", record.Values[2].(int64)),
			Type:   record.Values[3].(string),
		}
		
		// Convert properties
		if props, ok := record.Values[4].(map[string]interface{}); ok {
			edge.Properties = props
		}
		
		graph.Edges = append(graph.Edges, edge)
	}
	
	return graph, result.Err()
}

// CleanOldData removes data older than the specified duration
func (n *Neo4jDB) CleanOldData(retention time.Duration) error {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	cutoff := time.Now().Add(-retention)
	
	// Delete old relationships
	query := `
		MATCH ()-[r]->()
		WHERE r.timestamp < datetime($cutoff)
		DELETE r
	`
	
	_, err := session.Run(n.ctx, query, map[string]interface{}{
		"cutoff": cutoff,
	})
	
	if err != nil {
		return err
	}
	
	// Delete orphaned nodes
	orphanQuery := `
		MATCH (n)
		WHERE NOT (n)--()
		DELETE n
	`
	
	_, err = session.Run(n.ctx, orphanQuery, nil)
	return err
}

// GetAttackPaths finds potential attack paths in the graph
func (n *Neo4jDB) GetAttackPaths() ([]AttackPath, error) {
	session := n.driver.NewSession(n.ctx, neo4j.SessionConfig{})
	defer session.Close(n.ctx)
	
	// Find paths from external IPs to critical internal resources
	query := `
		MATCH path = (ext:IP)-[*2..6]->(critical)
		WHERE ext.risk_score > 0.7
		AND (critical:Device OR critical:User)
		AND ALL(r IN relationships(path) WHERE r.timestamp > datetime() - duration({hours: 24}))
		WITH path,
		     [node IN nodes(path) | COALESCE(node.id, node.address)] AS entities,
		     [rel IN relationships(path) | type(rel)] AS actions,
		     REDUCE(s = 0, r IN relationships(path) | s + COALESCE(r.risk_score, 0.5)) AS total_risk
		WHERE total_risk > 2.0
		RETURN entities, actions, total_risk, length(path) AS path_length
		ORDER BY total_risk DESC
		LIMIT 10
	`
	
	result, err := session.Run(n.ctx, query, nil)
	if err != nil {
		return nil, err
	}
	
	var paths []AttackPath
	for result.Next(n.ctx) {
		record := result.Record()
		
		entities := record.Values[0].([]interface{})
		actions := record.Values[1].([]interface{})
		
		var steps []models.AttackStep
		for i := 0; i < len(actions); i++ {
			step := models.AttackStep{
				Step:       i + 1,
				EntityFrom: fmt.Sprintf("%v", entities[i]),
				EntityTo:   fmt.Sprintf("%v", entities[i+1]),
				Action:     fmt.Sprintf("%v", actions[i]),
			}
			steps = append(steps, step)
		}
		
		path := AttackPath{
			Steps:      steps,
			TotalRisk:  record.Values[2].(float64),
			PathLength: int(record.Values[3].(int64)),
		}
		
		paths = append(paths, path)
	}
	
	return paths, result.Err()
}

// Close closes the Neo4j connection
func (n *Neo4jDB) Close() error {
	return n.driver.Close(n.ctx)
}

// NetworkGraph represents the network graph structure
type NetworkGraph struct {
	Nodes []models.GraphEntity `json:"nodes"`
	Edges []models.GraphEdge   `json:"edges"`
}

// AttackPath represents a potential attack path
type AttackPath struct {
	Steps      []models.AttackStep `json:"steps"`
	TotalRisk  float64            `json:"total_risk"`
	PathLength int                `json:"path_length"`
}
