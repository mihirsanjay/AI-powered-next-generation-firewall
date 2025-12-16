package main

import (
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	
	"github.com/sirupsen/logrus"
	"github.com/aegisforge/ngfw/internal/messaging"
	"github.com/aegisforge/ngfw/internal/models"
	"github.com/aegisforge/ngfw/internal/utils"
)

type TrafficSimulator struct {
	nats               *messaging.NATSClient
	logger             *logrus.Logger
	flowRate           int
	stopCh             chan struct{}
	wg                 sync.WaitGroup
}

func NewTrafficSimulator(natsURL string, flowRate int) (*TrafficSimulator, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&logrus.JSONFormatter{})
	
	natsClient, err := messaging.NewNATSClient(natsURL, logger)
	if err != nil {
		return nil, err
	}
	
	return &TrafficSimulator{
		nats:     natsClient,
		logger:   logger,
		flowRate: flowRate,
		stopCh:   make(chan struct{}),
	}, nil
}

func (ts *TrafficSimulator) Start() {
	ts.logger.Infof("Starting traffic simulator with flow rate: %d flows/sec", ts.flowRate)
	
	// Calculate interval between flows
	interval := time.Second / time.Duration(ts.flowRate)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	
	// Use multiple goroutines for concurrent generation
	numWorkers := 4
	flowChan := make(chan *models.Flow, ts.flowRate*2)
	
	// Start workers
	for i := 0; i < numWorkers; i++ {
		ts.wg.Add(1)
		go ts.flowPublisher(flowChan)
	}
	
	// Generate flows
	flowCount := 0
	for {
		select {
		case <-ticker.C:
			flow := ts.generateFlow(flowCount)
			select {
			case flowChan <- flow:
				flowCount++
			default:
				ts.logger.Warn("Flow channel full, dropping flow")
			}
			
		case <-ts.stopCh:
			ts.logger.Info("Stopping flow generation")
			close(flowChan)
			ts.wg.Wait()
			return
		}
	}
}

func (ts *TrafficSimulator) flowPublisher(flowChan <-chan *models.Flow) {
	defer ts.wg.Done()
	
	for flow := range flowChan {
		if err := ts.nats.Publish(messaging.SubjectFlowsRaw, flow); err != nil {
			ts.logger.Errorf("Failed to publish flow: %v", err)
		}
	}
}

func (ts *TrafficSimulator) generateFlow(count int) *models.Flow {
	// Determine flow type based on weighted distribution
	flowType := ts.selectFlowType()
	
	// Generate base flow
	flow := &models.Flow{
		ID:        utils.GenerateID("flow"),
		FlowID:    utils.GenerateID("fid"),
		Timestamp: time.Now(),
	}
	
	// Generate flow based on type
	switch flowType {
	case models.FlowTypeBenignWeb:
		ts.generateBenignWebFlow(flow)
	case models.FlowTypeBenignStream:
		ts.generateBenignStreamingFlow(flow)
	case models.FlowTypeC2Traffic:
		ts.generateC2Flow(flow)
	case models.FlowTypeDataExfil:
		ts.generateDataExfilFlow(flow)
	case models.FlowTypeTunnel:
		ts.generateTunnelFlow(flow)
	case models.FlowTypeMalware:
		ts.generateMalwareFlow(flow)
	}
	
	// Add identity context
	ts.addIdentityContext(flow, flowType)
	
	// Generate packet sequence
	flow.Packets = ts.generatePacketSequence(flowType)
	
	// Add geolocation
	flow.SrcGeo = ts.generateGeoData(flow.SrcIP, flowType != models.FlowTypeBenignWeb)
	flow.DstGeo = ts.generateGeoData(flow.DstIP, flowType == models.FlowTypeC2Traffic)
	
	return flow
}

func (ts *TrafficSimulator) selectFlowType() models.FlowType {
	r := rand.Float32()
	switch {
	case r < 0.60: // 60% benign web
		return models.FlowTypeBenignWeb
	case r < 0.70: // 10% benign streaming
		return models.FlowTypeBenignStream
	case r < 0.85: // 15% C2 traffic
		return models.FlowTypeC2Traffic
	case r < 0.95: // 10% data exfiltration
		return models.FlowTypeDataExfil
	case r < 0.98: // 3% tunnel
		return models.FlowTypeTunnel
	default: // 2% malware
		return models.FlowTypeMalware
	}
}

func (ts *TrafficSimulator) generateBenignWebFlow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)  // Internal IP
	flow.DstIP = utils.RandomIP(false) // External IP
	flow.SrcPort = 30000 + utils.RandomInt(35535)
	flow.DstPort = 443 // HTTPS
	flow.Protocol = "TCP"
	flow.Duration = 100 + utils.RandomInt(5000) // 100ms to 5s
	flow.PacketCount = 10 + utils.RandomInt(200)
	flow.ByteCount = 500 + utils.RandomInt(50000)
	flow.ThreatClass = string(models.FlowTypeBenignWeb)
	
	// Add TLS data for HTTPS
	flow.TLSData = &models.TLSData{
		SNI:           "www.google.com",
		JA3:           "769,47-53,0-35-16,23-24,0-1",
		JA3S:          "771,49200,0-35",
		TLSVersion:    "TLS1.3",
		CipherSuites:  []string{"TLS_AES_256_GCM_SHA384"},
		CipherStrength: 256,
	}
}

func (ts *TrafficSimulator) generateBenignStreamingFlow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)
	flow.DstIP = utils.RandomIP(false)
	flow.SrcPort = 30000 + utils.RandomInt(35535)
	flow.DstPort = 443
	flow.Protocol = "TCP"
	flow.Duration = 10000 + utils.RandomInt(120000) // 10s to 2min
	flow.PacketCount = 500 + utils.RandomInt(5000)
	flow.ByteCount = 100000 + utils.RandomInt(10000000) // Large data transfer
	flow.ThreatClass = string(models.FlowTypeBenignStream)
	
	flow.TLSData = &models.TLSData{
		SNI:           "www.youtube.com",
		JA3:           "769,47-53,0-35-16,23-24,0-1",
		TLSVersion:    "TLS1.3",
		CipherStrength: 256,
	}
}

func (ts *TrafficSimulator) generateC2Flow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)
	flow.DstIP = utils.RandomIP(false)
	flow.SrcPort = 40000 + utils.RandomInt(20000)
	flow.DstPort = utils.RandomPort(false) // Non-standard port
	flow.Protocol = "TCP"
	flow.Duration = 30000 + utils.RandomInt(60000) // Long duration
	flow.PacketCount = 50 + utils.RandomInt(200)
	flow.ByteCount = 1000 + utils.RandomInt(10000)
	flow.ThreatClass = string(models.FlowTypeC2Traffic)
	
	// Suspicious TLS
	flow.TLSData = &models.TLSData{
		SNI:           fmt.Sprintf("%s.%s.com", utils.RandomString(8), utils.RandomString(5)),
		JA3:           utils.HashString(utils.RandomString(32))[:32],
		TLSVersion:    "TLS1.0", // Outdated
		CipherStrength: 128,      // Weak
	}
}

func (ts *TrafficSimulator) generateDataExfilFlow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)
	flow.DstIP = utils.RandomIP(false)
	flow.SrcPort = 35000 + utils.RandomInt(30000)
	flow.DstPort = 443
	flow.Protocol = "TCP"
	flow.Duration = 5000 + utils.RandomInt(30000)
	flow.PacketCount = 100 + utils.RandomInt(1000)
	flow.ByteCount = 50000 + utils.RandomInt(500000) // Large upload
	flow.ThreatClass = string(models.FlowTypeDataExfil)
	
	// Suspicious destination
	flow.TLSData = &models.TLSData{
		SNI:           "storage.suspicious-cloud.com",
		JA3:           utils.HashString("suspicious")[:32],
		TLSVersion:    "TLS1.2",
		CipherStrength: 256,
	}
}

func (ts *TrafficSimulator) generateTunnelFlow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)
	flow.DstIP = utils.RandomIP(false)
	flow.SrcPort = 50000 + utils.RandomInt(15535)
	flow.DstPort = 8080 // Proxy port
	flow.Protocol = "TCP"
	flow.Duration = 60000 + utils.RandomInt(180000) // Long tunnel session
	flow.PacketCount = 500 + utils.RandomInt(2000)
	flow.ByteCount = 10000 + utils.RandomInt(100000)
	flow.ThreatClass = string(models.FlowTypeTunnel)
}

func (ts *TrafficSimulator) generateMalwareFlow(flow *models.Flow) {
	flow.SrcIP = utils.RandomIP(true)
	flow.DstIP = utils.RandomIP(false)
	flow.SrcPort = 45000 + utils.RandomInt(20000)
	flow.DstPort = utils.RandomPort(false)
	flow.Protocol = utils.RandomProtocol()
	flow.Duration = 100 + utils.RandomInt(5000)
	flow.PacketCount = 20 + utils.RandomInt(100)
	flow.ByteCount = 500 + utils.RandomInt(5000)
	flow.ThreatClass = string(models.FlowTypeMalware)
	
	// Malware often uses weak or no encryption
	if rand.Float32() < 0.5 {
		flow.TLSData = &models.TLSData{
			SNI:           "", // No SNI
			TLSVersion:    "SSL3.0",
			CipherStrength: 40,
		}
	}
}

func (ts *TrafficSimulator) generatePacketSequence(flowType models.FlowType) []models.Packet {
	packets := make([]models.Packet, 0, 30)
	baseTime := time.Now()
	
	// Different patterns for different flow types
	var packetCount int
	switch flowType {
	case models.FlowTypeBenignWeb:
		packetCount = 10 + utils.RandomInt(20)
	case models.FlowTypeC2Traffic:
		packetCount = 15 + utils.RandomInt(15) // More regular
	case models.FlowTypeDataExfil:
		packetCount = 20 + utils.RandomInt(10) // Consistent large transfers
	default:
		packetCount = 5 + utils.RandomInt(25)
	}
	
	if packetCount > 30 {
		packetCount = 30 // Limit to first 30 packets
	}
	
	for i := 0; i < packetCount; i++ {
		packet := models.Packet{
			Timestamp: baseTime.Add(time.Duration(i*100+utils.RandomInt(500)) * time.Millisecond),
			Direction: "out",
		}
		
		// Alternate direction for bidirectional flows
		if i%3 == 1 {
			packet.Direction = "in"
		}
		
		// Size based on flow type and direction
		if packet.Direction == "out" {
			switch flowType {
			case models.FlowTypeDataExfil:
				packet.Size = 1000 + utils.RandomInt(500) // Large outbound
			case models.FlowTypeC2Traffic:
				packet.Size = 100 + utils.RandomInt(200) // Small commands
			default:
				packet.Size = 100 + utils.RandomInt(1400)
			}
		} else {
			switch flowType {
			case models.FlowTypeBenignStream:
				packet.Size = 1200 + utils.RandomInt(300) // Large inbound
			default:
				packet.Size = 50 + utils.RandomInt(500)
			}
		}
		
		packets = append(packets, packet)
	}
	
	return packets
}

func (ts *TrafficSimulator) addIdentityContext(flow *models.Flow, flowType models.FlowType) {
	// Add user and device context
	if flowType == models.FlowTypeBenignWeb || flowType == models.FlowTypeBenignStream {
		flow.UserID = fmt.Sprintf("user_%d", 1000+utils.RandomInt(100))
		flow.DeviceID = fmt.Sprintf("device_%d", 5000+utils.RandomInt(200))
		flow.MFAEnabled = rand.Float32() < 0.7 // 70% have MFA
	} else {
		// Suspicious flows might have compromised accounts
		flow.UserID = fmt.Sprintf("user_%d", 1000+utils.RandomInt(20)) // Smaller pool
		flow.DeviceID = fmt.Sprintf("device_%d", 5000+utils.RandomInt(50))
		flow.MFAEnabled = rand.Float32() < 0.3 // Less likely to have MFA
	}
}

func (ts *TrafficSimulator) generateGeoData(ip string, suspicious bool) *models.GeoData {
	geoMap := utils.GenerateGeoData(ip, suspicious)
	
	return &models.GeoData{
		Country:   geoMap["country"].(string),
		City:      geoMap["city"].(string),
		Latitude:  geoMap["latitude"].(float64),
		Longitude: geoMap["longitude"].(float64),
		ISP:       geoMap["isp"].(string),
		RiskLevel: geoMap["risk_level"].(string),
	}
}

func (ts *TrafficSimulator) Stop() {
	close(ts.stopCh)
	ts.nats.Close()
}

func main() {
	config := utils.LoadConfig()
	
	simulator, err := NewTrafficSimulator(config.NATSUrl, config.FlowGenerationRate)
	if err != nil {
		logrus.Fatalf("Failed to create traffic simulator: %v", err)
	}
	
	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		simulator.logger.Info("Received shutdown signal")
		simulator.Stop()
		os.Exit(0)
	}()
	
	// Start simulation
	simulator.Start()
}
