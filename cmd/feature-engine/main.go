package main

import (
	"encoding/json"
	"math"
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

type FeatureExtractor struct {
	nats   *messaging.NATSClient
	logger *logrus.Logger
	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewFeatureExtractor(natsURL string) (*FeatureExtractor, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&logrus.JSONFormatter{})
	
	natsClient, err := messaging.NewNATSClient(natsURL, logger)
	if err != nil {
		return nil, err
	}
	
	return &FeatureExtractor{
		nats:   natsClient,
		logger: logger,
		stopCh: make(chan struct{}),
	}, nil
}

func (fe *FeatureExtractor) Start() error {
	fe.logger.Info("Starting feature extraction engine")
	
	// Subscribe to raw flows
	sub, err := fe.nats.Subscribe(messaging.SubjectFlowsRaw, fe.processFlow)
	if err != nil {
		return err
	}
	defer sub.Unsubscribe()
	
	// Wait for shutdown
	<-fe.stopCh
	fe.wg.Wait()
	return nil
}

func (fe *FeatureExtractor) processFlow(data []byte) error {
	var flow models.Flow
	if err := json.Unmarshal(data, &flow); err != nil {
		fe.logger.Errorf("Failed to unmarshal flow: %v", err)
		return err
	}
	
	// Extract features
	features := fe.extractFeatures(&flow)
	
	// Add features to flow
	flow.Features = features.Vector
	
	// Calculate initial risk scores
	flow.RiskScore = fe.calculateInitialRisk(&flow, features)
	
	// Publish enriched flow
	if err := fe.nats.Publish(messaging.SubjectFlowsEnriched, flow); err != nil {
		fe.logger.Errorf("Failed to publish enriched flow: %v", err)
		return err
	}
	
	fe.logger.Debugf("Processed flow %s with %d features", flow.FlowID, len(features.Vector))
	return nil
}

func (fe *FeatureExtractor) extractFeatures(flow *models.Flow) *models.FlowFeatures {
	features := &models.FlowFeatures{
		FlowID: flow.FlowID,
	}
	
	// Statistical features from packets
	if len(flow.Packets) > 0 {
		fe.extractPacketFeatures(flow.Packets, features)
	}
	
	// Flow-level features
	features.FlowDuration = float32(flow.Duration)
	if flow.Duration > 0 {
		features.PacketRate = float32(flow.PacketCount) / (float32(flow.Duration) / 1000.0)
		features.ByteRate = float32(flow.ByteCount) / (float32(flow.Duration) / 1000.0)
	}
	
	// Byte ratio (upload/download ratio)
	var inBytes, outBytes int
	for _, pkt := range flow.Packets {
		if pkt.Direction == "in" {
			inBytes += pkt.Size
		} else {
			outBytes += pkt.Size
		}
	}
	if inBytes > 0 {
		features.ByteRatio = float32(outBytes) / float32(inBytes)
	} else {
		features.ByteRatio = float32(outBytes)
	}
	
	// TLS features
	if flow.TLSData != nil {
		features.TLSSuspicious = fe.evaluateTLSSuspicion(flow.TLSData)
	}
	
	// Identity and device features
	features.IdentityRisk = fe.calculateIdentityRisk(flow)
	features.DevicePostureScore = fe.calculateDevicePosture(flow)
	
	// Calculate entropy
	features.Entropy = fe.calculateFlowEntropy(flow)
	
	// Create feature vector for ML (normalized)
	features.Vector = fe.createFeatureVector(features)
	
	return features
}

func (fe *FeatureExtractor) extractPacketFeatures(packets []models.Packet, features *models.FlowFeatures) {
	if len(packets) == 0 {
		return
	}
	
	// Calculate packet sizes statistics
	sizes := make([]float64, len(packets))
	for i, pkt := range packets {
		sizes[i] = float64(pkt.Size)
	}
	
	features.AvgPacketSize = float32(fe.mean(sizes))
	features.StdPacketSize = float32(fe.stdDev(sizes))
	
	// Calculate inter-arrival times (IAT)
	if len(packets) > 1 {
		iats := make([]float64, len(packets)-1)
		for i := 1; i < len(packets); i++ {
			iat := packets[i].Timestamp.Sub(packets[i-1].Timestamp).Milliseconds()
			iats[i-1] = float64(iat)
		}
		
		features.AvgIAT = float32(fe.mean(iats))
		features.StdIAT = float32(fe.stdDev(iats))
		
		// Calculate burstiness (coefficient of variation of IAT)
		if features.AvgIAT > 0 {
			features.Burstiness = features.StdIAT / features.AvgIAT
		}
	}
}

func (fe *FeatureExtractor) evaluateTLSSuspicion(tls *models.TLSData) float32 {
	suspicionScore := float32(0.0)
	
	// Check TLS version
	switch tls.TLSVersion {
	case "SSL2.0", "SSL3.0", "TLS1.0":
		suspicionScore += 0.4 // Very outdated
	case "TLS1.1":
		suspicionScore += 0.2 // Outdated
	case "TLS1.2":
		suspicionScore += 0.0 // Acceptable
	case "TLS1.3":
		suspicionScore -= 0.1 // Good
	default:
		suspicionScore += 0.3 // Unknown
	}
	
	// Check cipher strength
	if tls.CipherStrength < 128 {
		suspicionScore += 0.4 // Weak encryption
	} else if tls.CipherStrength < 256 {
		suspicionScore += 0.1
	}
	
	// Check SNI
	if tls.SNI == "" {
		suspicionScore += 0.2 // No SNI
	} else if fe.isSuspiciousSNI(tls.SNI) {
		suspicionScore += 0.3
	}
	
	// Check JA3 fingerprint
	if tls.JA3 != "" && fe.isRareJA3(tls.JA3) {
		suspicionScore += 0.2
	}
	
	// Normalize to [0, 1]
	if suspicionScore < 0 {
		suspicionScore = 0
	} else if suspicionScore > 1 {
		suspicionScore = 1
	}
	
	return suspicionScore
}

func (fe *FeatureExtractor) isSuspiciousSNI(sni string) bool {
	// Check for DGA-like domains
	if len(sni) > 30 {
		return true
	}
	
	// Check for suspicious patterns
	suspiciousPatterns := []string{
		".tk", ".ml", ".ga", ".cf", // Free TLDs often used maliciously
		"dyndns", "no-ip", "ddns",   // Dynamic DNS
	}
	
	for _, pattern := range suspiciousPatterns {
		if len(sni) >= len(pattern) && sni[len(sni)-len(pattern):] == pattern {
			return true
		}
	}
	
	// Check for high entropy (DGA detection)
	entropy := utils.CalculateEntropy([]byte(sni))
	return entropy > 4.0
}

func (fe *FeatureExtractor) isRareJA3(ja3 string) bool {
	// In production, this would check against a database of known JA3 hashes
	// For now, we'll use a simple heuristic
	commonJA3s := []string{
		"769,47-53,0-35-16,23-24,0-1", // Chrome
		"771,49200,0-35",               // Firefox
	}
	
	for _, common := range commonJA3s {
		if ja3 == common {
			return false
		}
	}
	return true
}

func (fe *FeatureExtractor) calculateIdentityRisk(flow models.Flow) float32 {
	risk := float32(0.0)
	
	// MFA status
	if !flow.MFAEnabled {
		risk += 0.3
	}
	
	// Geo anomaly (simplified)
	if flow.DstGeo != nil && flow.DstGeo.RiskLevel == "HIGH" {
		risk += 0.3
	}
	
	// Time-based anomaly (accessing resources at unusual hours)
	hour := time.Now().Hour()
	if hour >= 0 && hour <= 6 {
		risk += 0.2 // Late night activity
	}
	
	// User behavior (simplified - in production would check against baseline)
	if flow.UserID == "" {
		risk += 0.2 // No user context
	}
	
	// Normalize
	if risk > 1.0 {
		risk = 1.0
	}
	
	return risk
}

func (fe *FeatureExtractor) calculateDevicePosture(flow models.Flow) float32 {
	// Simplified device posture calculation
	posture := float32(1.0) // Start with good posture
	
	// Check device ID
	if flow.DeviceID == "" {
		posture -= 0.3 // Unknown device
	}
	
	// Simulate patch status (random for demo)
	daysSincePatch := utils.RandomInt(60)
	if daysSincePatch > 30 {
		posture -= 0.3
	} else if daysSincePatch > 14 {
		posture -= 0.1
	}
	
	// Simulate antivirus status
	if utils.RandomFloat(0, 1) < 0.1 { // 10% chance of no antivirus
		posture -= 0.4
	}
	
	if posture < 0 {
		posture = 0
	}
	
	return posture
}

func (fe *FeatureExtractor) calculateFlowEntropy(flow *models.Flow) float32 {
	// Calculate entropy based on packet sizes
	if len(flow.Packets) == 0 {
		return 0
	}
	
	// Create byte frequency distribution
	sizeMap := make(map[int]int)
	for _, pkt := range flow.Packets {
		sizeMap[pkt.Size]++
	}
	
	// Calculate Shannon entropy
	totalPackets := float64(len(flow.Packets))
	entropy := float64(0)
	
	for _, count := range sizeMap {
		if count > 0 {
			probability := float64(count) / totalPackets
			entropy -= probability * math.Log2(probability)
		}
	}
	
	return float32(entropy)
}

func (fe *FeatureExtractor) createFeatureVector(features *models.FlowFeatures) []float32 {
	// Create normalized feature vector for ML model
	vector := make([]float32, 0, 30)
	
	// Normalize and add features
	vector = append(vector, fe.normalize(features.AvgPacketSize, 0, 1500))
	vector = append(vector, fe.normalize(features.StdPacketSize, 0, 500))
	vector = append(vector, fe.normalize(features.AvgIAT, 0, 1000))
	vector = append(vector, fe.normalize(features.StdIAT, 0, 500))
	vector = append(vector, fe.normalizeLog(features.ByteRatio))
	vector = append(vector, features.Burstiness)
	vector = append(vector, features.Entropy/8.0) // Normalize entropy
	vector = append(vector, fe.normalize(features.PacketRate, 0, 100))
	vector = append(vector, fe.normalize(features.ByteRate, 0, 10000))
	vector = append(vector, fe.normalize(features.FlowDuration, 0, 60000))
	vector = append(vector, features.TLSSuspicious)
	vector = append(vector, features.IdentityRisk)
	vector = append(vector, features.DevicePostureScore)
	
	// Pad with zeros to reach desired size (30 features)
	for len(vector) < 30 {
		vector = append(vector, 0)
	}
	
	return vector
}

func (fe *FeatureExtractor) calculateInitialRisk(flow *models.Flow, features *models.FlowFeatures) float64 {
	risk := float64(0.0)
	
	// Weight different risk factors
	weights := map[string]float64{
		"tls":      0.2,
		"identity": 0.2,
		"device":   0.1,
		"behavior": 0.3,
		"geo":      0.2,
	}
	
	// TLS risk
	risk += float64(features.TLSSuspicious) * weights["tls"]
	
	// Identity risk
	risk += float64(features.IdentityRisk) * weights["identity"]
	
	// Device risk (inverted posture score)
	risk += float64(1.0-features.DevicePostureScore) * weights["device"]
	
	// Behavioral risk (based on flow characteristics)
	behaviorRisk := float64(0.0)
	
	// Long connections to external IPs
	if flow.Duration > 30000 && flow.DstGeo != nil && flow.DstGeo.Country != "Internal" {
		behaviorRisk += 0.3
	}
	
	// High data transfer
	if features.ByteRatio > 10 { // Much more upload than download
		behaviorRisk += 0.4
	}
	
	// Unusual ports
	if flow.DstPort > 10000 && flow.DstPort != 443 && flow.DstPort != 8080 && flow.DstPort != 8443 {
		behaviorRisk += 0.3
	}
	
	risk += math.Min(behaviorRisk, 1.0) * weights["behavior"]
	
	// Geographic risk
	if flow.DstGeo != nil && flow.DstGeo.RiskLevel == "HIGH" {
		risk += 1.0 * weights["geo"]
	}
	
	// Convert to 0-100 scale
	return math.Min(risk*100, 100)
}

// Statistical helper functions
func (fe *FeatureExtractor) mean(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sum := float64(0)
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

func (fe *FeatureExtractor) stdDev(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	
	mean := fe.mean(values)
	variance := float64(0)
	for _, v := range values {
		diff := v - mean
		variance += diff * diff
	}
	variance /= float64(len(values))
	
	return math.Sqrt(variance)
}

func (fe *FeatureExtractor) normalize(value, min, max float32) float32 {
	if max <= min {
		return 0
	}
	normalized := (value - min) / (max - min)
	if normalized < 0 {
		return 0
	}
	if normalized > 1 {
		return 1
	}
	return normalized
}

func (fe *FeatureExtractor) normalizeLog(value float32) float32 {
	// Log normalization for skewed features
	if value <= 0 {
		return 0
	}
	return float32(math.Log1p(float64(value)) / math.Log1p(100))
}

func (fe *FeatureExtractor) Stop() {
	close(fe.stopCh)
	fe.wg.Wait()
	fe.nats.Close()
}

func main() {
	config := utils.LoadConfig()
	
	extractor, err := NewFeatureExtractor(config.NATSUrl)
	if err != nil {
		logrus.Fatalf("Failed to create feature extractor: %v", err)
	}
	
	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	go func() {
		<-sigChan
		extractor.logger.Info("Received shutdown signal")
		extractor.Stop()
		os.Exit(0)
	}()
	
	// Start processing
	if err := extractor.Start(); err != nil {
		logrus.Fatalf("Feature extractor failed: %v", err)
	}
}
