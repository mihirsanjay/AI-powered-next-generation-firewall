package models

import (
	"time"
)

// Flow represents a network flow with all enriched data
type Flow struct {
	ID          string    `json:"id"`
	FlowID      string    `json:"flow_id"`
	Timestamp   time.Time `json:"timestamp"`
	
	// 5-tuple
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	SrcPort     int       `json:"src_port"`
	DstPort     int       `json:"dst_port"`
	Protocol    string    `json:"protocol"`
	
	// Flow metrics
	Duration    int       `json:"duration_ms"`
	PacketCount int       `json:"packet_count"`
	ByteCount   int       `json:"byte_count"`
	
	// Packet sequence
	Packets     []Packet  `json:"packets,omitempty"`
	
	// TLS metadata
	TLSData     *TLSData  `json:"tls_data,omitempty"`
	
	// Enrichment data
	Features    []float32 `json:"features,omitempty"`
	ThreatClass string    `json:"threat_class,omitempty"`
	Confidence  float64   `json:"confidence,omitempty"`
	RiskScore   float64   `json:"risk_score,omitempty"`
	
	// Identity context
	UserID      string    `json:"user_id,omitempty"`
	DeviceID    string    `json:"device_id,omitempty"`
	MFAEnabled  bool      `json:"mfa_enabled"`
	
	// Geolocation
	SrcGeo      *GeoData  `json:"src_geo,omitempty"`
	DstGeo      *GeoData  `json:"dst_geo,omitempty"`
}

// Packet represents a single packet in a flow
type Packet struct {
	Timestamp   time.Time `json:"timestamp"`
	Size        int       `json:"size"`
	Direction   string    `json:"direction"` // "in" or "out"
	Flags       string    `json:"flags,omitempty"`
}

// TLSData contains TLS-specific metadata
type TLSData struct {
	SNI           string   `json:"sni,omitempty"`
	JA3           string   `json:"ja3,omitempty"`
	JA3S          string   `json:"ja3s,omitempty"`
	TLSVersion    string   `json:"tls_version,omitempty"`
	CipherSuites  []string `json:"cipher_suites,omitempty"`
	CipherStrength int     `json:"cipher_strength"`
}

// GeoData represents geographic location
type GeoData struct {
	Country     string  `json:"country"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ISP         string  `json:"isp,omitempty"`
	RiskLevel   string  `json:"risk_level"`
}

// FlowFeatures represents statistical features extracted from a flow
type FlowFeatures struct {
	FlowID              string    `json:"flow_id"`
	AvgPacketSize       float32   `json:"avg_packet_size"`
	StdPacketSize       float32   `json:"std_packet_size"`
	AvgIAT              float32   `json:"avg_iat"`        // Inter-arrival time
	StdIAT              float32   `json:"std_iat"`
	ByteRatio           float32   `json:"byte_ratio"`
	Burstiness          float32   `json:"burstiness"`
	Entropy             float32   `json:"entropy"`
	PacketRate          float32   `json:"packet_rate"`
	ByteRate            float32   `json:"byte_rate"`
	FlowDuration        float32   `json:"flow_duration"`
	TLSSuspicious       float32   `json:"tls_suspicious"`
	IdentityRisk        float32   `json:"identity_risk"`
	DevicePostureScore  float32   `json:"device_posture_score"`
	Vector              []float32 `json:"vector"`
}

// MLPrediction represents the ML inference result
type MLPrediction struct {
	FlowID         string             `json:"flow_id"`
	PredictedClass string             `json:"predicted_class"`
	Confidence     float64            `json:"confidence"`
	Probabilities  map[string]float64 `json:"probabilities"`
	Timestamp      time.Time          `json:"timestamp"`
}

// FlowType represents the type of traffic flow
type FlowType string

const (
	FlowTypeBenignWeb     FlowType = "benign_web"
	FlowTypeBenignStream  FlowType = "benign_streaming"
	FlowTypeC2Traffic     FlowType = "c2_traffic"
	FlowTypeDataExfil     FlowType = "data_exfil"
	FlowTypeTunnel        FlowType = "tunnel"
	FlowTypeMalware       FlowType = "malware"
)
