package utils

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"net"
	"strings"
	"time"
	
	"github.com/google/uuid"
)

// GenerateID generates a unique ID
func GenerateID(prefix string) string {
	return fmt.Sprintf("%s-%s", prefix, uuid.New().String())
}

// GenerateFlowID generates a unique flow ID based on 5-tuple
func GenerateFlowID(srcIP, dstIP string, srcPort, dstPort int, protocol string) string {
	data := fmt.Sprintf("%s:%d-%s:%d-%s-%d", 
		srcIP, srcPort, dstIP, dstPort, protocol, time.Now().Unix())
	hash := md5.Sum([]byte(data))
	return hex.EncodeToString(hash[:])
}

// HashString generates an MD5 hash of a string
func HashString(s string) string {
	hash := md5.Sum([]byte(s))
	return hex.EncodeToString(hash[:])
}

// RandomIP generates a random IP address
func RandomIP(private bool) string {
	if private {
		// Generate private IP (10.x.x.x, 172.16-31.x.x, or 192.168.x.x)
		switch RandomInt(3) {
		case 0:
			return fmt.Sprintf("10.%d.%d.%d", RandomInt(256), RandomInt(256), RandomInt(256))
		case 1:
			return fmt.Sprintf("172.%d.%d.%d", 16+RandomInt(16), RandomInt(256), RandomInt(256))
		default:
			return fmt.Sprintf("192.168.%d.%d", RandomInt(256), RandomInt(256))
		}
	}
	// Generate public IP (avoiding reserved ranges)
	for {
		ip := fmt.Sprintf("%d.%d.%d.%d", 
			1+RandomInt(223), RandomInt(256), RandomInt(256), RandomInt(256))
		if !isReservedIP(ip) {
			return ip
		}
	}
}

// isReservedIP checks if an IP is in a reserved range
func isReservedIP(ip string) bool {
	reserved := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}
	
	parsedIP := net.ParseIP(ip)
	for _, cidr := range reserved {
		_, network, _ := net.ParseCIDR(cidr)
		if network != nil && network.Contains(parsedIP) {
			return true
		}
	}
	return false
}

// RandomInt generates a random integer up to max (exclusive)
func RandomInt(max int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(max)))
	return int(n.Int64())
}

// RandomFloat generates a random float between min and max
func RandomFloat(min, max float64) float64 {
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	ratio := float64(n.Int64()) / 1000000.0
	return min + ratio*(max-min)
}

// RandomPort generates a random port number
func RandomPort(wellKnown bool) int {
	if wellKnown {
		ports := []int{80, 443, 22, 21, 25, 53, 110, 143, 3306, 5432, 6379, 27017, 8080, 8443}
		return ports[RandomInt(len(ports))]
	}
	return 1024 + RandomInt(64511) // Dynamic/private ports
}

// RandomProtocol generates a random protocol
func RandomProtocol() string {
	protocols := []string{"TCP", "UDP", "ICMP"}
	weights := []int{70, 25, 5} // TCP is most common
	
	total := 0
	for _, w := range weights {
		total += w
	}
	
	r := RandomInt(total)
	cumulative := 0
	for i, w := range weights {
		cumulative += w
		if r < cumulative {
			return protocols[i]
		}
	}
	return "TCP"
}

// GenerateTLSData generates mock TLS metadata
func GenerateTLSData(suspicious bool) map[string]interface{} {
	data := make(map[string]interface{})
	
	if suspicious {
		// Suspicious TLS patterns
		data["sni"] = fmt.Sprintf("%s.%s.com", RandomString(8), RandomString(5))
		data["ja3"] = HashString(RandomString(32))[:32]
		data["ja3s"] = HashString(RandomString(32))[:32]
		data["tls_version"] = "TLS1.0" // Outdated version
		data["cipher_suites"] = []string{"TLS_RSA_WITH_RC4_128_SHA"} // Weak cipher
		data["cipher_strength"] = 40
	} else {
		// Normal TLS patterns
		domains := []string{"google.com", "microsoft.com", "amazon.com", "cloudflare.com", "github.com"}
		data["sni"] = domains[RandomInt(len(domains))]
		data["ja3"] = "769,47-53,0-35-16,23-24,0-1" // Common browser fingerprint
		data["ja3s"] = "771,49200,0-35"
		data["tls_version"] = "TLS1.3"
		data["cipher_suites"] = []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
		data["cipher_strength"] = 256
	}
	
	return data
}

// RandomString generates a random alphanumeric string
func RandomString(length int) string {
	chars := "abcdefghijklmnopqrstuvwxyz0123456789"
	result := make([]byte, length)
	for i := range result {
		result[i] = chars[RandomInt(len(chars))]
	}
	return string(result)
}

// CalculateEntropy calculates Shannon entropy of data
func CalculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	
	frequency := make(map[byte]int)
	for _, b := range data {
		frequency[b]++
	}
	
	var entropy float64
	dataLen := float64(len(data))
	
	for _, count := range frequency {
		if count > 0 {
			probability := float64(count) / dataLen
			entropy -= probability * math.Log2(probability)
		}
	}
	
	return entropy
}

// CalculateStandardDeviation calculates standard deviation
func CalculateStandardDeviation(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	
	// Calculate mean
	var sum float64
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(len(values))
	
	// Calculate variance
	var variance float64
	for _, v := range values {
		diff := v - mean
		variance += diff * diff
	}
	variance /= float64(len(values))
	
	return math.Sqrt(variance)
}

// GetSeverityFromScore converts risk score to severity level
func GetSeverityFromScore(score float64) string {
	switch {
	case score >= 80:
		return "CRITICAL"
	case score >= 60:
		return "HIGH"
	case score >= 40:
		return "MEDIUM"
	case score >= 20:
		return "LOW"
	default:
		return "INFO"
	}
}

// ParseDuration parses a duration string with support for various formats
func ParseDuration(s string) (time.Duration, error) {
	// Support formats like "1h", "24h", "7d"
	s = strings.TrimSpace(strings.ToLower(s))
	
	if strings.HasSuffix(s, "d") {
		days := strings.TrimSuffix(s, "d")
		hours := fmt.Sprintf("%sh", days)
		multiplier := 24
		
		var baseHours int
		fmt.Sscanf(hours, "%dh", &baseHours)
		return time.Duration(baseHours*multiplier) * time.Hour, nil
	}
	
	return time.ParseDuration(s)
}

// MinInt returns the minimum of two integers
func MinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// MaxInt returns the maximum of two integers
func MaxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// GenerateGeoData generates mock geolocation data
func GenerateGeoData(ip string, suspicious bool) map[string]interface{} {
	geo := make(map[string]interface{})
	
	if strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "172.") {
		// Internal IP
		geo["country"] = "Internal"
		geo["city"] = "Local Network"
		geo["latitude"] = 0.0
		geo["longitude"] = 0.0
		geo["isp"] = "Internal Network"
		geo["risk_level"] = "LOW"
	} else if suspicious {
		// Suspicious locations
		countries := []string{"RU", "CN", "KP", "IR"}
		geo["country"] = countries[RandomInt(len(countries))]
		geo["city"] = "Unknown"
		geo["latitude"] = RandomFloat(-90, 90)
		geo["longitude"] = RandomFloat(-180, 180)
		geo["isp"] = "Unknown ISP"
		geo["risk_level"] = "HIGH"
	} else {
		// Normal locations
		locations := []struct {
			country string
			city    string
			lat     float64
			lon     float64
		}{
			{"US", "New York", 40.7128, -74.0060},
			{"GB", "London", 51.5074, -0.1278},
			{"DE", "Berlin", 52.5200, 13.4050},
			{"IN", "Mumbai", 19.0760, 72.8777},
			{"JP", "Tokyo", 35.6762, 139.6503},
		}
		
		loc := locations[RandomInt(len(locations))]
		geo["country"] = loc.country
		geo["city"] = loc.city
		geo["latitude"] = loc.lat
		geo["longitude"] = loc.lon
		geo["isp"] = fmt.Sprintf("%s Telecom", loc.country)
		geo["risk_level"] = "LOW"
	}
	
	return geo
}
