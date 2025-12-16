package utils

import (
	"os"
	"strconv"
	"time"
)

// Config holds all configuration values
type Config struct {
	// NATS
	NATSUrl string
	
	// Redis
	RedisURL      string
	RedisPassword string
	
	// Neo4j
	Neo4jURL      string
	Neo4jUsername string
	Neo4jPassword string
	
	// SQLite
	SQLitePath string
	
	// ML Service
	MLInferenceURL string
	
	// API
	APIPort int
	
	// Flow Generation
	FlowGenerationRate int
	
	// Processing
	BatchSize int
	CacheTTL  time.Duration
	
	// Logging
	LogLevel string
}

// LoadConfig loads configuration from environment variables
func LoadConfig() *Config {
	return &Config{
		NATSUrl:            getEnv("NATS_URL", "nats://localhost:4222"),
		RedisURL:           getEnv("REDIS_URL", "localhost:6379"),
		RedisPassword:      getEnv("REDIS_PASSWORD", ""),
		Neo4jURL:           getEnv("NEO4J_URL", "bolt://localhost:7687"),
		Neo4jUsername:      getEnv("NEO4J_USERNAME", "neo4j"),
		Neo4jPassword:      getEnv("NEO4J_PASSWORD", "password"),
		SQLitePath:         getEnv("SQLITE_PATH", "./data/aegisforge.db"),
		MLInferenceURL:     getEnv("ML_INFERENCE_URL", "http://localhost:8001"),
		APIPort:            getEnvAsInt("API_PORT", 8080),
		FlowGenerationRate: getEnvAsInt("FLOW_GENERATION_RATE", 100),
		BatchSize:          getEnvAsInt("BATCH_SIZE", 32),
		CacheTTL:           time.Duration(getEnvAsInt("CACHE_TTL", 60)) * time.Second,
		LogLevel:           getEnv("LOG_LEVEL", "info"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := os.Getenv(key)
	if valueStr == "" {
		return defaultValue
	}
	if value, err := strconv.Atoi(valueStr); err == nil {
		return value
	}
	return defaultValue
}
