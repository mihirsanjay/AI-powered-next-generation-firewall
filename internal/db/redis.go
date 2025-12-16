package db

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
	
	"github.com/redis/go-redis/v9"
)

// RedisCache handles all Redis caching operations
type RedisCache struct {
	client *redis.Client
	ctx    context.Context
}

// NewRedisCache creates a new Redis connection
func NewRedisCache(addr, password string) (*RedisCache, error) {
	client := redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     password,
		DB:           0,
		MaxRetries:   3,
		PoolSize:     10,
		MinIdleConns: 5,
	})
	
	ctx := context.Background()
	
	// Test connection
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}
	
	return &RedisCache{
		client: client,
		ctx:    ctx,
	}, nil
}

// SetPolicyDecision caches a policy decision
func (r *RedisCache) SetPolicyDecision(flowID string, decision interface{}, ttl time.Duration) error {
	data, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	
	key := fmt.Sprintf("policy:decision:%s", flowID)
	return r.client.Set(r.ctx, key, data, ttl).Err()
}

// GetPolicyDecision retrieves a cached policy decision
func (r *RedisCache) GetPolicyDecision(flowID string) ([]byte, error) {
	key := fmt.Sprintf("policy:decision:%s", flowID)
	data, err := r.client.Get(r.ctx, key).Bytes()
	if err == redis.Nil {
		return nil, nil // Cache miss
	}
	return data, err
}

// SetMetric stores a metric value
func (r *RedisCache) SetMetric(name string, value float64) error {
	key := fmt.Sprintf("metric:%s", name)
	return r.client.Set(r.ctx, key, value, 5*time.Second).Err()
}

// GetMetric retrieves a metric value
func (r *RedisCache) GetMetric(name string) (float64, error) {
	key := fmt.Sprintf("metric:%s", name)
	return r.client.Get(r.ctx, key).Float64()
}

// IncrementMetric atomically increments a metric
func (r *RedisCache) IncrementMetric(name string) error {
	key := fmt.Sprintf("metric:counter:%s", name)
	return r.client.Incr(r.ctx, key).Err()
}

// SetRealtimeMetrics stores realtime metrics as a hash
func (r *RedisCache) SetRealtimeMetrics(metrics map[string]interface{}) error {
	data := make(map[string]interface{})
	for k, v := range metrics {
		data[k] = fmt.Sprintf("%v", v)
	}
	return r.client.HSet(r.ctx, "metrics:realtime", data).Err()
}

// GetRealtimeMetrics retrieves all realtime metrics
func (r *RedisCache) GetRealtimeMetrics() (map[string]string, error) {
	return r.client.HGetAll(r.ctx, "metrics:realtime").Result()
}

// PublishAlert publishes an alert to a Redis pub/sub channel
func (r *RedisCache) PublishAlert(alert interface{}) error {
	data, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	return r.client.Publish(r.ctx, "alerts:new", data).Err()
}

// SubscribeAlerts subscribes to new alerts
func (r *RedisCache) SubscribeAlerts() *redis.PubSub {
	return r.client.Subscribe(r.ctx, "alerts:new")
}

// RateLimitCheck checks if an IP has exceeded rate limits
func (r *RedisCache) RateLimitCheck(ip string, limit int, window time.Duration) (bool, error) {
	key := fmt.Sprintf("ratelimit:%s", ip)
	
	// Use sliding window with Redis
	pipe := r.client.Pipeline()
	now := time.Now().Unix()
	windowStart := now - int64(window.Seconds())
	
	// Remove old entries
	pipe.ZRemRangeByScore(r.ctx, key, "0", fmt.Sprintf("%d", windowStart))
	
	// Add current request
	pipe.ZAdd(r.ctx, key, redis.Z{Score: float64(now), Member: now})
	
	// Count requests in window
	pipe.ZCard(r.ctx, key)
	
	// Set expiry
	pipe.Expire(r.ctx, key, window)
	
	cmds, err := pipe.Exec(r.ctx)
	if err != nil {
		return false, err
	}
	
	// Get count from ZCard command (3rd command)
	count := cmds[2].(*redis.IntCmd).Val()
	
	return count > int64(limit), nil
}

// CacheFlow caches flow data temporarily for deduplication
func (r *RedisCache) CacheFlow(flowID string, flow interface{}, ttl time.Duration) error {
	data, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	
	key := fmt.Sprintf("flow:%s", flowID)
	return r.client.Set(r.ctx, key, data, ttl).Err()
}

// FlowExists checks if a flow already exists in cache
func (r *RedisCache) FlowExists(flowID string) (bool, error) {
	key := fmt.Sprintf("flow:%s", flowID)
	exists, err := r.client.Exists(r.ctx, key).Result()
	return exists > 0, err
}

// SetAlertDedup sets a deduplication key for an alert
func (r *RedisCache) SetAlertDedup(alertHash string, ttl time.Duration) error {
	key := fmt.Sprintf("alert:dedup:%s", alertHash)
	return r.client.Set(r.ctx, key, "1", ttl).Err()
}

// AlertDedupExists checks if an alert deduplication key exists
func (r *RedisCache) AlertDedupExists(alertHash string) (bool, error) {
	key := fmt.Sprintf("alert:dedup:%s", alertHash)
	exists, err := r.client.Exists(r.ctx, key).Result()
	return exists > 0, err
}

// StoreSessionData stores user session data
func (r *RedisCache) StoreSessionData(sessionID string, data interface{}, ttl time.Duration) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return err
	}
	
	key := fmt.Sprintf("session:%s", sessionID)
	return r.client.Set(r.ctx, key, jsonData, ttl).Err()
}

// GetSessionData retrieves user session data
func (r *RedisCache) GetSessionData(sessionID string) ([]byte, error) {
	key := fmt.Sprintf("session:%s", sessionID)
	return r.client.Get(r.ctx, key).Bytes()
}

// AddToList adds an item to a Redis list
func (r *RedisCache) AddToList(listName string, data interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return r.client.LPush(r.ctx, listName, jsonData).Err()
}

// GetFromList retrieves items from a Redis list
func (r *RedisCache) GetFromList(listName string, count int64) ([]string, error) {
	return r.client.LRange(r.ctx, listName, 0, count-1).Result()
}

// SetHash sets multiple field-value pairs in a hash
func (r *RedisCache) SetHash(key string, fields map[string]interface{}) error {
	return r.client.HSet(r.ctx, key, fields).Err()
}

// GetHash gets all field-value pairs from a hash
func (r *RedisCache) GetHash(key string) (map[string]string, error) {
	return r.client.HGetAll(r.ctx, key).Result()
}

// Close closes the Redis connection
func (r *RedisCache) Close() error {
	return r.client.Close()
}
