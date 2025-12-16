package messaging

import (
	"encoding/json"
	"fmt"
	"time"
	
	"github.com/nats-io/nats.go"
	"github.com/sirupsen/logrus"
)

// NATSClient wraps NATS connection and provides messaging utilities
type NATSClient struct {
	conn   *nats.Conn
	js     nats.JetStreamContext
	logger *logrus.Logger
}

// NewNATSClient creates a new NATS client
func NewNATSClient(url string, logger *logrus.Logger) (*NATSClient, error) {
	// Connect to NATS
	nc, err := nats.Connect(url,
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2*time.Second),
		nats.DisconnectErrHandler(func(nc *nats.Conn, err error) {
			if err != nil {
				logger.Errorf("NATS disconnected: %v", err)
			}
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			logger.Info("NATS reconnected")
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to NATS: %w", err)
	}
	
	// Create JetStream context for persistent messaging (optional)
	js, err := nc.JetStream()
	if err != nil {
		logger.Warnf("JetStream not available: %v", err)
		// Continue without JetStream
	}
	
	return &NATSClient{
		conn:   nc,
		js:     js,
		logger: logger,
	}, nil
}

// Publish publishes a message to a subject
func (n *NATSClient) Publish(subject string, data interface{}) error {
	msg, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal data: %w", err)
	}
	
	if err := n.conn.Publish(subject, msg); err != nil {
		return fmt.Errorf("failed to publish message: %w", err)
	}
	
	n.logger.Debugf("Published message to %s", subject)
	return nil
}

// PublishRequest publishes a request and waits for a response
func (n *NATSClient) PublishRequest(subject string, data interface{}, timeout time.Duration) ([]byte, error) {
	msg, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal data: %w", err)
	}
	
	reply, err := n.conn.Request(subject, msg, timeout)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	
	return reply.Data, nil
}

// Subscribe creates a subscription to a subject
func (n *NATSClient) Subscribe(subject string, handler func([]byte) error) (*nats.Subscription, error) {
	sub, err := n.conn.Subscribe(subject, func(msg *nats.Msg) {
		if err := handler(msg.Data); err != nil {
			n.logger.Errorf("Error handling message on %s: %v", subject, err)
		}
	})
	
	if err != nil {
		return nil, fmt.Errorf("failed to subscribe to %s: %w", subject, err)
	}
	
	n.logger.Infof("Subscribed to %s", subject)
	return sub, nil
}

// QueueSubscribe creates a queue subscription for load balancing
func (n *NATSClient) QueueSubscribe(subject, queue string, handler func([]byte) error) (*nats.Subscription, error) {
	sub, err := n.conn.QueueSubscribe(subject, queue, func(msg *nats.Msg) {
		if err := handler(msg.Data); err != nil {
			n.logger.Errorf("Error handling message on %s: %v", subject, err)
		}
	})
	
	if err != nil {
		return nil, fmt.Errorf("failed to queue subscribe to %s: %w", subject, err)
	}
	
	n.logger.Infof("Queue subscribed to %s with queue %s", subject, queue)
	return sub, nil
}

// SubscribeWithReply creates a subscription that can send replies
func (n *NATSClient) SubscribeWithReply(subject string, handler func([]byte) ([]byte, error)) (*nats.Subscription, error) {
	sub, err := n.conn.Subscribe(subject, func(msg *nats.Msg) {
		response, err := handler(msg.Data)
		if err != nil {
			n.logger.Errorf("Error handling request on %s: %v", subject, err)
			// Send error response
			errorResp := map[string]string{"error": err.Error()}
			if respData, _ := json.Marshal(errorResp); respData != nil {
				msg.Respond(respData)
			}
			return
		}
		
		if msg.Reply != "" && response != nil {
			if err := msg.Respond(response); err != nil {
				n.logger.Errorf("Failed to send reply: %v", err)
			}
		}
	})
	
	if err != nil {
		return nil, fmt.Errorf("failed to subscribe to %s: %w", subject, err)
	}
	
	n.logger.Infof("Subscribed with reply to %s", subject)
	return sub, nil
}

// CreateStream creates a JetStream stream (if JetStream is available)
func (n *NATSClient) CreateStream(name string, subjects []string) error {
	if n.js == nil {
		return fmt.Errorf("JetStream not available")
	}
	
	_, err := n.js.AddStream(&nats.StreamConfig{
		Name:      name,
		Subjects:  subjects,
		Retention: nats.LimitsPolicy,
		MaxAge:    24 * time.Hour,
		Storage:   nats.FileStorage,
		Replicas:  1,
	})
	
	if err != nil {
		return fmt.Errorf("failed to create stream %s: %w", name, err)
	}
	
	n.logger.Infof("Created JetStream stream: %s", name)
	return nil
}

// PublishAsync publishes a message asynchronously (if JetStream is available)
func (n *NATSClient) PublishAsync(subject string, data interface{}) error {
	if n.js == nil {
		// Fall back to regular publish
		return n.Publish(subject, data)
	}
	
	msg, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal data: %w", err)
	}
	
	_, err = n.js.PublishAsync(subject, msg)
	if err != nil {
		return fmt.Errorf("failed to publish async message: %w", err)
	}
	
	return nil
}

// Flush flushes any pending messages
func (n *NATSClient) Flush() error {
	return n.conn.Flush()
}

// FlushTimeout flushes with a timeout
func (n *NATSClient) FlushTimeout(timeout time.Duration) error {
	return n.conn.FlushTimeout(timeout)
}

// Close closes the NATS connection
func (n *NATSClient) Close() {
	n.conn.Close()
	n.logger.Info("NATS connection closed")
}

// IsConnected checks if the client is connected
func (n *NATSClient) IsConnected() bool {
	return n.conn.IsConnected()
}

// Stats returns connection statistics
func (n *NATSClient) Stats() nats.Statistics {
	return n.conn.Stats()
}

// Subjects for different message types
const (
	SubjectFlowsRaw       = "flows.raw"
	SubjectFlowsEnriched  = "flows.enriched"
	SubjectPolicyDecisions = "policy.decisions"
	SubjectAlerts         = "alerts"
	SubjectGraphAlerts    = "graph.alerts"
	SubjectMetrics        = "metrics"
	SubjectMLInference    = "ml.inference"
)
