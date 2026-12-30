package model

import "time"

// APIConfig configures HTTP/REST/SSE management API listener, TLS, authentication, session tokens, and browser CORS.
type APIConfig struct {
	ListenAddr          string   `json:"listenAddr,omitempty" yaml:"listenAddr,omitempty" toml:"listenAddr,omitempty"`
	TLS                 bool     `json:"tls,omitempty" yaml:"tls,omitempty" toml:"tls,omitempty"`
	CertFile            string   `json:"certFile,omitempty" yaml:"certFile,omitempty" toml:"certFile,omitempty"`
	KeyFile             string   `json:"keyFile,omitempty" yaml:"keyFile,omitempty" toml:"keyFile,omitempty"`
	Username            string   `json:"username,omitempty" yaml:"username,omitempty" toml:"username,omitempty"`
	Password            string   `json:"password,omitempty" yaml:"password,omitempty" toml:"password,omitempty"`
	BearerToken         string   `json:"bearerToken,omitempty" yaml:"bearerToken,omitempty" toml:"bearerToken,omitempty"`
	SessionSecret       string   `json:"sessionSecret,omitempty" yaml:"sessionSecret,omitempty" toml:"sessionSecret,omitempty"`
	SessionTTLMinutes   int      `json:"sessionTtlMinutes,omitempty" yaml:"sessionTtlMinutes,omitempty" toml:"sessionTtlMinutes,omitempty"`
	SessionIdleMinutes  int      `json:"sessionIdleMinutes,omitempty" yaml:"sessionIdleMinutes,omitempty" toml:"sessionIdleMinutes,omitempty"`
	CORSOrigins         []string `json:"corsOrigins,omitempty" yaml:"corsOrigins,omitempty" toml:"corsOrigins,omitempty"`
	MetricsPublic       bool     `json:"metricsPublic,omitempty" yaml:"metricsPublic,omitempty" toml:"metricsPublic,omitempty"`
	AllowInsecureNoAuth bool     `json:"allowInsecureNoAuth,omitempty" yaml:"allowInsecureNoAuth,omitempty" toml:"allowInsecureNoAuth,omitempty"`
}

// RedactedClone returns a deep copy of ManagerConfig with secret fields masked for API display.
func (mc *ManagerConfig) RedactedClone() *ManagerConfig {
	if mc == nil {
		return nil
	}
	cp := *mc
	if cp.Key != "" {
		cp.Key = "***"
	}
	if mc.Identity != nil {
		idCopy := *mc.Identity
		if idCopy.ClusterToken != "" {
			idCopy.ClusterToken = "***"
		}
		cp.Identity = &idCopy
	}
	if mc.API != nil {
		apiCopy := *mc.API
		if apiCopy.Password != "" {
			apiCopy.Password = "***"
		}
		if apiCopy.BearerToken != "" {
			apiCopy.BearerToken = "***"
		}
		if apiCopy.SessionSecret != "" {
			apiCopy.SessionSecret = "***"
		}
		if len(mc.API.CORSOrigins) > 0 {
			apiCopy.CORSOrigins = append([]string(nil), mc.API.CORSOrigins...)
		}
		cp.API = &apiCopy
	}
	if mc.Cluster != nil {
		clCopy := *mc.Cluster
		if len(mc.Cluster.Listen) > 0 {
			clCopy.Listen = append([]ListenEndpointConfig(nil), mc.Cluster.Listen...)
		}
		if mc.Cluster.Capabilities != nil {
			capCopy := *mc.Cluster.Capabilities
			if mc.Cluster.Capabilities.Signal != nil {
				sc := *mc.Cluster.Capabilities.Signal
				if len(sc.AuxProbe) > 0 {
					sc.AuxProbe = append([]ListenEndpointConfig(nil), sc.AuxProbe...)
				}
				capCopy.Signal = &sc
			}
			if mc.Cluster.Capabilities.Relay != nil {
				rc := *mc.Cluster.Capabilities.Relay
				if len(rc.Listen) > 0 {
					rc.Listen = append([]ListenEndpointConfig(nil), rc.Listen...)
				}
				capCopy.Relay = &rc
			}
			clCopy.Capabilities = &capCopy
		}
		if mc.Cluster.Runtime != nil {
			rtCopy := CloneClusterRuntimeConfig(*mc.Cluster.Runtime)
			clCopy.Runtime = &rtCopy
		}
		cp.Cluster = &clCopy
	}
	return &cp
}

// APIError is the uniform JSON error envelope returned by all /api/v1/* endpoints.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return e.Code + ": " + e.Message
	}
	return e.Message
}

// EventType enumerates SSE event topics emitted by /api/v1/events.
type EventType string

const (
	EventMetrics  EventType = "metrics"
	EventInstance EventType = "instance"
	EventTunnel   EventType = "tunnel"
	EventGraph    EventType = "graph"
	EventCluster  EventType = "cluster"
)

// Event is a single real-time management event pushed over SSE or Go channels.
type Event struct {
	ID        uint64    `json:"id"`
	Type      EventType `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

// InstanceMetricsSample captures one instance's live counters and 1s byte rates.
type InstanceMetricsSample struct {
	ID            string `json:"id"`
	Path          string `json:"path"`
	State         string `json:"state"`
	InReadBytes   uint64 `json:"inReadBytes"`
	InWriteBytes  uint64 `json:"inWriteBytes"`
	InReadBps     uint64 `json:"inReadBps"`
	InWriteBps    uint64 `json:"inWriteBps"`
	OutReadBytes  uint64 `json:"outReadBytes"`
	OutWriteBytes uint64 `json:"outWriteBytes"`
	OutReadBps    uint64 `json:"outReadBps"`
	OutWriteBps   uint64 `json:"outWriteBps"`
}

// MetricsSnapshot is emitted periodically on the "metrics" SSE topic.
type MetricsSnapshot struct {
	Timestamp  time.Time               `json:"timestamp"`
	UptimeSec  int64                   `json:"uptimeSec"`
	Goroutines int                     `json:"goroutines"`
	MemAlloc   uint64                  `json:"memAlloc"`
	Instances  []InstanceMetricsSample `json:"instances"`
}

// InstanceEventData is emitted on the "instance" SSE topic when an instance transitions state.
type InstanceEventData struct {
	ID    string `json:"id"`
	Path  string `json:"path"`
	State string `json:"state"`
	Event string `json:"event"`
	Error string `json:"error,omitempty"`
}

// TunnelEventData is emitted on the "tunnel" SSE topic for peer path / NAT / RTT updates.
type TunnelEventData struct {
	LocalPeerID  string           `json:"localPeerId,omitempty"`
	SignalOnline bool             `json:"signalOnline"`
	LocalNAT     string           `json:"localNat,omitempty"`
	Peers        []DiagPeerStatus `json:"peers"`
}
