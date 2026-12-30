package model

import (
	"time"

	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

type ManagerView struct {
	WorkDir     string        `json:"workDir"`
	LinkMode    string        `json:"linkMode"`
	WorkKey     string        `json:"workKey"`
	WorkAddress string        `json:"workAddress"`
	WorkLife    time.Duration `json:"workLife"`
	WorkStart   time.Time     `json:"workStart"`

	EditCount map[ConfigTag]int `json:"editCount"`

	InMonitor  *netutil.MonitorInfo `json:"inMonitor"`
	OutMonitor *netutil.MonitorInfo `json:"outMonitor"`

	LinkCount    map[string]uint64 `json:"linkCount"`
	SessionCount map[string]uint64 `json:"sessionCount"`
	EngineCount  map[string]uint64 `json:"engineCount,omitempty"`
}

// TransportStatusView summarizes one "nexxara" transport backend attached to a v2 instance.
type TransportStatusView struct {
	Name       string            `json:"name" yaml:"name" toml:"name"`
	Type       string            `json:"type" yaml:"type" toml:"type"`
	LocalPeer  string            `json:"localPeer,omitempty" yaml:"localPeer,omitempty" toml:"localPeer,omitempty"`
	ActivePath string            `json:"activePath,omitempty" yaml:"activePath,omitempty" toml:"activePath,omitempty"`
	LocalNAT   string            `json:"localNat,omitempty" yaml:"localNat,omitempty" toml:"localNat,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty" toml:"metadata,omitempty"`
}

type ViewManagerLinkUnit struct {
	Id         string    `json:"id"`
	InstanceId string    `json:"instanceId,omitempty"`
	Path       string    `json:"path"`
	Engine     string    `json:"engine,omitempty"`
	State      string    `json:"state"`
	Cmd        string    `json:"cmd"`
	Preview    string    `json:"preview"`
	LastEvent  string    `json:"lastEvent,omitempty"`
	LastError  string    `json:"lastError,omitempty"`
	CreatedAt  time.Time `json:"createdAt,omitempty"`
	UpdatedAt  time.Time `json:"updatedAt,omitempty"`

	InMonitor  *netutil.MonitorInfo `json:"inMonitor"`
	OutMonitor *netutil.MonitorInfo `json:"outMonitor"`

	Session      map[uint64]string     `json:"session"`
	SessionCount map[string]uint64     `json:"sessionCount,omitempty"`
	Transports   []TransportStatusView `json:"transports,omitempty"`
}

type SessionView struct {
	Id         uint64            `json:"id"`
	Status     string            `json:"status"`
	Error      string            `json:"error,omitempty"`
	LastEvent  string            `json:"lastEvent,omitempty"`
	CreatedAt  time.Time         `json:"createdAt,omitempty"`
	UpdatedAt  time.Time         `json:"updatedAt,omitempty"`
	EndedAt    time.Time         `json:"endedAt,omitempty"`
	Request    *SessionCallView  `json:"request"`
	Response   *SessionCallView  `json:"response"`
	InBound    *SessionBoundView `json:"inbound"`
	OutBound   *SessionBoundView `json:"outbound"`
	Router     []string          `json:"router"`
	Middleware []string          `json:"middleware"`
}

type SessionCallView struct {
	Call  string            `json:"call"`
	Token map[string]string `json:"token"`

	Monitor netutil.MonitorInfo `json:"monitor"`
}

type SessionBoundView struct {
	IsPassive bool              `json:"isPassive"`
	Name      string            `json:"name"`
	Tag       map[string]string `json:"tag"`
}

// ValidateIssue describes one issue reported during configuration validation.
type ValidateIssue struct {
	Level   string `json:"level" yaml:"level" toml:"level"`
	Path    string `json:"path" yaml:"path" toml:"path"`
	Tag     string `json:"tag,omitempty" yaml:"tag,omitempty" toml:"tag,omitempty"`
	Field   string `json:"field,omitempty" yaml:"field,omitempty" toml:"field,omitempty"`
	Line    int    `json:"line,omitempty" yaml:"line,omitempty" toml:"line,omitempty"`
	Column  int    `json:"column,omitempty" yaml:"column,omitempty" toml:"column,omitempty"`
	Message string `json:"message" yaml:"message" toml:"message"`
}

// ValidateResult summarizes the outcome of configuration validation.
type ValidateResult struct {
	OK     bool            `json:"ok" yaml:"ok" toml:"ok"`
	Scope  string          `json:"scope" yaml:"scope" toml:"scope"`
	Issues []ValidateIssue `json:"issues,omitempty" yaml:"issues,omitempty" toml:"issues,omitempty"`
}

// UnusedConfigsView lists disabled or unreferenced service configuration files.
type UnusedConfigsView struct {
	Service []string `json:"service,omitempty" yaml:"service,omitempty" toml:"service,omitempty"`
}

// ReloadActionResult records the outcome of one action taken during reload.
type ReloadActionResult struct {
	Path    string `json:"path" yaml:"path" toml:"path"`
	Action  string `json:"action" yaml:"action" toml:"action"`
	OK      bool   `json:"ok" yaml:"ok" toml:"ok"`
	Message string `json:"message,omitempty" yaml:"message,omitempty" toml:"message,omitempty"`
}

// ReloadResult summarizes the diff actions performed by the latest manager reload.
type ReloadResult struct {
	Actions []ReloadActionResult `json:"actions" yaml:"actions" toml:"actions"`
}

// DiagPeerStatus captures live path and cutover metrics toward one remote peer.
type DiagPeerStatus struct {
	PeerID             string `json:"peerId" yaml:"peerId" toml:"peerId"`
	Mode               string `json:"mode" yaml:"mode" toml:"mode"`
	State              string `json:"state" yaml:"state" toml:"state"`
	ActivePath         string `json:"activePath" yaml:"activePath" toml:"activePath"`
	LocalNAT           string `json:"localNat" yaml:"localNat" toml:"localNat"`
	RemoteNAT          string `json:"remoteNat" yaml:"remoteNat" toml:"remoteNat"`
	IPv6Available      bool   `json:"ipv6Available" yaml:"ipv6Available" toml:"ipv6Available"`
	DirectRTTMs        int64  `json:"directRttMs" yaml:"directRttMs" toml:"directRttMs"`
	RelayRTTMs         int64  `json:"relayRttMs" yaml:"relayRttMs" toml:"relayRttMs"`
	ActiveRelayStreams int64  `json:"activeRelayStreams" yaml:"activeRelayStreams" toml:"activeRelayStreams"`
	Upgrades           uint64 `json:"upgrades" yaml:"upgrades" toml:"upgrades"`
	Fallbacks          uint64 `json:"fallbacks" yaml:"fallbacks" toml:"fallbacks"`
	FlapCount          int    `json:"flapCount" yaml:"flapCount" toml:"flapCount"`
	LastError          string `json:"lastError,omitempty" yaml:"lastError,omitempty" toml:"lastError,omitempty"`
}
