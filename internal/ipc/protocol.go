package ipc

import (
	"portlimit/internal/config"
	"portlimit/internal/discovery"
	"portlimit/internal/engine"
)

const (
	ActionStatus            = "status"
	ActionSetPort           = "set_port"
	ActionSetRange          = "set_range"
	ActionClearPort         = "clear_port"
	ActionClearAllOverrides = "clear_all_overrides"
	ActionSetDefault        = "set_default"
	ActionSetUnit           = "set_unit"
	ActionSetDirection      = "set_direction"
	ActionSetMode           = "set_mode"
	ActionSetPortBounds     = "set_port_bounds"
	ActionAddWhitelist      = "add_whitelist"
	ActionRemoveWhitelist   = "remove_whitelist"
	ActionPause             = "pause"
	ActionResume            = "resume"
	ActionDiagnostics       = "diagnostics"
)

// Request is a single JSON-line command sent from the CLI/panel to the daemon.
type Request struct {
	Action    string `json:"action"`
	Port      uint16 `json:"port,omitempty"`
	PortStart uint16 `json:"port_start,omitempty"`
	PortEnd   uint16 `json:"port_end,omitempty"`
	RateBps   uint64 `json:"rate_bps,omitempty"`
	Unit      string `json:"unit,omitempty"`
	Direction string `json:"direction,omitempty"`
	Mode      string `json:"mode,omitempty"`
}

// PortLiveView represents a single port's configured limit and live traffic metrics.
type PortLiveView struct {
	Port            uint16 `json:"port"`
	TCP             bool   `json:"tcp"`
	UDP             bool   `json:"udp"`
	Listening       bool   `json:"listening"`
	CustomOverride  bool   `json:"custom_override"`
	Whitelisted     bool   `json:"whitelisted"`
	SSHProtected    bool   `json:"ssh_protected"`
	EffectiveRate   uint64 `json:"effective_rate_bps"`
	TxRateBps       uint64 `json:"tx_rate_bps"` // server -> client (user download)
	RxRateBps       uint64 `json:"rx_rate_bps"` // client -> server (user upload)
	EgressBytes     uint64 `json:"egress_bytes"`
	IngressBytes    uint64 `json:"ingress_bytes"`
	EgressDrops     uint64 `json:"egress_drops"`
	IngressDrops    uint64 `json:"ingress_drops"`
	EgressECN       uint64 `json:"egress_ecn"`
	IngressECN      uint64 `json:"ingress_ecn"`
}

// StatusData is returned by ActionStatus.
type StatusData struct {
	Version           string            `json:"version"`
	UptimeSeconds     int64             `json:"uptime_seconds"`
	Config            *config.Config    `json:"config"`
	Engine            engine.EngineInfo `json:"engine"`
	ActiveLimitedCnt  int               `json:"active_limited_count"`
	ListeningInRange  int               `json:"listening_in_range"`
	TotalTxRateBps    uint64            `json:"total_tx_rate_bps"`
	TotalRxRateBps    uint64            `json:"total_rx_rate_bps"`
	SSHProtectedPorts []uint16          `json:"ssh_protected_ports"`
	EphemeralPortMin  uint16            `json:"ephemeral_port_min,omitempty"`
	EphemeralPortMax  uint16            `json:"ephemeral_port_max,omitempty"`
	Ports             []PortLiveView    `json:"ports"`
	MemAllocBytes     uint64            `json:"mem_alloc_bytes"`
	Goroutines        int               `json:"goroutines"`
}

// DiagnosticsData is returned by ActionDiagnostics.
type DiagnosticsData struct {
	Version       string               `json:"version"`
	UptimeSeconds int64                `json:"uptime_seconds"`
	Engine        engine.EngineInfo    `json:"engine"`
	System        discovery.SystemInfo `json:"system"`
	MemAllocBytes uint64               `json:"mem_alloc_bytes"`
	MemSysBytes   uint64               `json:"mem_sys_bytes"`
	Goroutines    int                  `json:"goroutines"`
	LastError     string               `json:"last_error,omitempty"`
}

// Response is a single JSON-line reply from the daemon.
type Response struct {
	OK          bool             `json:"ok"`
	Message     string           `json:"message,omitempty"`
	Error       string           `json:"error,omitempty"`
	Status      *StatusData      `json:"status,omitempty"`
	Diagnostics *DiagnosticsData `json:"diagnostics,omitempty"`
}
