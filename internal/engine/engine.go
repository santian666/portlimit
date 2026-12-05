package engine

import (
	"portlimit/internal/discovery"
)

// PortConfig holds the per-port datapath parameters written to the kernel.
type PortConfig struct {
	RateBps   uint64
	HorizonNs uint64
}

// PortCounters holds cumulative kernel counters for a single port.
type PortCounters struct {
	EgressBytes   uint64 `json:"egress_bytes"`
	EgressDrops   uint64 `json:"egress_drops"`
	EgressECN     uint64 `json:"egress_ecn"`
	IngressBytes  uint64 `json:"ingress_bytes"`
	IngressDrops  uint64 `json:"ingress_drops"`
	IngressECN    uint64 `json:"ingress_ecn"`
}

// NICAttachment describes how the engine is attached to a network interface.
type NICAttachment struct {
	Name       string `json:"name"`
	Index      int    `json:"index"`
	RootQdisc  string `json:"root_qdisc"`
	EgressMode string `json:"egress_mode"` // "EDT (fq无损平滑)" | "GCRA (令牌桶+ECN)" | "nftables"
	ECNActive  bool   `json:"ecn_active"`
	Attached   bool   `json:"attached"`
}

// EngineInfo reports runtime status of the active datapath engine.
type EngineInfo struct {
	Backend      string          `json:"backend"`       // "ebpf-clsact" | "nftables-fallback" | "stub"
	EDTSupported bool            `json:"edt_supported"` // whether kernel supports skb->tstamp EDT (Linux >= 5.0)
	ECNSupported bool            `json:"ecn_supported"` // whether kernel supports bpf_skb_ecn_set_ce (Linux >= 5.1)
	FallbackNote string          `json:"fallback_note,omitempty"`
	Attachments  []NICAttachment `json:"attachments"`
}

// Engine abstracts the kernel rate-limiting datapath (eBPF primary, nftables fallback).
type Engine interface {
	// Info returns current backend details and NIC attachments.
	Info() EngineInfo

	// SyncNICs attaches/reconciles datapath hooks on the discovered external NICs.
	SyncNICs(nics []discovery.NICInfo) error

	// SetGlobal atomically updates global pause state and direction bitmask (1=egress, 2=ingress, 3=both).
	SetGlobal(enabled bool, dirFlags uint32) error

	// SyncPorts updates kernel port rate configs for ports 0..65535 incrementally.
	SyncPorts(desired map[uint16]PortConfig) error

	// ReadCounters reads cumulative traffic/drop/ECN counters for the requested ports.
	ReadCounters(ports []uint16) (map[uint16]PortCounters, error)

	// Close cleanly detaches all hooks and releases kernel resources.
	Close() error
}
