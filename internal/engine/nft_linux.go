//go:build linux

package engine

import (
	"bytes"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"portlimit/internal/discovery"
)

const nftTableName = "portlimit_fb"

// NFTEngine is a conservative fallback engine used ONLY if the kernel refuses eBPF
// (e.g., restricted OpenVZ/LXC containers without CAP_BPF or very old kernels < 4.18).
// It lives strictly in its own isolated `table inet portlimit_fb` so it never conflicts
// with ufw, iptables, docker, or sing-box tables.
type NFTEngine struct {
	mu           sync.Mutex
	enabled      bool
	dirFlags     uint32
	desired      map[uint16]PortConfig
	nics         []discovery.NICInfo
	fallbackNote string
	closed       bool
}

// NewNFTEngine verifies that `nft` is installed and initializes the fallback engine.
func NewNFTEngine(reason string) (*NFTEngine, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("eBPF unavailable (%s) and nftables CLI not found: %w", reason, err)
	}
	return &NFTEngine{
		enabled:      true,
		dirFlags:     3,
		desired:      make(map[uint16]PortConfig),
		fallbackNote: reason,
	}, nil
}

func (n *NFTEngine) Info() EngineInfo {
	n.mu.Lock()
	defer n.mu.Unlock()

	atts := make([]NICAttachment, 0, len(n.nics))
	for _, nic := range n.nics {
		atts = append(atts, NICAttachment{
			Name:       nic.Name,
			Index:      nic.Index,
			RootQdisc:  nic.RootQdisc,
			EgressMode: "nftables (兼容降级)",
			ECNActive:  false,
			Attached:   true,
		})
	}
	return EngineInfo{
		Backend:      "nftables-fallback",
		ECNSupported: false,
		FallbackNote: n.fallbackNote,
		Attachments:  atts,
	}
}

func (n *NFTEngine) SyncNICs(nics []discovery.NICInfo) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nics = append([]discovery.NICInfo(nil), nics...)
	return nil
}

func (n *NFTEngine) SetGlobal(enabled bool, dirFlags uint32) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	if n.enabled == enabled && n.dirFlags == dirFlags {
		return nil
	}
	n.enabled = enabled
	n.dirFlags = dirFlags
	return n.applyLocked()
}

func (n *NFTEngine) SyncPorts(desired map[uint16]PortConfig) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	if samePortMap(n.desired, desired) {
		return nil
	}
	cp := make(map[uint16]PortConfig, len(desired))
	for k, v := range desired {
		if v.RateBps > 0 {
			cp[k] = v
		}
	}
	n.desired = cp
	return n.applyLocked()
}

func (n *NFTEngine) ReadCounters(ports []uint16) (map[uint16]PortCounters, error) {
	res := make(map[uint16]PortCounters, len(ports))
	for _, p := range ports {
		res[p] = PortCounters{}
	}
	return res, nil
}

func (n *NFTEngine) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	CleanupNFTFallback()
	return nil
}

func (n *NFTEngine) applyLocked() error {
	if !n.enabled || n.dirFlags == 0 || len(n.desired) == 0 {
		CleanupNFTFallback()
		return nil
	}

	// Group ports by identical rate so we emit O(distinct_rates) dynamic meters (O(1) hash lookup).
	byRate := make(map[uint64][]uint16)
	for p, cfg := range n.desired {
		if cfg.RateBps == 0 {
			continue
		}
		byRate[cfg.RateBps] = append(byRate[cfg.RateBps], p)
	}

	rates := make([]uint64, 0, len(byRate))
	for r := range byRate {
		rates = append(rates, r)
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i] < rates[j] })

	var sb strings.Builder
	sb.WriteString("add table inet " + nftTableName + "\n")
	sb.WriteString("flush table inet " + nftTableName + "\n")
	sb.WriteString("table inet " + nftTableName + " {\n")

	for idx, r := range rates {
		ports := byRate[r]
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		sb.WriteString(fmt.Sprintf("    set ports_%d {\n        type inet_service\n        flags interval\n        elements = { %s }\n    }\n", idx, formatNFTPortIntervals(ports)))
	}

	// Ingress chain (prerouting): safe for both TCP & UDP (never causes EPERM on local sockets).
	if n.dirFlags&2 != 0 {
		sb.WriteString("    chain ingress_limit {\n        type filter hook prerouting priority 10; policy accept;\n        iifname \"lo\" accept\n")
		for idx, r := range rates {
			kbytes := r / 1000
			if kbytes < 10 {
				kbytes = 10
			}
			burst := kbytes / 4 // 250ms burst
			if burst < 256 {
				burst = 256
			}
			sb.WriteString(fmt.Sprintf(
				"        meta l4proto { tcp, udp } th dport @ports_%d meter m_in_%d size 65535 { th dport timeout 2m limit rate over %d kbytes/second burst %d kbytes } drop\n",
				idx, idx, kbytes, burst,
			))
		}
		sb.WriteString("    }\n")
	}

	// Egress chain (postrouting): apply to TCP only in nft fallback so local UDP sockets
	// (sing-box QUIC/Hysteria2) never receive EPERM from netfilter NF_DROP!
	if n.dirFlags&1 != 0 {
		sb.WriteString("    chain egress_limit {\n        type filter hook postrouting priority 10; policy accept;\n        oifname \"lo\" accept\n")
		for idx, r := range rates {
			kbytes := r / 1000
			if kbytes < 10 {
				kbytes = 10
			}
			burst := kbytes / 4
			if burst < 256 {
				burst = 256
			}
			sb.WriteString(fmt.Sprintf(
				"        tcp sport @ports_%d meter m_eg_%d size 65535 { tcp sport timeout 2m limit rate over %d kbytes/second burst %d kbytes } drop\n",
				idx, idx, kbytes, burst,
			))
		}
		sb.WriteString("    }\n")
	}

	sb.WriteString("}\n")

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(sb.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func formatNFTPortIntervals(sortedPorts []uint16) string {
	if len(sortedPorts) == 0 {
		return ""
	}
	var parts []string
	start := sortedPorts[0]
	prev := start
	for _, p := range sortedPorts[1:] {
		if p == prev+1 {
			prev = p
			continue
		}
		if start == prev {
			parts = append(parts, fmt.Sprintf("%d", start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
		}
		start, prev = p, p
	}
	if start == prev {
		parts = append(parts, fmt.Sprintf("%d", start))
	} else {
		parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
	}
	return strings.Join(parts, ", ")
}

func samePortMap(a, b map[uint16]PortConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

// CleanupNFTFallback removes the isolated nftables fallback table if it exists.
func CleanupNFTFallback() {
	_ = exec.Command("nft", "delete", "table", "inet", nftTableName).Run()
}
