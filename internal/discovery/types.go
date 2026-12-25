package discovery

import (
	"bufio"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"strings"
)

// ListeningPort describes a local TCP/UDP port listening for external traffic.
type ListeningPort struct {
	Port   uint16 `json:"port"`
	TCP    bool   `json:"tcp"`
	UDP    bool   `json:"udp"`
	IPv4   bool   `json:"ipv4"`
	IPv6   bool   `json:"ipv6"`
	BindIP string `json:"bind_ip,omitempty"` // sample bind addr ("0.0.0.0", "::", or specific IP)
}

// NICInfo describes a candidate physical/external network interface and its root qdisc.
type NICInfo struct {
	Name       string `json:"name"`
	Index      int    `json:"index"`
	MTU        int    `json:"mtu"`
	RootQdisc  string `json:"root_qdisc"`
	SupportsFQ bool   `json:"supports_fq"` // true when root is fq or mq with fq children
	IPCount    int    `json:"ip_count"`
}

// SystemInfo summarizes kernel & network stack state for diagnostics.
type SystemInfo struct {
	KernelVersion      string    `json:"kernel_version"`
	CongestionControl  string    `json:"congestion_control"`
	DefaultQdisc       string    `json:"default_qdisc"`
	EphemeralPortMin   uint16    `json:"ephemeral_port_min"`
	EphemeralPortMax   uint16    `json:"ephemeral_port_max"`
	SingBoxRunning     bool      `json:"singbox_running"`
	SSHProtectedPorts  []uint16  `json:"ssh_protected_ports"`
	NICs               []NICInfo `json:"nics"`
}

// ParseLocalPortRange parses /proc/sys/net/ipv4/ip_local_port_range (e.g. "32768\t60999").
// Falls back to Linux defaults (32768, 60999) if malformed.
func ParseLocalPortRange(raw string) (uint16, uint16) {
	fields := strings.Fields(raw)
	if len(fields) < 2 {
		return 32768, 60999
	}
	p1, err1 := strconv.Atoi(fields[0])
	p2, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || p1 < 1024 || p2 > 65535 || p1 > p2 {
		return 32768, 60999
	}
	return uint16(p1), uint16(p2)
}

// IsLoopbackHex checks whether a /proc/net/{tcp,tcp6,udp,udp6} hex address is loopback.
func isLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// ParseProcNet parses /proc/net/{tcp,tcp6,udp,udp6} content and extracts matching local ports.
// targetStateHex is "0A" for TCP_LISTEN, "07" for UDP unbound/listening.
func ParseProcNet(r io.Reader, isIPv6 bool, isTCP bool, targetStateHex string, out map[uint16]*ListeningPort) {
	sc := bufio.NewScanner(r)
	// Skip header line.
	if !sc.Scan() {
		return
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if state != targetStateHex {
			continue
		}
		// For UDP, ensure remote port is 0000 (listening/unbound, not connected outbound flow).
		if !isTCP {
			remParts := strings.Split(fields[2], ":")
			if len(remParts) == 2 && remParts[1] != "0000" {
				continue
			}
		}
		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			continue
		}
		port64, err := strconv.ParseUint(localParts[1], 16, 16)
		if err != nil || port64 == 0 {
			continue
		}
		ip := parseProcHexIP(localParts[0], isIPv6)
		if isLoopbackIP(ip) {
			continue
		}
		port := uint16(port64)
		entry, ok := out[port]
		if !ok {
			entry = &ListeningPort{Port: port}
			if ip != nil {
				entry.BindIP = ip.String()
			}
			out[port] = entry
		}
		if isTCP {
			entry.TCP = true
		} else {
			entry.UDP = true
		}
		if isIPv6 {
			entry.IPv6 = true
		} else {
			entry.IPv4 = true
		}
	}
}

func parseProcHexIP(hexStr string, isIPv6 bool) net.IP {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil
	}
	if !isIPv6 && len(b) == 4 {
		// /proc/net/tcp stores IPv4 in little-endian 32-bit word on x86/arm64.
		return net.IPv4(b[3], b[2], b[1], b[0])
	}
	if isIPv6 && len(b) == 16 {
		// /proc/net/tcp6 stores four little-endian 32-bit words.
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			off := w * 4
			ip[off+0] = b[off+3]
			ip[off+1] = b[off+2]
			ip[off+2] = b[off+1]
			ip[off+3] = b[off+0]
		}
		return ip
	}
	return nil
}

// ParseSSHDConfigPorts extracts Port directives from sshd_config text.
func ParseSSHDConfigPorts(r io.Reader) []uint16 {
	var ports []uint16
	seen := make(map[uint16]bool)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			p, err := strconv.Atoi(fields[1])
			if err == nil && p >= 1 && p <= 65535 && !seen[uint16(p)] {
				seen[uint16(p)] = true
				ports = append(ports, uint16(p))
			}
		}
	}
	return ports
}

// IsStockNonFQQdisc reports whether a sysctl default_qdisc value is an untouched stock Linux
// default ("fq_codel" or "pfifo_fast") that can be safely promoted to "fq" for zero-drop EDT pacing.
// Custom QoS qdiscs (e.g. "cake", "fq_pie") return false and are never overwritten.
func IsStockNonFQQdisc(qdisc string) bool {
	switch strings.TrimSpace(qdisc) {
	case "fq_codel", "pfifo_fast":
		return true
	default:
		return false
	}
}

// ShouldSyncNICRootToFQ decides whether portlimit should refresh a NIC's root qdisc to match
// the host's net.core.default_qdisc=fq setting.
//
// Linux does NOT automatically replace already-attached fq_codel / mq+fq_codel qdiscs when a
// deploy script runs `sysctl -w net.core.default_qdisc=fq`. We ONLY refresh when:
//   1. The host already configured net.core.default_qdisc == "fq", AND
//   2. The NIC is still on a stock default qdisc (fq_codel, pfifo_fast, mq+fq_codel, mq+pfifo_fast).
//
// Custom QoS/network optimization qdiscs (e.g. cake, htb, fq_pie, mqprio) are NEVER touched.
func ShouldSyncNICRootToFQ(defaultQdisc string, nic NICInfo) (shouldSync bool, useMQ bool) {
	if strings.TrimSpace(defaultQdisc) != "fq" || nic.SupportsFQ {
		return false, false
	}
	switch nic.RootQdisc {
	case "mq", "mq+fq_codel", "mq+pfifo_fast":
		return true, true
	case "fq_codel", "pfifo_fast":
		return true, false
	default:
		return false, false
	}
}

// IsVirtualOrExcludedNIC returns true if an interface name should not be attached by auto-discovery.
// We intentionally skip loopback, tunnels (sing-box tun, WireGuard, Tailscale), container bridges,
// veth pairs, dummy interfaces (often used for /24 AnyIP while traffic exits via physical NIC), and ifb.
func IsVirtualOrExcludedNIC(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	prefixes := []string{
		"lo", "dummy", "tun", "tap", "wg", "docker", "veth",
		"br-", "virbr", "cni", "flannel", "cali", "kube",
		"tailscale", "warp", "sing", "mihomo", "clash", "ifb",
		"sit", "gre", "ip6tnl", "ip_vti", "vxlan", "geneve",
	}
	lower := strings.ToLower(name)
	for _, p := range prefixes {
		if lower == p || strings.HasPrefix(lower, p) {
			// Be careful not to exclude "lo" prefix on names like "local0" (already checked == "lo").
			if p == "lo" && lower != "lo" {
				continue
			}
			return true
		}
	}
	return false
}
