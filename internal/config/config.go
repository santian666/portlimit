package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultConfigPath = "/etc/portlimit/config.json"
	DefaultSocketPath = "/run/portlimit/portlimit.sock"
	DefaultBinaryPath = "/usr/local/bin/portlimit"
	DefaultAliasPath  = "/usr/local/bin/pt"

	DefaultPortMin uint16 = 10000
	DefaultPortMax uint16 = 60000

	// DefaultRateBytesPerSec is 0 (unlimited on fresh install; limiting starts only after
	// the user explicitly configures a speed in the panel or CLI).
	DefaultRateBytesPerSec uint64 = 0

	// MinNonZeroRateBps prevents accidental self-DoS with ultra-tiny limits.
	MinNonZeroRateBps uint64 = 10 * 1_000 // 10 KB/s

	// MaxRateBps caps rate at 100 GB/s (800 Gbps).
	MaxRateBps uint64 = 100 * 1_000_000_000

	DefaultHorizonMs uint32 = 800
	MinBurstBytes    uint64 = 524288        // 512 KiB minimum burst tolerance (absorbs 64KB GRO/GSO & high-RTT bursts)
	MaxHorizonNs     uint64 = 1_500_000_000 // 1.5s cap (3.0s in 2x EDT mode, always safely inside sch_fq 10s horizon)

	UnitMBps = "MB/s"
	UnitMbps = "Mbps"

	DirBoth    = "both"
	DirEgress  = "egress"
	DirIngress = "ingress"

	ModeAuto  = "auto"
	ModeRange = "range"
)

// Config holds persistent user settings for portlimit.
type Config struct {
	Enabled        bool              `json:"enabled"`
	PortMin        uint16            `json:"port_min"`
	PortMax        uint16            `json:"port_max"`
	DefaultRateBps uint64            `json:"default_rate_bps"`
	DisplayUnit    string            `json:"display_unit"`
	Direction      string            `json:"direction"`
	Mode           string            `json:"mode"`
	HorizonMs      uint32            `json:"horizon_ms"`
	PortOverrides  map[uint16]uint64 `json:"port_overrides"`
	WhitelistPorts []uint16          `json:"whitelist_ports"`
	Interfaces     []string          `json:"interfaces,omitempty"`
}

// Default returns a safe production default configuration.
func Default() *Config {
	return &Config{
		Enabled:        true,
		PortMin:        DefaultPortMin,
		PortMax:        DefaultPortMax,
		DefaultRateBps: DefaultRateBytesPerSec,
		DisplayUnit:    UnitMbps,
		Direction:      DirBoth,
		Mode:           ModeRange,
		HorizonMs:      DefaultHorizonMs,
		PortOverrides:  make(map[uint16]uint64),
		WhitelistPorts: []uint16{},
	}
}

// Clone returns a deep copy of Config.
func (c *Config) Clone() *Config {
	if c == nil {
		return Default()
	}
	cp := *c
	cp.PortOverrides = make(map[uint16]uint64, len(c.PortOverrides))
	for k, v := range c.PortOverrides {
		cp.PortOverrides[k] = v
	}
	cp.WhitelistPorts = append([]uint16(nil), c.WhitelistPorts...)
	cp.Interfaces = append([]string(nil), c.Interfaces...)
	return &cp
}

// Normalize ensures all fields have valid bounds and defaults.
func (c *Config) Normalize() {
	if c.PortMin == 0 {
		c.PortMin = DefaultPortMin
	}
	if c.PortMax == 0 {
		c.PortMax = DefaultPortMax
	}
	if c.PortMin > c.PortMax {
		c.PortMin, c.PortMax = c.PortMax, c.PortMin
	}
	if c.DefaultRateBps > 0 && c.DefaultRateBps < MinNonZeroRateBps {
		c.DefaultRateBps = MinNonZeroRateBps
	}
	if c.DefaultRateBps > MaxRateBps {
		c.DefaultRateBps = MaxRateBps
	}
	if c.DisplayUnit != UnitMBps && c.DisplayUnit != UnitMbps {
		c.DisplayUnit = UnitMbps
	}
	switch c.Direction {
	case DirBoth, DirEgress, DirIngress:
	default:
		c.Direction = DirBoth
	}
	switch c.Mode {
	case ModeAuto, ModeRange:
	default:
		c.Mode = ModeRange
	}
	if c.HorizonMs < DefaultHorizonMs {
		c.HorizonMs = DefaultHorizonMs
	}
	if c.HorizonMs > 1500 {
		c.HorizonMs = 1500
	}
	if c.PortOverrides == nil {
		c.PortOverrides = make(map[uint16]uint64)
	}
	// Deduplicate and sort whitelist ports.
	if len(c.WhitelistPorts) > 1 {
		seen := make(map[uint16]struct{}, len(c.WhitelistPorts))
		out := make([]uint16, 0, len(c.WhitelistPorts))
		for _, p := range c.WhitelistPorts {
			if p == 0 {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		c.WhitelistPorts = out
	}
}

// IsWhitelisted returns true if port is explicitly whitelisted.
func (c *Config) IsWhitelisted(port uint16) bool {
	for _, p := range c.WhitelistPorts {
		if p == port {
			return true
		}
	}
	return false
}

// EffectiveRate computes the effective rate (bytes/sec) for a port given active listening state
// and automatically detected system-protected ports (such as sshd).
func (c *Config) EffectiveRate(port uint16, isListening bool, autoProtected map[uint16]bool) uint64 {
	return c.EffectiveRateWithEphemeral(port, isListening, autoProtected, 0, 0)
}

// EffectiveRateWithEphemeral computes the effective rate while protecting un-listened Linux
// ephemeral outbound ports (ip_local_port_range, e.g. 32768-60999) from double-throttling
// sing-box outbound connections and chained SOCKS5 tunnels in ModeRange.
// Listening proxy ports and explicit user overrides inside the ephemeral range are still limited.
func (c *Config) EffectiveRateWithEphemeral(port uint16, isListening bool, autoProtected map[uint16]bool, ephMin, ephMax uint16) uint64 {
	if port == 0 {
		return 0
	}
	if autoProtected[port] || c.IsWhitelisted(port) {
		return 0
	}
	if rate, ok := c.PortOverrides[port]; ok {
		return rate
	}
	if port < c.PortMin || port > c.PortMax {
		return 0
	}
	if isListening {
		return c.DefaultRateBps
	}
	if c.Mode == ModeRange {
		if ephMin > 0 && port >= ephMin && port <= ephMax {
			return 0
		}
		return c.DefaultRateBps
	}
	return 0
}

// DirectionFlags converts Direction into the BPF global_cfg flags bitmask.
// bit 0 (1) = egress enabled, bit 1 (2) = ingress enabled.
func (c *Config) DirectionFlags() uint32 {
	switch c.Direction {
	case DirEgress:
		return 1
	case DirIngress:
		return 2
	default:
		return 3
	}
}

// Load reads config from path. If file does not exist, returns Default() without error.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Default(), nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := Default()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	return cfg, nil
}

// Save atomically writes config to path.
func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	cfg.Normalize()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open temp config: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

// ComputeHorizonNs returns the pacing/burst horizon in nanoseconds for a given rate.
// Guarantees at least MinBurstBytes (256 KiB) of burst tolerance so single GSO/BDP bursts
// never suffer hard drops even at low rate limits, capped at MaxHorizonNs (1s).
func ComputeHorizonNs(rateBps uint64, horizonMs uint32) uint64 {
	if rateBps == 0 {
		return 0
	}
	if horizonMs < 50 {
		horizonMs = DefaultHorizonMs
	}
	base := uint64(horizonMs) * 1_000_000
	// minNs = MinBurstBytes * 1e9 / rateBps (safe from overflow: 262144 * 1e9 < 3e14 << MaxUint64)
	minNs := (MinBurstBytes * 1_000_000_000) / rateBps
	if minNs > base {
		base = minNs
	}
	if base > MaxHorizonNs {
		base = MaxHorizonNs
	}
	return base
}

// ParseSpeedInput parses user-entered speeds like "30", "30M/S", "30MB/s", "240Mbps", "500KB", "0".
// When no explicit unit suffix is given, defaultUnit ("MB/s" or "Mbps") is used.
func ParseSpeedInput(raw string, defaultUnit string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("速率不能为空")
	}
	lower := strings.ToLower(strings.ReplaceAll(s, " ", ""))
	if lower == "0" || lower == "unlimited" || lower == "off" || lower == "none" || lower == "不限速" {
		return 0, nil
	}

	// Split numeric prefix and unit suffix.
	idx := 0
	dotSeen := false
	for idx < len(lower) {
		ch := lower[idx]
		if ch >= '0' && ch <= '9' {
			idx++
		} else if ch == '.' && !dotSeen {
			dotSeen = true
			idx++
		} else {
			break
		}
	}
	if idx == 0 {
		return 0, fmt.Errorf("无效的速率格式: %q (示例: 30, 30MB/s, 240Mbps, 0)", raw)
	}

	val, err := strconv.ParseFloat(lower[:idx], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		return 0, fmt.Errorf("无效的数值: %q", raw)
	}
	if val == 0 {
		return 0, nil
	}

	unit := lower[idx:]
	var mult float64
	switch unit {
	case "":
		if strings.EqualFold(defaultUnit, UnitMbps) {
			mult = 125_000 // 1 Mbps = 125,000 B/s
		} else {
			mult = 1_000_000 // 1 MB/s = 1,000,000 B/s
		}
	case "b", "b/s", "bps_bytes":
		mult = 1
	case "kb", "kb/s", "k/s", "k":
		mult = 1_000
	case "kbps", "kbit", "kbit/s", "kb/sec":
		mult = 125
	case "mb", "mb/s", "m/s", "m":
		mult = 1_000_000
	case "mbps", "mbit", "mbit/s":
		mult = 125_000
	case "gb", "gb/s", "g/s", "g":
		mult = 1_000_000_000
	case "gbps", "gbit", "gbit/s":
		mult = 125_000_000
	default:
		return 0, fmt.Errorf("不支持的单位 %q (支持: MB/s, Mbps, KB/s, GB/s)", raw[idx:])
	}

	bps := uint64(math.Round(val * mult))
	if bps < MinNonZeroRateBps {
		return 0, fmt.Errorf("限速值过低 (%d B/s)，最低非零限速为 10 KB/s (输入 0 表示不限速)", bps)
	}
	if bps > MaxRateBps {
		return 0, fmt.Errorf("限速值过高，最大支持 100 GB/s")
	}
	return bps, nil
}

// FormatRate renders a byte/sec rate in both MB/s and Mbps for crystal-clear display.
func FormatRate(bps uint64, primaryUnit string) string {
	if bps == 0 {
		return "不限速"
	}
	mbpsBytes := float64(bps) / 1_000_000.0
	mbpsBits := float64(bps) * 8.0 / 1_000_000.0
	if strings.EqualFold(primaryUnit, UnitMbps) {
		return fmt.Sprintf("%.1f Mbps (%.2f MB/s)", mbpsBits, mbpsBytes)
	}
	if mbpsBytes < 1.0 {
		return fmt.Sprintf("%.0f KB/s (%.2f Mbps)", float64(bps)/1000.0, mbpsBits)
	}
	return fmt.Sprintf("%.1f MB/s (%.0f Mbps)", mbpsBytes, mbpsBits)
}

// FormatShortRate renders a compact configured limit value for tables (0 -> "不限速").
func FormatShortRate(bps uint64, unit string) string {
	if bps == 0 {
		return "不限速"
	}
	return FormatLiveRate(bps, unit)
}

// FormatLiveRate renders a live measured throughput rate (0 -> "0 Mbps" / "0 MB/s", never "不限速").
// Automatically steps down to Kbps / KB/s for low non-zero traffic so active flows never look like "0.0".
func FormatLiveRate(bps uint64, unit string) string {
	if bps == 0 {
		if strings.EqualFold(unit, UnitMbps) {
			return "0 Mbps"
		}
		return "0 MB/s"
	}
	if strings.EqualFold(unit, UnitMbps) {
		mbps := float64(bps) * 8.0 / 1_000_000.0
		if mbps < 0.1 {
			kbps := float64(bps) * 8.0 / 1_000.0
			if kbps < 1.0 {
				return "<1 Kbps"
			}
			return fmt.Sprintf("%.0f Kbps", kbps)
		}
		return fmt.Sprintf("%.1f Mbps", mbps)
	}
	if bps < 1_000 {
		return fmt.Sprintf("%d B/s", bps)
	}
	if bps < 1_000_000 {
		return fmt.Sprintf("%.0f KB/s", float64(bps)/1000.0)
	}
	return fmt.Sprintf("%.1f MB/s", float64(bps)/1_000_000.0)
}

// ParsePortRange parses "20001" or "10000-20000" into (start, end).
func ParsePortRange(raw string) (uint16, uint16, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, errors.New("端口不能为空")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Errorf("无效端口段格式: %q (示例: 10000-20000)", raw)
		}
		p1, err := parseSinglePort(parts[0])
		if err != nil {
			return 0, 0, err
		}
		p2, err := parseSinglePort(parts[1])
		if err != nil {
			return 0, 0, err
		}
		if p1 > p2 {
			p1, p2 = p2, p1
		}
		return p1, p2, nil
	}
	p, err := parseSinglePort(s)
	if err != nil {
		return 0, 0, err
	}
	return p, p, nil
}

func parseSinglePort(raw string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("无效端口号: %q (有效范围 1-65535)", raw)
	}
	return uint16(n), nil
}
