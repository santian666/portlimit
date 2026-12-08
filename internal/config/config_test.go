package config

import (
	"path/filepath"
	"testing"
)

func TestParseSpeedInput(t *testing.T) {
	tests := []struct {
		in      string
		unit    string
		want    uint64
		wantErr bool
	}{
		{"30", UnitMBps, 30_000_000, false},
		{"30", UnitMbps, 3_750_000, false},
		{"30M/S", UnitMbps, 30_000_000, false},
		{"30MB/s", UnitMbps, 30_000_000, false},
		{"240Mbps", UnitMBps, 30_000_000, false},
		{"1.5GB/s", UnitMBps, 1_500_000_000, false},
		{"1Gbps", UnitMBps, 125_000_000, false},
		{"500KB/s", UnitMBps, 500_000, false},
		{"0", UnitMBps, 0, false},
		{"unlimited", UnitMBps, 0, false},
		{"不限速", UnitMBps, 0, false},
		{"", UnitMBps, 0, true},
		{"-10", UnitMBps, 0, true},
		{"1B", UnitMBps, 0, true}, // below MinNonZeroRateBps
		{"abc", UnitMBps, 0, true},
	}
	for _, tc := range tests {
		got, err := ParseSpeedInput(tc.in, tc.unit)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseSpeedInput(%q, %q) err=%v, wantErr=%v", tc.in, tc.unit, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseSpeedInput(%q, %q) = %d, want %d", tc.in, tc.unit, got, tc.want)
		}
	}
}

func TestParsePortRange(t *testing.T) {
	p1, p2, err := ParsePortRange("20001")
	if err != nil || p1 != 20001 || p2 != 20001 {
		t.Fatalf("unexpected single port: %d-%d, err=%v", p1, p2, err)
	}
	p1, p2, err = ParsePortRange("20000-10000")
	if err != nil || p1 != 10000 || p2 != 20000 {
		t.Fatalf("unexpected reversed range: %d-%d, err=%v", p1, p2, err)
	}
	if _, _, err := ParsePortRange("0"); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, _, err := ParsePortRange("70000"); err == nil {
		t.Fatal("expected error for port 70000")
	}
}

func TestEffectiveRate(t *testing.T) {
	cfg := Default()
	cfg.PortOverrides[20001] = 50_000_000
	cfg.PortOverrides[20002] = 0 // explicit unlimited
	cfg.WhitelistPorts = []uint16{22222}
	autoProt := map[uint16]bool{22: true, 33333: true}

	if got := cfg.EffectiveRate(22, true, autoProt); got != 0 {
		t.Errorf("SSH port 22 must be 0, got %d", got)
	}
	if got := cfg.EffectiveRate(33333, true, autoProt); got != 0 {
		t.Errorf("auto-protected SSH port 33333 must be 0, got %d", got)
	}
	if got := cfg.EffectiveRate(22222, true, autoProt); got != 0 {
		t.Errorf("whitelisted port 22222 must be 0, got %d", got)
	}
	if got := cfg.EffectiveRate(20001, false, autoProt); got != 50_000_000 {
		t.Errorf("override port 20001 must be 50MB/s even when not listening, got %d", got)
	}
	if got := cfg.EffectiveRate(20002, true, autoProt); got != 0 {
		t.Errorf("explicit unlimited override 20002 must be 0, got %d", got)
	}
	// Default factory setting is unlimited (0) until user configures a rate.
	if got := cfg.EffectiveRate(15000, false, autoProt); got != 0 {
		t.Errorf("factory default port 15000 must be 0 (unlimited), got %d", got)
	}
	cfg.DefaultRateBps = 3_750_000 // 30 Mbps configured by user
	if got := cfg.EffectiveRate(15000, false, autoProt); got != 3_750_000 {
		t.Errorf("non-listening port 15000 in range mode must get 30Mbps, got %d", got)
	}
	if got := cfg.EffectiveRate(80, true, autoProt); got != 0 {
		t.Errorf("port 80 outside 10000-60000 must be 0, got %d", got)
	}
	cfg.Mode = ModeAuto
	if got := cfg.EffectiveRate(15000, true, autoProt); got != 3_750_000 {
		t.Errorf("listening port 15000 in auto mode must get 30Mbps, got %d", got)
	}
	if got := cfg.EffectiveRate(15000, false, autoProt); got != 0 {
		t.Errorf("non-listening port 15000 in auto mode must be 0, got %d", got)
	}
}

func TestDefaultFactorySettings(t *testing.T) {
	cfg := Default()
	if cfg.DefaultRateBps != 0 {
		t.Fatalf("DefaultRateBps = %d, want 0 (unlimited until configured)", cfg.DefaultRateBps)
	}
	if cfg.DisplayUnit != UnitMbps {
		t.Fatalf("DisplayUnit = %q, want %q", cfg.DisplayUnit, UnitMbps)
	}
	if cfg.Mode != ModeRange {
		t.Fatalf("Mode = %q, want %q", cfg.Mode, ModeRange)
	}
	if cfg.PortMin != 10000 || cfg.PortMax != 60000 {
		t.Fatalf("Port range = %d-%d, want 10000-60000", cfg.PortMin, cfg.PortMax)
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	orig := Default()
	orig.DefaultRateBps = 45_000_000
	orig.PortOverrides[10086] = 10_000_000
	orig.WhitelistPorts = []uint16{50022, 50022, 22222}
	if err := Save(path, orig); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.DefaultRateBps != 45_000_000 {
		t.Errorf("DefaultRateBps = %d, want 45000000", loaded.DefaultRateBps)
	}
	if loaded.PortOverrides[10086] != 10_000_000 {
		t.Errorf("override 10086 = %d, want 10000000", loaded.PortOverrides[10086])
	}
	if len(loaded.WhitelistPorts) != 2 || loaded.WhitelistPorts[0] != 22222 || loaded.WhitelistPorts[1] != 50022 {
		t.Errorf("WhitelistPorts not deduplicated/sorted: %v", loaded.WhitelistPorts)
	}
}

func TestComputeHorizonNs(t *testing.T) {
	// At 30 MB/s, 250ms = 7.5 MB >> 256 KiB, so returns 250ms.
	if got := ComputeHorizonNs(30_000_000, 250); got != 250_000_000 {
		t.Errorf("30MB/s horizon = %d, want 250000000", got)
	}
	// At 500 KB/s, 256 KiB needs ~524ms > 250ms, so extends automatically.
	if got := ComputeHorizonNs(500_000, 250); got < 500_000_000 || got > MaxHorizonNs {
		t.Errorf("500KB/s horizon = %d, expected between 500ms and 1s", got)
	}
	// At very low speed 10 KB/s, capped at 1s.
	if got := ComputeHorizonNs(10_000, 250); got != MaxHorizonNs {
		t.Errorf("10KB/s horizon = %d, want %d", got, MaxHorizonNs)
	}
}
