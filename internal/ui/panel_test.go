package ui

import (
	"bytes"
	"strings"
	"testing"

	"portlimit/internal/discovery"
	"portlimit/internal/engine"
	"portlimit/internal/ipc"
)

func TestPrintDiagnostics(t *testing.T) {
	var buf bytes.Buffer
	PrintDiagnostics(&buf, &ipc.DiagnosticsData{
		Version:       "1.0.0",
		UptimeSeconds: 3665,
		Engine: engine.EngineInfo{
			Backend:      "ebpf-clsact",
			ECNSupported: true,
			Attachments: []engine.NICAttachment{
				{Name: "eth0", RootQdisc: "fq", EgressMode: "EDT (fq无损平滑)", ECNActive: true, Attached: true},
			},
		},
		System: discovery.SystemInfo{
			KernelVersion:     "6.1.0-21-amd64",
			CongestionControl: "bbr",
			DefaultQdisc:      "fq",
			SingBoxRunning:    true,
			SSHProtectedPorts: []uint16{22, 22222},
			NICs:              []discovery.NICInfo{{Name: "eth0", IPCount: 254}},
		},
		MemAllocBytes: 4 * 1024 * 1024,
		MemSysBytes:   16 * 1024 * 1024,
		Goroutines:    8,
	})

	out := buf.String()
	for _, want := range []string{"ebpf-clsact", "bbr", "EDT", "254 个公网 IP", "22222"} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintDiagnostics missing %q in:\n%s", want, out)
		}
	}
}

func TestFormatHelpers(t *testing.T) {
	if got := formatUptime(45); got != "45s" {
		t.Errorf("formatUptime(45) = %q", got)
	}
	if got := formatUptime(3665); got != "1h1m" {
		t.Errorf("formatUptime(3665) = %q", got)
	}
	if got := formatProto(true, true); got != "TCP/UDP" {
		t.Errorf("formatProto(true,true) = %q", got)
	}
}

func TestPortsTableDisplayWidthAlignment(t *testing.T) {
	hdr, sep := FormatPortsTableHeader()
	hdrW := DisplayWidth(hdr)
	if DisplayWidth(sep) != hdrW {
		t.Fatalf("sep width %d != header width %d", DisplayWidth(sep), hdrW)
	}

	rows := []struct {
		pv  ipc.PortLiveView
		tag string
	}{
		{ipc.PortLiveView{Port: 10001, TCP: true, EffectiveRate: 2_500_000, TxRateBps: 0, RxRateBps: 0}, "默认监听"},
		{ipc.PortLiveView{Port: 11314, TCP: true, UDP: true, EffectiveRate: 2_500_000, TxRateBps: 62_500, RxRateBps: 2_587_500, EgressDrops: 146660}, ansiCyan + "自定义*" + ansiReset},
		{ipc.PortLiveView{Port: 22222, TCP: true, EffectiveRate: 0, TxRateBps: 2_000, RxRateBps: 500}, ansiYellow + "SSH保护" + ansiReset},
		{ipc.PortLiveView{Port: 45000, UDP: true, EffectiveRate: 3_750_000, TxRateBps: 1_250_000, RxRateBps: 500_000}, ansiDim + "自定义(未听)" + ansiReset},
	}

	for _, r := range rows {
		line := FormatPortsTableRow(r.pv, r.tag, "Mbps")
		if got := DisplayWidth(line); got != hdrW {
			t.Errorf("row width %d != header width %d\nhdr: %s\nrow: %s", got, hdrW, hdr, line)
		}
	}
}
