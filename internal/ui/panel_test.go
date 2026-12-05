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
