package discovery

import (
	"strings"
	"testing"
)

func TestParseProcNet(t *testing.T) {
	// 00000000:4E21 -> 0.0.0.0:20001 (LISTEN = 0A)
	// 0100007F:2A38 -> 127.0.0.1:10808 (LISTEN = 0A, must be ignored as loopback)
	// 01020304:9C40 -> 4.3.2.1:40000 (ESTABLISHED = 01, must be ignored)
	tcpSample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:4E21 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:2A38 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346
   2: 01020304:9C40 05060708:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12347
`
	out := make(map[uint16]*ListeningPort)
	ParseProcNet(strings.NewReader(tcpSample), false, true, "0A", out)

	if len(out) != 1 {
		t.Fatalf("expected 1 external TCP listening port, got %d: %+v", len(out), out)
	}
	p, ok := out[20001]
	if !ok || !p.TCP || !p.IPv4 {
		t.Fatalf("expected port 20001 TCP/IPv4, got %+v", p)
	}

	// UDP: 00000000:4E21 -> 0.0.0.0:20001 (state 07, rem 0000 -> include)
	// Connected UDP: 00000000:C350 -> rem :0035 (must ignore)
	udpSample := `  sl  local_address rem_address   st
   0: 00000000:4E21 00000000:0000 07
   1: 00000000:C350 08080808:0035 07
`
	ParseProcNet(strings.NewReader(udpSample), false, false, "07", out)
	if len(out) != 1 || !out[20001].TCP || !out[20001].UDP {
		t.Fatalf("expected port 20001 to have both TCP and UDP, got %+v", out[20001])
	}
}

func TestParseSSHDConfigPorts(t *testing.T) {
	cfg := `
#Port 22
Port 22222
  port 50022
ListenAddress 0.0.0.0
`
	ports := ParseSSHDConfigPorts(strings.NewReader(cfg))
	if len(ports) != 2 || ports[0] != 22222 || ports[1] != 50022 {
		t.Fatalf("unexpected SSH ports: %v", ports)
	}
}

func TestIsVirtualOrExcludedNIC(t *testing.T) {
	excluded := []string{"lo", "tun0", "sing-tun", "docker0", "veth1a2b", "wg0", "dummy0", "tailscale0", "br-1234", "ifb0"}
	for _, n := range excluded {
		if !IsVirtualOrExcludedNIC(n) {
			t.Errorf("expected %q to be excluded", n)
		}
	}
	included := []string{"eth0", "ens3", "enp1s0", "eno1", "bond0", "em1"}
	for _, n := range included {
		if IsVirtualOrExcludedNIC(n) {
			t.Errorf("expected %q NOT to be excluded", n)
		}
	}
}
