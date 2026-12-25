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

func TestShouldSyncNICRootToFQ(t *testing.T) {
	cases := []struct {
		name         string
		defaultQdisc string
		nic          NICInfo
		wantSync     bool
		wantMQ       bool
	}{
		{"fq_default_on_mq_fq_codel", "fq", NICInfo{RootQdisc: "mq+fq_codel", SupportsFQ: false}, true, true},
		{"fq_default_on_mq_pfifo", "fq", NICInfo{RootQdisc: "mq+pfifo_fast", SupportsFQ: false}, true, true},
		{"fq_default_on_fq_codel", "fq", NICInfo{RootQdisc: "fq_codel", SupportsFQ: false}, true, false},
		{"fq_default_on_pfifo", "fq", NICInfo{RootQdisc: "pfifo_fast", SupportsFQ: false}, true, false},
		{"already_fq", "fq", NICInfo{RootQdisc: "fq", SupportsFQ: true}, false, false},
		{"already_mq_fq", "fq", NICInfo{RootQdisc: "mq+fq", SupportsFQ: true}, false, false},
		{"custom_cake_never_touched", "fq", NICInfo{RootQdisc: "cake", SupportsFQ: false}, false, false},
		{"custom_htb_never_touched", "fq", NICInfo{RootQdisc: "htb", SupportsFQ: false}, false, false},
		{"default_not_fq", "fq_codel", NICInfo{RootQdisc: "fq_codel", SupportsFQ: false}, false, false},
	}
	for _, tc := range cases {
		gotSync, gotMQ := ShouldSyncNICRootToFQ(tc.defaultQdisc, tc.nic)
		if gotSync != tc.wantSync || gotMQ != tc.wantMQ {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, gotSync, gotMQ, tc.wantSync, tc.wantMQ)
		}
	}

	if !IsStockNonFQQdisc("fq_codel") || !IsStockNonFQQdisc("pfifo_fast") {
		t.Error("expected fq_codel and pfifo_fast to be recognized as stock non-fq qdiscs")
	}
	if IsStockNonFQQdisc("fq") || IsStockNonFQQdisc("cake") || IsStockNonFQQdisc("fq_pie") {
		t.Error("expected fq, cake, fq_pie NOT to be overwritten")
	}
}

func TestParseLocalPortRange(t *testing.T) {
	if lo, hi := ParseLocalPortRange("32768\t60999\n"); lo != 32768 || hi != 60999 {
		t.Errorf("got %d-%d, want 32768-60999", lo, hi)
	}
	if lo, hi := ParseLocalPortRange("10000 65000"); lo != 10000 || hi != 65000 {
		t.Errorf("got %d-%d, want 10000-65000", lo, hi)
	}
	if lo, hi := ParseLocalPortRange("invalid"); lo != 32768 || hi != 60999 {
		t.Errorf("fallback got %d-%d, want 32768-60999", lo, hi)
	}
}
