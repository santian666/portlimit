package engine

import (
	"github.com/cilium/ebpf/asm"
)

const (
	// TC action return codes (include/uapi/linux/pkt_cls.h).
	tcActOK     = 0
	tcActShot   = 2
	tcActStolen = 4

	// struct __sk_buff UAPI byte offsets (include/uapi/linux/bpf.h).
	skbOffLen    = 0   // __u32 len
	skbOffTstamp = 152 // __u64 tstamp (0x98)

	// Ethernet / IP protocol constants (host byte order after BE swap).
	ethProtoIPv4 = 0x0800
	ethProtoIPv6 = 0x86DD
	ethProtoVLAN = 0x8100
	ethProtoQinQ = 0x88A8

	ipProtoTCP = 6
	ipProtoUDP = 17

	// Stack layout (64 bytes total, strictly disjoint, naturally aligned):
	//   [FP-8 .. FP-1]   : u32 map_key at FP-8
	//   [FP-16 .. FP-9]  : u16 sport at FP-16, u16 dport at FP-14
	//   [FP-24 .. FP-17] : u64 pkt_len
	//   [FP-32 .. FP-25] : u64 horizon_ns
	//   [FP-40 .. FP-33] : u64 rate_bps
	//   [FP-64 .. FP-41] : 24-byte header parse buffer (eth/vlan/ipv4/ipv6)
	stackKeyOff     int16 = -8
	stackSportOff   int16 = -16
	stackDportOff   int16 = -14
	stackPktLenOff  int16 = -24
	stackHorizonOff int16 = -32
	stackRateOff    int16 = -40
	stackHdrBufOff  int16 = -64

	// Map value field offsets:
	// global_cfg: { u32 enabled; u32 flags; u64 reserved; }
	globalCfgOffEnabled int16 = 0
	globalCfgOffFlags   int16 = 4

	// port_cfg: { u64 rate_bps; u64 horizon_ns; }
	portCfgOffRate    int16 = 0
	portCfgOffHorizon int16 = 8

	// port_state: { u64 t_last; u64 passed_bytes; u64 dropped_pkts; u64 ecn_marked; }
	portStateOffTLast   int16 = 0
	portStateOffBytes   int16 = 8
	portStateOffDrops   int16 = 16
	portStateOffECN     int16 = 24

	// Minimum rate guard inside BPF (1024 B/s) to guarantee non-zero divisor to verifier.
	minBPFRateGuard = 1024
)

// TCProgOpts controls code generation for a TC clsact eBPF program.
type TCProgOpts struct {
	IsEgress     bool // true = egress (matches sport), false = ingress (matches dport)
	EnableEDT    bool // true = write skb->tstamp for sch_fq EDT pacing (egress only)
	EnableECN    bool // true = call bpf_skb_ecn_set_ce at 50% horizon (Linux >= 5.1)
	GlobalCfgFD  int  // BPF_MAP_TYPE_ARRAY (1 entry, 16B)
	PortCfgFD    int  // BPF_MAP_TYPE_ARRAY (65536 entries, 16B)
	PortStateFD  int  // BPF_MAP_TYPE_ARRAY (65536 entries, 32B)
}

// BuildTCProgram generates a verifier-safe, lock-free, O(1) TC SchedCLS eBPF program
// implementing EDT pacing (with sch_fq) and GCRA token-bucket shaping (without sch_fq or ingress),
// early ECN CE marking, and UDP-safe TC_ACT_STOLEN drops on egress (never returning EPERM/ENOBUFS
// to sing-box UDP sockets).
//
// Zero BTF dependency, zero loops, ~120 instructions — compatible with Linux 4.18 through 6.12+.
func BuildTCProgram(opts TCProgOpts) asm.Instructions {
	var dirMask int32 = 2 // ingress bit
	if opts.IsEgress {
		dirMask = 1 // egress bit
	}

	portLoadOff := stackDportOff
	if opts.IsEgress {
		portLoadOff = stackSportOff
	}

	var insns asm.Instructions
	emit := func(list ...asm.Instruction) {
		insns = append(insns, list...)
	}

	// =========================================================================
	// Prologue: preserve ctx in R6, zero key/ports stack slots.
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R6, asm.R1), // R6 = struct __sk_buff *skb
		asm.Mov.Imm(asm.R0, 0),
		asm.StoreMem(asm.R10, stackKeyOff, asm.R0, asm.DWord),
		asm.StoreMem(asm.R10, stackSportOff, asm.R0, asm.DWord),
	)

	// =========================================================================
	// Step 1: Global pause & direction fast-path check (~15 ns when paused).
	// =========================================================================
	emit(
		asm.LoadMapPtr(asm.R1, opts.GlobalCfgFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, int32(stackKeyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.LoadMem(asm.R1, asm.R0, globalCfgOffEnabled, asm.Word),
		asm.JEq.Imm(asm.R1, 0, "pass"), // paused -> immediate TC_ACT_OK
		asm.LoadMem(asm.R1, asm.R0, globalCfgOffFlags, asm.Word),
		asm.And.Imm(asm.R1, dirMask),
		asm.JEq.Imm(asm.R1, 0, "pass"), // direction disabled -> TC_ACT_OK
	)

	// =========================================================================
	// Step 2: Parse Ethernet header + optional 802.1Q / QinQ VLAN tags.
	// Uses bpf_skb_load_bytes so non-linear/paged skbs work cleanly without
	// direct packet-pointer verifier gymnastics.
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, 12), // offsetof(ethhdr, h_proto)
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackHdrBufOff)),
		asm.Mov.Imm(asm.R4, 2),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		asm.LoadMem(asm.R7, asm.R10, stackHdrBufOff, asm.Half),
		asm.HostTo(asm.BE, asm.R7, asm.Half), // network BE -> host u16
		asm.Mov.Imm(asm.R8, 14),              // R8 = l3_off = 14
		asm.JEq.Imm(asm.R7, ethProtoVLAN, "parse_vlan1"),
		asm.JEq.Imm(asm.R7, ethProtoQinQ, "parse_vlan1"),
		asm.Ja.Label("check_l3"),
	)

	// Single VLAN tag (802.1Q or outer 802.1AD)
	emit(
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("parse_vlan1"),
		asm.Mov.Imm(asm.R2, 16), // 14 + 2
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackHdrBufOff)),
		asm.Mov.Imm(asm.R4, 2),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		asm.LoadMem(asm.R7, asm.R10, stackHdrBufOff, asm.Half),
		asm.HostTo(asm.BE, asm.R7, asm.Half),
		asm.Mov.Imm(asm.R8, 18),
		asm.JEq.Imm(asm.R7, ethProtoVLAN, "parse_vlan2"),
		asm.Ja.Label("check_l3"),
	)

	// Inner VLAN tag (QinQ)
	emit(
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("parse_vlan2"),
		asm.Mov.Imm(asm.R2, 20), // 18 + 2
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackHdrBufOff)),
		asm.Mov.Imm(asm.R4, 2),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		asm.LoadMem(asm.R7, asm.R10, stackHdrBufOff, asm.Half),
		asm.HostTo(asm.BE, asm.R7, asm.Half),
		asm.Mov.Imm(asm.R8, 22),
	)

	// Dispatch IPv4 / IPv6 (ARP, LLDP, etc. pass untouched)
	emit(
		asm.JEq.Imm(asm.R7, ethProtoIPv4, "parse_ipv4").WithSymbol("check_l3"),
		asm.JEq.Imm(asm.R7, ethProtoIPv6, "parse_ipv6"),
		asm.Ja.Label("pass"),
	)

	// =========================================================================
	// Step 3: Parse IPv4 header -> R9 = ip_proto (6/17), R8 = l4_off.
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("parse_ipv4"),
		asm.Mov.Reg(asm.R2, asm.R8),
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackHdrBufOff)),
		asm.Mov.Imm(asm.R4, 20),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		// IPv4 protocol is at byte offset 9.
		asm.LoadMem(asm.R9, asm.R10, stackHdrBufOff+9, asm.Byte),
		asm.JEq.Imm(asm.R9, ipProtoTCP, "ipv4_proto_ok"),
		asm.JEq.Imm(asm.R9, ipProtoUDP, "ipv4_proto_ok"),
		asm.Ja.Label("pass"),

		// Skip non-first IPv4 fragments (frag_off & 0x1FFF != 0 have no L4 header).
		asm.LoadMem(asm.R1, asm.R10, stackHdrBufOff+6, asm.Half).WithSymbol("ipv4_proto_ok"),
		asm.HostTo(asm.BE, asm.R1, asm.Half),
		asm.And.Imm(asm.R1, 0x1FFF),
		asm.JNE.Imm(asm.R1, 0, "pass"),

		// Compute variable IPv4 header length: ihl = (v_ihl & 0x0F) * 4.
		asm.LoadMem(asm.R1, asm.R10, stackHdrBufOff, asm.Byte),
		asm.And.Imm(asm.R1, 0x0F),
		asm.LSh.Imm(asm.R1, 2),
		asm.JLT.Imm(asm.R1, 20, "pass"),
		asm.Add.Reg(asm.R8, asm.R1), // R8 = l3_off + ihl
		asm.Ja.Label("parse_l4"),
	)

	// =========================================================================
	// Step 4: Parse IPv6 header -> R9 = nexthdr (6/17), R8 = l3_off + 40.
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("parse_ipv6"),
		asm.Mov.Reg(asm.R2, asm.R8),
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackHdrBufOff)),
		asm.Mov.Imm(asm.R4, 8),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),
		// IPv6 nexthdr is at byte offset 6.
		asm.LoadMem(asm.R9, asm.R10, stackHdrBufOff+6, asm.Byte),
		asm.JEq.Imm(asm.R9, ipProtoTCP, "ipv6_proto_ok"),
		asm.JEq.Imm(asm.R9, ipProtoUDP, "ipv6_proto_ok"),
		asm.Ja.Label("pass"),
		asm.Add.Imm(asm.R8, 40).WithSymbol("ipv6_proto_ok"),
	)

	// =========================================================================
	// Step 5: Parse L4 TCP/UDP port & look up port_cfg[local_port].
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("parse_l4"),
		asm.Mov.Reg(asm.R2, asm.R8),
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, int32(stackSportOff)),
		asm.Mov.Imm(asm.R4, 4),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, "pass"),

		// Load sport (egress) or dport (ingress) and convert BE -> host u16.
		asm.LoadMem(asm.R7, asm.R10, portLoadOff, asm.Half),
		asm.HostTo(asm.BE, asm.R7, asm.Half),
		asm.StoreMem(asm.R10, stackKeyOff, asm.R7, asm.Word), // u32 map_key = port

		// Lookup port_cfg[port]
		asm.LoadMapPtr(asm.R1, opts.PortCfgFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, int32(stackKeyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),

		asm.LoadMem(asm.R1, asm.R0, portCfgOffRate, asm.DWord),
		asm.LoadMem(asm.R2, asm.R0, portCfgOffHorizon, asm.DWord),
		asm.JEq.Imm(asm.R2, 0, "pass"), // horizon_ns == 0 -> untracked / SSH -> fast pass!
		asm.StoreMem(asm.R10, stackRateOff, asm.R1, asm.DWord),
		asm.StoreMem(asm.R10, stackHorizonOff, asm.R2, asm.DWord),
	)

	// =========================================================================
	// Step 6: Look up port_state[port] -> R7; handle monitor-only unlimited ports,
	//         otherwise fetch monotonic time -> R8.
	// =========================================================================
	emit(
		asm.LoadMapPtr(asm.R1, opts.PortStateFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, int32(stackKeyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.Mov.Reg(asm.R7, asm.R0), // R7 = struct port_state *state

		// Monitor-only path (rate_bps == 0, horizon_ns == 1): count live bytes without throttling.
		asm.LoadMem(asm.R2, asm.R10, stackRateOff, asm.DWord),
		asm.JLT.Imm(asm.R2, minBPFRateGuard, "monitor_only"),

		asm.FnKtimeGetNs.Call(),
		asm.Mov.Reg(asm.R8, asm.R0), // R8 = now (ns)
	)

	// =========================================================================
	// Step 7: Compute serialization delay = (skb->len * 1_000_000_000) / rate_bps.
	// =========================================================================
	emit(
		asm.LoadMem(asm.R1, asm.R6, skbOffLen, asm.Word), // u32 zero-extended to u64
		asm.JEq.Imm(asm.R1, 0, "pass"),
		asm.StoreMem(asm.R10, stackPktLenOff, asm.R1, asm.DWord),
		asm.Mul.Imm(asm.R1, 1_000_000_000),
		asm.LoadMem(asm.R2, asm.R10, stackRateOff, asm.DWord),
		// Explicit non-zero divisor guard immediately before Div for older verifiers (4.19/5.4).
		asm.JLT.Imm(asm.R2, minBPFRateGuard, "pass"),
		asm.Div.Reg(asm.R1, asm.R2), // R1 = delay (ns)
	)

	// =========================================================================
	// Step 8: EDT / GCRA virtual clock scheduling.
	//   t_base = now (or max(now, skb->tstamp) when EDT is enabled)
	//   t_next = state->t_last + delay
	//   if t_next <= t_base:
	//       state->t_last = t_base
	//       state->passed_bytes += pkt_len
	//       return TC_ACT_OK
	//   queued_ns = t_next - now
	//   if queued_ns > horizon_ns:
	//       state->dropped_pkts += 1
	//       return (egress && UDP) ? TC_ACT_STOLEN : TC_ACT_SHOT
	//   state->t_last = t_next
	//   state->passed_bytes += pkt_len
	//   [if EDT] skb->tstamp = t_next
	//   [if ECN && queued_ns >= horizon_ns/2] bpf_skb_ecn_set_ce(skb)
	//   return TC_ACT_OK
	// =========================================================================
	emit(
		asm.Mov.Reg(asm.R2, asm.R8), // R2 = t_base = now
	)
	if opts.IsEgress && opts.EnableEDT {
		emit(
			asm.LoadMem(asm.R3, asm.R6, skbOffTstamp, asm.DWord), // R3 = skb->tstamp
			asm.JLE.Reg(asm.R3, asm.R2, "t_base_ready"),
			asm.Mov.Reg(asm.R2, asm.R3), // respect BBR's slower pacing timestamp
			asm.LoadMem(asm.R3, asm.R7, portStateOffTLast, asm.DWord).WithSymbol("t_base_ready"),
		)
	} else {
		emit(
			asm.LoadMem(asm.R3, asm.R7, portStateOffTLast, asm.DWord),
		)
	}

	emit(
		asm.Add.Reg(asm.R3, asm.R1),                  // R3 = t_next = t_last + delay
		asm.JLE.Reg(asm.R3, asm.R2, "idle_accept"),   // if t_next <= t_base -> idle fast accept

		// Active pacing / bucket zone: t_next > t_base >= now.
		// Using (t_next - t_base) ensures BBR's own pacing timestamp never causes false drops!
		asm.Mov.Reg(asm.R4, asm.R3),
		asm.Sub.Reg(asm.R4, asm.R2), // R4 = queued_ns = t_next - t_base
		asm.LoadMem(asm.R5, asm.R10, stackHorizonOff, asm.DWord),
	)

	if opts.IsEgress && opts.EnableEDT {
		// In sch_fq EDT mode, packets sit in sch_fq's RB-tree timing wheel (10s kernel horizon)
		// while Linux TCP TSQ + TCP_NOTSENT_LOWAT automatically backpressure local sockets.
		// Use 4x horizon (2s-4s, >= 1.5 MiB) before hard drop so even ultra-low limits (1-10 Mbps)
		// absorb full BBR STARTUP bursts with zero TCP packet drops; keep ECN CE at horizon/2.
		emit(
			asm.Mov.Reg(asm.R1, asm.R5),
			asm.LSh.Imm(asm.R1, 2),
			asm.JGT.Reg(asm.R4, asm.R1, "over_horizon"),
		)
	} else {
		emit(
			asm.JGT.Reg(asm.R4, asm.R5, "over_horizon"),
		)
	}

	emit(
		// Accepted within horizon: commit t_next & count passed bytes.
		asm.StoreMem(asm.R7, portStateOffTLast, asm.R3, asm.DWord),
		asm.LoadMem(asm.R1, asm.R10, stackPktLenOff, asm.DWord),
		asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffBytes),
	)

	if opts.IsEgress && opts.EnableEDT {
		emit(
			asm.StoreMem(asm.R6, skbOffTstamp, asm.R3, asm.DWord), // skb->tstamp = t_next
		)
	}

	if opts.EnableECN {
		emit(
			asm.RSh.Imm(asm.R5, 1), // ecn_threshold = horizon_ns / 2
			asm.JLT.Reg(asm.R4, asm.R5, "pass"),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.FnSkbEcnSetCe.Call(),
			asm.JEq.Imm(asm.R0, 0, "pass"), // 0 = non-ECT packet
			asm.Mov.Imm(asm.R1, 1),
			asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffECN),
		)
	}

	emit(
		asm.Ja.Label("pass"),
	)

	// Idle accept: update t_last = t_base, count passed bytes, pass without changing tstamp.
	emit(
		asm.StoreMem(asm.R7, portStateOffTLast, asm.R2, asm.DWord).WithSymbol("idle_accept"),
		asm.LoadMem(asm.R1, asm.R10, stackPktLenOff, asm.DWord),
		asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffBytes),
		asm.Ja.Label("pass"),
	)

	// Over horizon drop path.
	emit(
		asm.Mov.Imm(asm.R1, 1).WithSymbol("over_horizon"),
		asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffDrops),
	)
	if opts.IsEgress {
		// On egress UDP (Hysteria2/TUIC/QUIC/SOCKS5-UDP), return TC_ACT_STOLEN so
		// sch_handle_egress consumes the skb with NET_XMIT_SUCCESS and NEVER returns
		// EPERM/ENOBUFS to sing-box's sendmsg() syscall (zero crash, zero log spam!).
		emit(
			asm.JEq.Imm(asm.R9, ipProtoUDP, "ret_stolen"),
		)
	}
	emit(
		asm.Mov.Imm(asm.R0, tcActShot),
		asm.Return(),
	)

	if opts.IsEgress {
		emit(
			asm.Mov.Imm(asm.R0, tcActStolen).WithSymbol("ret_stolen"),
			asm.Return(),
		)
	}

	// Monitor-only exit: record passed_bytes for unlimited ports with zero throttling.
	emit(
		asm.LoadMem(asm.R1, asm.R6, skbOffLen, asm.Word).WithSymbol("monitor_only"),
		asm.JEq.Imm(asm.R1, 0, "pass"),
		asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffBytes),
	)

	// Default pass exit.
	emit(
		asm.Mov.Imm(asm.R0, tcActOK).WithSymbol("pass"),
		asm.Return(),
	)

	return insns
}
