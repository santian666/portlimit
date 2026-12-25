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

	// TCP small control packet exemption threshold (bytes on Ethernet frame):
	// Ethernet(14) + QinQ(8) + IPv6(40) + TCP(20..52 incl. timestamps & 3 SACK blocks) <= 114 bytes.
	// Pure ACKs, SACKs, SYNs, FINs, and RSTs are counted in passed_bytes but NEVER dropped or delayed.
	tcpControlMaxLen = 120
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
	// Step 6: Look up port_state[port] -> R7; fast-path monitor-only ports and
	//         small TCP control/ACK packets (<= 120B: SYN/FIN/RST/pure ACK/SACK).
	// =========================================================================
	emit(
		asm.LoadMapPtr(asm.R1, opts.PortStateFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, int32(stackKeyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.Mov.Reg(asm.R7, asm.R0), // R7 = struct port_state *state

		// Load skb->len (u32 zero-extended to u64) and persist for accounting.
		asm.LoadMem(asm.R1, asm.R6, skbOffLen, asm.Word),
		asm.JEq.Imm(asm.R1, 0, "pass"),
		asm.StoreMem(asm.R10, stackPktLenOff, asm.R1, asm.DWord),

		// Fast-path 1: monitor-only port (rate_bps == 0, horizon_ns == 1) -> count bytes, zero throttle.
		asm.LoadMem(asm.R2, asm.R10, stackRateOff, asm.DWord),
		asm.JLT.Imm(asm.R2, minBPFRateGuard, "count_and_pass"),

		// Fast-path 2: TCP control/ACK packets (<= 120B) NEVER drop and NEVER add pacing delay,
		// preventing ACK starvation and upload/download mutual stalls.
		asm.JNE.Imm(asm.R9, ipProtoTCP, "do_schedule"),
		asm.JLE.Imm(asm.R1, tcpControlMaxLen, "count_and_pass"),
	)

	// =========================================================================
	// Step 7: Fetch monotonic clock -> R8, compute delay = (pkt_len * 1e9) / rate_bps.
	// =========================================================================
	emit(
		asm.FnKtimeGetNs.Call().WithSymbol("do_schedule"),
		asm.Mov.Reg(asm.R8, asm.R0), // R8 = now (ns)

		asm.LoadMem(asm.R1, asm.R10, stackPktLenOff, asm.DWord),
		asm.Mul.Imm(asm.R1, 1_000_000_000),
		asm.LoadMem(asm.R2, asm.R10, stackRateOff, asm.DWord),
		// Explicit non-zero divisor guard immediately before Div for older verifiers (4.19/5.4).
		asm.JLT.Imm(asm.R2, minBPFRateGuard, "pass"),
		asm.Div.Reg(asm.R1, asm.R2), // R1 = delay (ns)
	)

	// =========================================================================
	// Step 8: Work-conserving Check-Before-Add EDT / TCP-friendly GCRA+RED.
	//
	//   t_base = now (or max(now, skb->tstamp) in EDT egress mode)
	//   t_old  = state->t_last
	//   if t_old <= t_base:
	//       state->t_last = t_base + delay   // idle packet departs immediately (0ms delay)
	//       return TC_ACT_OK
	//   backlog_ns = t_old - t_base          // check debt BEFORE adding delay so 64KB GRO/GSO
	//                                        // super-packets are NEVER starved by small packets!
	//
	//   [EDT egress]:
	//     hard drop only if backlog_ns > 2 * horizon_ns (always < sch_fq 10s horizon);
	//     commit state->t_last = t_old + delay; skb->tstamp = t_old; optional ECN at horizon/2.
	//
	//   [Ingress & non-EDT GCRA]:
	//     hard drop if backlog_ns > horizon_ns;
	//     at [50%..100%] horizon: mark ECN CE if supported;
	//     at [75%..100%] horizon: for non-ECN TCP, gentle 1/16 (6.25%) early single-packet drop
	//       while 25% burst headroom remains so subsequent packets PASS and trigger clean
	//       TCP Fast Retransmit (SACK) instead of tail-drop RTO collapse!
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
		asm.JLE.Reg(asm.R3, asm.R2, "idle_accept"), // t_old <= t_base -> idle fast accept

		// Busy bucket: t_old > t_base >= now.
		asm.Mov.Reg(asm.R4, asm.R3),
		asm.Sub.Reg(asm.R4, asm.R2), // R4 = backlog_ns = t_old - t_base
		asm.LoadMem(asm.R5, asm.R10, stackHorizonOff, asm.DWord),
	)

	if opts.IsEgress && opts.EnableEDT {
		// EDT mode: allow 2x horizon (1.6s..3.0s) in sch_fq's 10s RB-tree while TSQ backpressures
		// local TCP sockets losslessly. Stamp skb->tstamp = t_old (guaranteed <= 3.0s < 10s).
		emit(
			asm.Mov.Reg(asm.R0, asm.R5),
			asm.LSh.Imm(asm.R0, 1), // 2 * horizon_ns
			asm.JGT.Reg(asm.R4, asm.R0, "over_horizon"),

			asm.Mov.Reg(asm.R0, asm.R3),
			asm.Add.Reg(asm.R0, asm.R1), // t_old + delay
			asm.StoreMem(asm.R7, portStateOffTLast, asm.R0, asm.DWord),
			asm.StoreMem(asm.R6, skbOffTstamp, asm.R3, asm.DWord), // depart at t_old
		)
		if opts.EnableECN {
			emit(
				asm.RSh.Imm(asm.R5, 1), // ecn_threshold = horizon_ns / 2
				asm.JLT.Reg(asm.R4, asm.R5, "count_and_pass"),
				asm.Mov.Reg(asm.R1, asm.R6),
				asm.FnSkbEcnSetCe.Call(),
				asm.JEq.Imm(asm.R0, 0, "count_and_pass"),
				asm.Mov.Imm(asm.R1, 1),
				asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffECN),
			)
		}
		emit(
			asm.Ja.Label("count_and_pass"),
		)
	} else {
		// Ingress & non-EDT GCRA: Check-Before-Add + ECN + gentle 1/16 early TCP RED.
		emit(
			asm.JGT.Reg(asm.R4, asm.R5, "over_horizon"),

			// Preserve t_new = t_old + delay in callee-saved R8 (now is no longer needed).
			asm.Mov.Reg(asm.R8, asm.R3),
			asm.Add.Reg(asm.R8, asm.R1),

			// Green zone (< 50% horizon): accept immediately with zero extra helper calls.
			asm.Mov.Reg(asm.R0, asm.R5),
			asm.RSh.Imm(asm.R0, 1),
			asm.JLT.Reg(asm.R4, asm.R0, "commit_accept"),
		)

		if opts.EnableECN {
			// Spill backlog_ns to dead header scratch slot [FP-64] before helper clobbers R4.
			emit(
				asm.StoreMem(asm.R10, stackHdrBufOff, asm.R4, asm.DWord),
				asm.Mov.Reg(asm.R1, asm.R6),
				asm.FnSkbEcnSetCe.Call(),
				asm.JEq.Imm(asm.R0, 0, "try_early_red"),
				asm.Mov.Imm(asm.R1, 1),
				asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffECN),
				asm.Ja.Label("commit_accept"),

				// Not ECN-capable: reload backlog_ns & horizon_ns for gentle early TCP RED.
				asm.JNE.Imm(asm.R9, ipProtoTCP, "commit_accept").WithSymbol("try_early_red"),
				asm.LoadMem(asm.R4, asm.R10, stackHdrBufOff, asm.DWord),
				asm.LoadMem(asm.R5, asm.R10, stackHorizonOff, asm.DWord),
			)
		} else {
			emit(
				asm.JNE.Imm(asm.R9, ipProtoTCP, "commit_accept"),
			)
		}

		// Gentle early single-packet TCP RED at >= 75% horizon (1 in 16 = 6.25% probability).
		emit(
			asm.Mov.Reg(asm.R0, asm.R5),
			asm.RSh.Imm(asm.R0, 2), // horizon / 4
			asm.Sub.Reg(asm.R5, asm.R0), // 3/4 * horizon
			asm.JLT.Reg(asm.R4, asm.R5, "commit_accept"),
			asm.FnGetPrandomU32.Call(),
			asm.And.Imm(asm.R0, 15),
			asm.JEq.Imm(asm.R0, 0, "over_horizon"),
		)

		emit(
			asm.StoreMem(asm.R7, portStateOffTLast, asm.R8, asm.DWord).WithSymbol("commit_accept"),
			asm.Ja.Label("count_and_pass"),
		)
	}

	// Idle accept: packet departs immediately (0ms delay), charge its wire duration to t_last.
	emit(
		asm.Add.Reg(asm.R2, asm.R1).WithSymbol("idle_accept"),
		asm.StoreMem(asm.R7, portStateOffTLast, asm.R2, asm.DWord),
		asm.Ja.Label("count_and_pass"),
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

	// Shared byte-accounting pass exit (used by monitor-only, TCP control, idle, and active accepts).
	emit(
		asm.LoadMem(asm.R1, asm.R10, stackPktLenOff, asm.DWord).WithSymbol("count_and_pass"),
		asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, portStateOffBytes),
	)

	// Default pass exit.
	emit(
		asm.Mov.Imm(asm.R0, tcActOK).WithSymbol("pass"),
		asm.Return(),
	)

	return insns
}
