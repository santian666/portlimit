//go:build linux

package engine

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"portlimit/internal/discovery"
)

const (
	// Unique TC filter identity so we never collide with or delete other apps' clsact filters.
	tcFilterPriority      uint16 = 49152
	tcFilterHandleEgress  uint32 = 1
	tcFilterHandleIngress uint32 = 2
	tcFilterNameEgress           = "portlimit_egress"
	tcFilterNameIngress          = "portlimit_ingress"
)

type bpfGlobalCfg struct {
	Enabled  uint32
	Flags    uint32
	Reserved uint64
}

type bpfPortCfg struct {
	RateBps   uint64
	HorizonNs uint64
}

type bpfPortState struct {
	TLast       uint64
	PassedBytes uint64
	DroppedPkts uint64
	ECNMarked   uint64
}

type attachedNIC struct {
	info      discovery.NICInfo
	usingEDT  bool
	egressOK  bool
	ingressOK bool
}

// EBPFEngine implements zero-conflict O(1) rate limiting via Linux TC clsact + eBPF.
// On NICs with sch_fq (or mq+fq), egress uses EDT (skb->tstamp) pacing with zero drops
// and full BBR harmony; on non-fq NICs and ingress, it uses GCRA + early ECN CE marking.
type EBPFEngine struct {
	mu           sync.Mutex
	edtSupported bool
	ecnSupported bool

	globalCfgMap    *ebpf.Map
	portCfgMap      *ebpf.Map
	egressStateMap  *ebpf.Map
	ingressStateMap *ebpf.Map

	progEgressEDT   *ebpf.Program // optional: nil on kernels < 5.0 without __sk_buff->tstamp
	progEgressGCRA  *ebpf.Program
	progIngressGCRA *ebpf.Program

	// Shadow copy avoids redundant bpf() syscalls on steady-state reconcile.
	shadowCfg [65536]bpfPortCfg
	attached  map[int]*attachedNIC
	closed    bool
}

// NewEBPFEngine creates all BPF maps and loads TC SchedCLS programs.
// Automatically degrades gracefully across Linux versions:
//   - Linux >= 5.1: GCRA + EDT (skb->tstamp) + ECN (bpf_skb_ecn_set_ce)
//   - Linux 5.0   : GCRA + EDT (skb->tstamp), no ECN
//   - Linux 4.18-4.19 (e.g. Debian 10): GCRA native eBPF (no EDT/ECN)
func NewEBPFEngine() (*EBPFEngine, error) {
	// Required on kernels < 5.11 (Debian 10/11, Ubuntu 20.04) so 5MB BPF maps don't hit EPERM.
	_ = rlimit.RemoveMemlock()

	e := &EBPFEngine{
		attached: make(map[int]*attachedNIC),
	}

	var err error
	e.globalCfgMap, err = ebpf.NewMap(&ebpf.MapSpec{
		Name:       "pl_global_cfg",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(bpfGlobalCfg{})),
		MaxEntries: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("create global_cfg map: %w", err)
	}

	e.portCfgMap, err = ebpf.NewMap(&ebpf.MapSpec{
		Name:       "pl_port_cfg",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(bpfPortCfg{})),
		MaxEntries: 65536,
	})
	if err != nil {
		e.closeMapsAndProgs()
		return nil, fmt.Errorf("create port_cfg map: %w", err)
	}

	e.egressStateMap, err = ebpf.NewMap(&ebpf.MapSpec{
		Name:       "pl_egress_st",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(bpfPortState{})),
		MaxEntries: 65536,
	})
	if err != nil {
		e.closeMapsAndProgs()
		return nil, fmt.Errorf("create egress_state map: %w", err)
	}

	e.ingressStateMap, err = ebpf.NewMap(&ebpf.MapSpec{
		Name:       "pl_ingress_st",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(bpfPortState{})),
		MaxEntries: 65536,
	})
	if err != nil {
		e.closeMapsAndProgs()
		return nil, fmt.Errorf("create ingress_state map: %w", err)
	}

	// Step 1: Load mandatory GCRA egress + ingress programs (try with ECN first, fall back to no-ECN).
	if err := e.loadGCRAPrograms(true); err != nil {
		e.closeProgs()
		if err2 := e.loadGCRAPrograms(false); err2 != nil {
			e.closeMapsAndProgs()
			return nil, fmt.Errorf("load eBPF programs (with ECN: %v; without ECN: %w)", err, err2)
		}
		e.ecnSupported = false
	} else {
		e.ecnSupported = true
	}

	// Step 2: Best-effort load EDT (skb->tstamp) egress program (requires Linux >= 5.0).
	// On Linux 4.19 (Debian 10), skb->tstamp is not exposed to BPF; GCRA egress still runs natively.
	if edtProg, err := e.loadSingleProg("pl_egress_edt", TCProgOpts{
		IsEgress:    true,
		EnableEDT:   true,
		EnableECN:   e.ecnSupported,
		GlobalCfgFD: e.globalCfgMap.FD(),
		PortCfgFD:   e.portCfgMap.FD(),
		PortStateFD: e.egressStateMap.FD(),
	}); err == nil {
		e.progEgressEDT = edtProg
		e.edtSupported = true
	}

	return e, nil
}

func (e *EBPFEngine) loadSingleProg(name string, opts TCProgOpts) (*ebpf.Program, error) {
	insns := BuildTCProgram(opts)
	return ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         name,
		Type:         ebpf.SchedCLS,
		Instructions: insns,
		License:      "Dual MIT/GPL",
	})
}

func (e *EBPFEngine) loadGCRAPrograms(enableECN bool) error {
	var err error
	e.progEgressGCRA, err = e.loadSingleProg("pl_egress_gcra", TCProgOpts{
		IsEgress:    true,
		EnableEDT:   false,
		EnableECN:   enableECN,
		GlobalCfgFD: e.globalCfgMap.FD(),
		PortCfgFD:   e.portCfgMap.FD(),
		PortStateFD: e.egressStateMap.FD(),
	})
	if err != nil {
		return err
	}

	e.progIngressGCRA, err = e.loadSingleProg("pl_ingress_gcra", TCProgOpts{
		IsEgress:    false,
		EnableEDT:   false,
		EnableECN:   enableECN,
		GlobalCfgFD: e.globalCfgMap.FD(),
		PortCfgFD:   e.portCfgMap.FD(),
		PortStateFD: e.ingressStateMap.FD(),
	})
	if err != nil {
		return err
	}
	return nil
}

func (e *EBPFEngine) Info() EngineInfo {
	e.mu.Lock()
	defer e.mu.Unlock()

	atts := make([]NICAttachment, 0, len(e.attached))
	for _, a := range e.attached {
		mode := "GCRA (令牌桶+ECN)"
		if !e.ecnSupported {
			mode = "GCRA (平滑令牌桶)"
		}
		if a.usingEDT {
			mode = "EDT (fq无损平滑)"
		}
		atts = append(atts, NICAttachment{
			Name:       a.info.Name,
			Index:      a.info.Index,
			RootQdisc:  a.info.RootQdisc,
			EgressMode: mode,
			ECNActive:  e.ecnSupported,
			Attached:   a.egressOK && a.ingressOK,
		})
	}
	sort.Slice(atts, func(i, j int) bool { return atts[i].Name < atts[j].Name })

	return EngineInfo{
		Backend:      "ebpf-clsact",
		EDTSupported: e.edtSupported,
		ECNSupported: e.ecnSupported,
		Attachments:  atts,
	}
}

func (e *EBPFEngine) SyncNICs(nics []discovery.NICInfo) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("engine closed")
	}

	desired := make(map[int]discovery.NICInfo, len(nics))
	for _, n := range nics {
		desired[n.Index] = n
	}

	// Detach NICs no longer in desired set.
	for idx := range e.attached {
		if _, keep := desired[idx]; !keep {
			detachNICFilters(idx)
			delete(e.attached, idx)
		}
	}

	var firstErr error
	for _, n := range nics {
		prev := e.attached[n.Index]
		useEDT := n.SupportsFQ && e.progEgressEDT != nil
		egressProg := e.progEgressGCRA
		if useEDT {
			egressProg = e.progEgressEDT
		}

		// Verify existing filters are still present (self-heal if an external script wiped clsact).
		needAttach := prev == nil || prev.usingEDT != useEDT || !filtersPresent(n.Index)
		if !needAttach {
			prev.info = n
			continue
		}

		if err := ensureClsact(n.Index); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("ensure clsact on %s: %w", n.Name, err)
			}
			continue
		}

		egErr := replaceTCFilter(n.Index, netlink.HANDLE_MIN_EGRESS, tcFilterHandleEgress, tcFilterNameEgress, egressProg.FD())
		inErr := replaceTCFilter(n.Index, netlink.HANDLE_MIN_INGRESS, tcFilterHandleIngress, tcFilterNameIngress, e.progIngressGCRA.FD())
		if egErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("attach egress on %s: %w", n.Name, egErr)
		}
		if inErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("attach ingress on %s: %w", n.Name, inErr)
		}

		e.attached[n.Index] = &attachedNIC{
			info:      n,
			usingEDT:  useEDT,
			egressOK:  egErr == nil,
			ingressOK: inErr == nil,
		}
	}

	return firstErr
}

func (e *EBPFEngine) SetGlobal(enabled bool, dirFlags uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("engine closed")
	}
	var en uint32
	if enabled {
		en = 1
	}
	val := bpfGlobalCfg{
		Enabled: en,
		Flags:   dirFlags,
	}
	key := uint32(0)
	return e.globalCfgMap.Put(&key, &val)
}

func (e *EBPFEngine) SyncPorts(desired map[uint16]PortConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("engine closed")
	}

	for port := 0; port < 65536; port++ {
		var want bpfPortCfg
		if cfg, ok := desired[uint16(port)]; ok && (cfg.RateBps > 0 || cfg.HorizonNs > 0) {
			want = bpfPortCfg{
				RateBps:   cfg.RateBps,
				HorizonNs: cfg.HorizonNs,
			}
		}
		if e.shadowCfg[port] == want {
			continue
		}
		key := uint32(port)
		if err := e.portCfgMap.Put(&key, &want); err != nil {
			return fmt.Errorf("update port %d in BPF map: %w", port, err)
		}
		e.shadowCfg[port] = want
	}
	return nil
}

func (e *EBPFEngine) ReadCounters(ports []uint16) (map[uint16]PortCounters, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errors.New("engine closed")
	}

	res := make(map[uint16]PortCounters, len(ports))
	var egSt, inSt bpfPortState
	for _, p := range ports {
		key := uint32(p)
		var c PortCounters
		if err := e.egressStateMap.Lookup(&key, &egSt); err == nil {
			c.EgressBytes = egSt.PassedBytes
			c.EgressDrops = egSt.DroppedPkts
			c.EgressECN = egSt.ECNMarked
		}
		if err := e.ingressStateMap.Lookup(&key, &inSt); err == nil {
			c.IngressBytes = inSt.PassedBytes
			c.IngressDrops = inSt.DroppedPkts
			c.IngressECN = inSt.ECNMarked
		}
		res[p] = c
	}
	return res, nil
}

func (e *EBPFEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true

	for idx := range e.attached {
		detachNICFilters(idx)
	}
	e.attached = make(map[int]*attachedNIC)
	e.closeMapsAndProgs()
	return nil
}

func (e *EBPFEngine) closeProgs() {
	if e.progEgressEDT != nil {
		_ = e.progEgressEDT.Close()
		e.progEgressEDT = nil
	}
	if e.progEgressGCRA != nil {
		_ = e.progEgressGCRA.Close()
		e.progEgressGCRA = nil
	}
	if e.progIngressGCRA != nil {
		_ = e.progIngressGCRA.Close()
		e.progIngressGCRA = nil
	}
}

func (e *EBPFEngine) closeMapsAndProgs() {
	e.closeProgs()
	if e.globalCfgMap != nil {
		_ = e.globalCfgMap.Close()
		e.globalCfgMap = nil
	}
	if e.portCfgMap != nil {
		_ = e.portCfgMap.Close()
		e.portCfgMap = nil
	}
	if e.egressStateMap != nil {
		_ = e.egressStateMap.Close()
		e.egressStateMap = nil
	}
	if e.ingressStateMap != nil {
		_ = e.ingressStateMap.Close()
		e.ingressStateMap = nil
	}
}

// ensureClsact attaches the stateless clsact qdisc at ffff: without modifying the root qdisc.
func ensureClsact(linkIndex int) error {
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: linkIndex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	err := netlink.QdiscAdd(qdisc)
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	return nil
}

func replaceTCFilter(linkIndex int, parent uint32, handle uint32, name string, progFD int) error {
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkIndex,
			Parent:    parent,
			Handle:    handle,
			Protocol:  unix.ETH_P_ALL,
			Priority:  tcFilterPriority,
		},
		Fd:           progFD,
		Name:         name,
		DirectAction: true,
	}
	return netlink.FilterReplace(filter)
}

func filtersPresent(linkIndex int) bool {
	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return false
	}
	hasEgress := hasOurFilter(link, netlink.HANDLE_MIN_EGRESS, tcFilterNameEgress)
	hasIngress := hasOurFilter(link, netlink.HANDLE_MIN_INGRESS, tcFilterNameIngress)
	return hasEgress && hasIngress
}

func hasOurFilter(link netlink.Link, parent uint32, name string) bool {
	filters, err := netlink.FilterList(link, parent)
	if err != nil {
		return false
	}
	for _, f := range filters {
		if bf, ok := f.(*netlink.BpfFilter); ok {
			if bf.Priority == tcFilterPriority && bf.Name == name {
				return true
			}
		}
	}
	return false
}

// detachNICFilters deletes ONLY portlimit's own filters. If clsact has zero remaining filters
// (from any software), clsact itself is cleanly removed; otherwise clsact is preserved untouched.
func detachNICFilters(linkIndex int) {
	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return
	}
	for _, parent := range []uint32{netlink.HANDLE_MIN_EGRESS, netlink.HANDLE_MIN_INGRESS} {
		filters, err := netlink.FilterList(link, parent)
		if err != nil {
			continue
		}
		for _, f := range filters {
			if bf, ok := f.(*netlink.BpfFilter); ok {
				if bf.Priority == tcFilterPriority && (bf.Name == tcFilterNameEgress || bf.Name == tcFilterNameIngress) {
					_ = netlink.FilterDel(bf)
				}
			}
		}
	}

	// Only remove clsact if completely empty (never interfere with Cilium/other clsact users).
	egLeft, _ := netlink.FilterList(link, netlink.HANDLE_MIN_EGRESS)
	inLeft, _ := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if len(egLeft) == 0 && len(inLeft) == 0 {
		qdisc := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: linkIndex,
				Handle:    netlink.MakeHandle(0xffff, 0),
				Parent:    netlink.HANDLE_CLSACT,
			},
			QdiscType: "clsact",
		}
		_ = netlink.QdiscDel(qdisc)
	}
}

// CleanupAllEBPFHooks removes any lingering portlimit TC filters from all interfaces on the host.
// Uses a single QdiscList(nil) dump so servers with thousands of VLAN subinterfaces clean up in
// ~5ms instead of issuing thousands of per-link RTNL syscalls.
func CleanupAllEBPFHooks() {
	qdiscs, err := netlink.QdiscList(nil)
	if err != nil {
		return
	}
	seen := make(map[int]bool)
	for _, q := range qdiscs {
		if q.Type() != "clsact" {
			continue
		}
		idx := q.Attrs().LinkIndex
		if idx > 0 && !seen[idx] {
			seen[idx] = true
			detachNICFilters(idx)
		}
	}
}
