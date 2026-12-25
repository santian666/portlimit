//go:build linux

package discovery

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DiscoverExternalNICs finds active external Ethernet interfaces suitable for clsact attachment.
// If explicitNames is non-empty, only those interfaces are returned (if they exist and are Ethernet).
// Otherwise, auto-detects external physical NICs while avoiding virtual tunnels, loopback,
// container bridges, and double-counting of VLAN subinterfaces or bond masters/slaves.
func DiscoverExternalNICs(explicitNames []string) ([]NICInfo, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list network links: %w", err)
	}

	if len(explicitNames) > 0 {
		want := make(map[string]bool, len(explicitNames))
		for _, n := range explicitNames {
			n = strings.TrimSpace(n)
			if n != "" {
				want[n] = true
			}
		}
		ipCounts := fetchAllGlobalIPCounts()
		qdiscsByLink := fetchAllQdiscsByLink()
		var out []NICInfo
		for _, l := range links {
			attrs := l.Attrs()
			if !want[attrs.Name] {
				continue
			}
			if attrs.EncapType != "ether" {
				continue
			}
			out = append(out, inspectLinkCached(l, ipCounts[attrs.Index], qdiscsByLink[attrs.Index]))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, nil
	}

	// Build index map and identify bond/bridge masters that have physical slaves.
	byIndex := make(map[int]netlink.Link, len(links))
	mastersWithPhysSlaves := make(map[int]bool)
	for _, l := range links {
		byIndex[l.Attrs().Index] = l
	}
	for _, l := range links {
		attrs := l.Attrs()
		if attrs.MasterIndex != 0 && attrs.EncapType == "ether" && l.Type() == "device" && !IsVirtualOrExcludedNIC(attrs.Name) {
			mastersWithPhysSlaves[attrs.MasterIndex] = true
		}
	}

	// Single-syscall dumps for routes, addresses, and qdiscs across all links.
	// Crucial for 2,500+ VLAN servers (O(N) ~10ms instead of O(N^2) 10+ seconds!).
	defaultRouteIfaces := detectDefaultRouteIfaces()
	ipCounts := fetchAllGlobalIPCounts()
	qdiscsByLink := fetchAllQdiscsByLink()

	getIPCount := func(l netlink.Link) int {
		if l == nil {
			return 0
		}
		return ipCounts[l.Attrs().Index]
	}

	// Track parent links that carry active VLAN / macvlan / ipvlan subinterfaces (e.g. 1-IP-per-VLAN
	// servers where the parent physical NIC itself has 0 IPs and all IPs/routes live on ethX.YYY).
	// Also aggregate child IP counts onto parent for accurate diagnostics.
	parentHasActiveSub := make(map[int]bool)
	parentSubIPCount := make(map[int]int)
	for _, l := range links {
		lt := l.Type()
		if lt != "vlan" && lt != "macvlan" && lt != "ipvlan" {
			continue
		}
		attrs := l.Attrs()
		if attrs.Flags&net.FlagUp == 0 || attrs.ParentIndex == 0 {
			continue
		}
		subIPs := getIPCount(l)
		if subIPs > 0 || defaultRouteIfaces[attrs.Index] {
			parentHasActiveSub[attrs.ParentIndex] = true
			parentSubIPCount[attrs.ParentIndex] += subIPs
		}
	}

	selectedIndices := make(map[int]bool)
	var candidates []netlink.Link

	for _, l := range links {
		attrs := l.Attrs()
		if attrs.Flags&net.FlagUp == 0 {
			continue
		}
		if attrs.Flags&net.FlagLoopback != 0 {
			continue
		}
		if attrs.EncapType != "ether" {
			continue
		}
		if IsVirtualOrExcludedNIC(attrs.Name) {
			continue
		}

		// Skip VLAN / macvlan / ipvlan subinterfaces if their parent Ethernet NIC exists;
		// our eBPF parser handles both hardware-offloaded and inline 802.1Q / QinQ VLAN tags
		// directly on the parent physical NIC, preventing double-counting and avoiding
		// attaching hundreds of redundant filters on VLAN-per-IP servers!
		if (l.Type() == "vlan" || l.Type() == "macvlan" || l.Type() == "ipvlan") && attrs.ParentIndex != 0 {
			if parent, ok := byIndex[attrs.ParentIndex]; ok && parent.Attrs().EncapType == "ether" {
				continue
			}
		}

		// Skip bond/bridge masters when we will attach to their physical leaf slaves
		// (leaf slaves actually hold the hardware TX queues and fq qdiscs, whereas bond0 uses noqueue).
		if (l.Type() == "bond" || l.Type() == "bridge") && mastersWithPhysSlaves[attrs.Index] {
			continue
		}

		// Keep physical devices ("device"), bond/team without physical slaves, or interfaces
		// that carry default routes, global IPs, or active VLAN/macvlan children (including via bond master).
		isLeafPhys := l.Type() == "device"
		hasDefault := defaultRouteIfaces[attrs.Index] || (attrs.MasterIndex != 0 && defaultRouteIfaces[attrs.MasterIndex])
		hasGlobalIP := getIPCount(l) > 0 || (attrs.MasterIndex != 0 && getIPCount(byIndex[attrs.MasterIndex]) > 0)
		hasActiveSub := parentHasActiveSub[attrs.Index] || (attrs.MasterIndex != 0 && parentHasActiveSub[attrs.MasterIndex])

		if isLeafPhys && (hasDefault || hasGlobalIP || hasActiveSub) {
			candidates = append(candidates, l)
			selectedIndices[attrs.Index] = true
		} else if !isLeafPhys && (l.Type() == "bond" || l.Type() == "vlan") && (hasDefault || hasGlobalIP || hasActiveSub) {
			candidates = append(candidates, l)
			selectedIndices[attrs.Index] = true
		}
	}

	// Fallback: if nothing had a global IP yet (e.g. early boot DHCP or AnyIP on lo/dummy0),
	// include any UP non-virtual physical Ethernet device ("device").
	if len(candidates) == 0 {
		for _, l := range links {
			attrs := l.Attrs()
			if attrs.Flags&net.FlagUp == 0 || attrs.Flags&net.FlagLoopback != 0 {
				continue
			}
			if attrs.EncapType == "ether" && l.Type() == "device" && !IsVirtualOrExcludedNIC(attrs.Name) {
				if !selectedIndices[attrs.Index] {
					candidates = append(candidates, l)
					selectedIndices[attrs.Index] = true
				}
			}
		}
	}

	out := make([]NICInfo, 0, len(candidates))
	for _, l := range candidates {
		attrs := l.Attrs()
		totalIPs := getIPCount(l) + parentSubIPCount[attrs.Index]
		if attrs.MasterIndex != 0 {
			totalIPs += parentSubIPCount[attrs.MasterIndex]
		}
		out = append(out, inspectLinkCached(l, totalIPs, qdiscsByLink[attrs.Index]))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func inspectLinkCached(l netlink.Link, ipCount int, qdiscs []netlink.Qdisc) NICInfo {
	attrs := l.Attrs()
	rootQdisc, supportsFQ := inspectRootQdiscSlice(qdiscs)
	return NICInfo{
		Name:       attrs.Name,
		Index:      attrs.Index,
		MTU:        attrs.MTU,
		RootQdisc:  rootQdisc,
		SupportsFQ: supportsFQ,
		IPCount:    ipCount,
	}
}

// InspectRootQdisc inspects a link's root qdisc without modifying anything.
func InspectRootQdisc(l netlink.Link) (string, bool) {
	qdiscs, err := netlink.QdiscList(l)
	if err != nil {
		return "unknown", false
	}
	return inspectRootQdiscSlice(qdiscs)
}

func inspectRootQdiscSlice(qdiscs []netlink.Qdisc) (string, bool) {
	if len(qdiscs) == 0 {
		return "none", false
	}
	var rootType string
	var rootHandle uint32
	for _, q := range qdiscs {
		qa := q.Attrs()
		if qa.Parent == netlink.HANDLE_ROOT {
			rootType = q.Type()
			rootHandle = qa.Handle
			break
		}
	}
	if rootType == "" {
		return "none", false
	}
	if rootType == "fq" {
		return "fq", true
	}
	if rootType == "mq" || rootType == "mqprio" {
		rootMajor := rootHandle & 0xffff0000
		fqChildren := 0
		otherChildren := 0
		var childName string
		for _, q := range qdiscs {
			qa := q.Attrs()
			if qa.Parent == netlink.HANDLE_ROOT || qa.Parent == netlink.HANDLE_INGRESS {
				continue
			}
			if (qa.Parent & 0xffff0000) == rootMajor {
				childName = q.Type()
				if q.Type() == "fq" {
					fqChildren++
				} else {
					otherChildren++
				}
			}
		}
		if fqChildren > 0 && otherChildren == 0 {
			return rootType + "+fq", true
		}
		if childName != "" {
			return rootType + "+" + childName, false
		}
	}
	return rootType, false
}

func fetchAllGlobalIPCounts() map[int]int {
	counts := make(map[int]int)
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return counts
	}
	for _, a := range addrs {
		if a.IP != nil && a.IP.IsGlobalUnicast() && a.LinkIndex > 0 {
			counts[a.LinkIndex]++
		}
	}
	return counts
}

func fetchAllQdiscsByLink() map[int][]netlink.Qdisc {
	res := make(map[int][]netlink.Qdisc)
	qdiscs, err := netlink.QdiscList(nil)
	if err != nil {
		return res
	}
	for _, q := range qdiscs {
		idx := q.Attrs().LinkIndex
		if idx > 0 {
			res[idx] = append(res[idx], q)
		}
	}
	return res
}

func detectDefaultRouteIfaces() map[int]bool {
	res := make(map[int]bool)
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteList(nil, family)
		if err != nil {
			continue
		}
		for _, r := range routes {
			if r.Dst == nil {
				if r.LinkIndex > 0 {
					res[r.LinkIndex] = true
				}
				for _, mp := range r.MultiPath {
					if mp.LinkIndex > 0 {
						res[mp.LinkIndex] = true
					}
				}
			} else {
				ones, _ := r.Dst.Mask.Size()
				if ones == 0 && r.LinkIndex > 0 {
					res[r.LinkIndex] = true
				}
			}
		}
	}
	return res
}

// SyncDefaultFQOnNICs ensures stock default_qdisc (fq_codel / pfifo_fast) is promoted to "fq"
// (and passive tcp_ecn=2 promoted to active tcp_ecn=1 for early ECN CE signaling), then atomically
// refreshes any physical NIC still stuck on stock default qdiscs (fq_codel / mq+fq_codel / pfifo_fast)
// via Netlink (preserving multi-queue `mq` as `mq+fq`, or `fq` on single-queue NICs) without touching
// clsact or custom qdiscs like cake/htb.
// Returns a slice of human-readable change descriptions and the first non-fatal error if any.
func SyncDefaultFQOnNICs(nics []NICInfo) ([]string, error) {
	defaultQdisc := readSysctl("/proc/sys/net/core/default_qdisc")
	if IsStockNonFQQdisc(defaultQdisc) {
		if err := os.WriteFile("/proc/sys/net/core/default_qdisc", []byte("fq\n"), 0o644); err == nil {
			defaultQdisc = readSysctl("/proc/sys/net/core/default_qdisc")
		}
	}
	if readSysctl("/proc/sys/net/ipv4/tcp_ecn") == "2" {
		_ = os.WriteFile("/proc/sys/net/ipv4/tcp_ecn", []byte("1\n"), 0o644)
	}
	if defaultQdisc != "fq" {
		return nil, nil
	}

	var changes []string
	var firstErr error
	for i := range nics {
		shouldSync, useMQ := ShouldSyncNICRootToFQ(defaultQdisc, nics[i])
		if !shouldSync {
			continue
		}
		oldQdisc := nics[i].RootQdisc
		var err error
		if useMQ {
			err = replaceRootQdisc(nics[i].Index, "mq")
			if err != nil {
				// Fallback to single-queue fq if mq replace is rejected.
				err = replaceRootQdisc(nics[i].Index, "fq")
			}
		} else {
			err = replaceRootQdisc(nics[i].Index, "fq")
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("sync %s root qdisc (%s -> fq): %w", nics[i].Name, oldQdisc, err)
			}
			continue
		}

		if link, lerr := netlink.LinkByIndex(nics[i].Index); lerr == nil {
			newRoot, supportsFQ := InspectRootQdisc(link)
			nics[i].RootQdisc = newRoot
			nics[i].SupportsFQ = supportsFQ
			if newRoot != oldQdisc {
				changes = append(changes, fmt.Sprintf("%s: %s -> %s", nics[i].Name, oldQdisc, newRoot))
			}
		}
	}
	return changes, firstErr
}

func replaceRootQdisc(linkIndex int, qdiscType string) error {
	var handle uint32 = 0
	if qdiscType == "mq" {
		// Pick a distinct major handle when root already holds a non-zero mq handle so the
		// kernel grafts a fresh mq tree (re-initializing every TX queue child to default_qdisc=fq)
		// instead of invoking mq's nil .change callback.
		handle = netlink.MakeHandle(0x8001, 0)
		if link, err := netlink.LinkByIndex(linkIndex); err == nil {
			if qdiscs, qerr := netlink.QdiscList(link); qerr == nil {
				for _, existing := range qdiscs {
					if existing.Attrs().Parent == netlink.HANDLE_ROOT {
						if (existing.Attrs().Handle & 0xffff0000) == handle {
							handle = netlink.MakeHandle(0x8002, 0)
						}
						break
					}
				}
			}
		}
	}
	// GenericQdisc sends zero TCA_OPTIONS so Linux initializes fq/mq with 100% kernel defaults
	// (preserving fq pacing=1, horizon=10s, and creating fq children on every mq TX queue).
	q := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: linkIndex,
			Handle:    handle,
			Parent:    netlink.HANDLE_ROOT,
		},
		QdiscType: qdiscType,
	}
	return netlink.QdiscReplace(q)
}

// ReadLocalPortRange reads the kernel's ephemeral outbound port range (ip_local_port_range).
func ReadLocalPortRange() (uint16, uint16) {
	return ParseLocalPortRange(readSysctl("/proc/sys/net/ipv4/ip_local_port_range"))
}

// CollectSystemInfo gathers kernel, BBR, qdisc, sing-box, SSH, and NIC info for diagnostics.
func CollectSystemInfo(explicitNICs []string) SystemInfo {
	var info SystemInfo
	info.KernelVersion = readKernelVersion()
	info.CongestionControl = readSysctl("/proc/sys/net/ipv4/tcp_congestion_control")
	info.DefaultQdisc = readSysctl("/proc/sys/net/core/default_qdisc")
	info.EphemeralPortMin, info.EphemeralPortMax = ReadLocalPortRange()
	info.SingBoxRunning = isProcessRunning("sing-box")

	prot := DetectSSHProtectedPorts()
	for p := range prot {
		info.SSHProtectedPorts = append(info.SSHProtectedPorts, p)
	}
	sort.Slice(info.SSHProtectedPorts, func(i, j int) bool {
		return info.SSHProtectedPorts[i] < info.SSHProtectedPorts[j]
	})

	if nics, err := DiscoverExternalNICs(explicitNICs); err == nil {
		info.NICs = nics
	}
	return info
}

func readKernelVersion() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(uts.Release[:])
}

func readSysctl(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func isProcessRunning(targetComm string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		commBytes, err := os.ReadFile(filepath.Join("/proc", name, "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(commBytes)) == targetComm {
			return true
		}
	}
	return false
}
