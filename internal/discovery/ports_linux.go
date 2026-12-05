//go:build linux

package discovery

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily = 20
	tcpStateListen   = 10
	tcpStateClose    = 7
)

// ScanListeningPorts discovers external TCP listening and unbound UDP server ports
// using fast kernel NETLINK_SOCK_DIAG (only walks listening sockets, never scans
// established connections), falling back to /proc/net/* if sock_diag is unavailable.
func ScanListeningPorts() (map[uint16]*ListeningPort, error) {
	result := make(map[uint16]*ListeningPort)

	queries := []struct {
		family   uint8
		proto    uint8
		states   uint32
		isTCP    bool
		isIPv6   bool
		procPath string
		procSt   string
	}{
		{unix.AF_INET, unix.IPPROTO_TCP, 1 << tcpStateListen, true, false, "/proc/net/tcp", "0A"},
		{unix.AF_INET6, unix.IPPROTO_TCP, 1 << tcpStateListen, true, true, "/proc/net/tcp6", "0A"},
		{unix.AF_INET, unix.IPPROTO_UDP, 1 << tcpStateClose, false, false, "/proc/net/udp", "07"},
		{unix.AF_INET6, unix.IPPROTO_UDP, 1 << tcpStateClose, false, true, "/proc/net/udp6", "07"},
	}

	for _, q := range queries {
		if err := querySockDiag(q.family, q.proto, q.states, q.isTCP, q.isIPv6, result); err != nil {
			// Fall back per address-family/protocol (so ipv6.disable=1 never disables fast IPv4 sock_diag).
			if f, ferr := os.Open(q.procPath); ferr == nil {
				ParseProcNet(f, q.isIPv6, q.isTCP, q.procSt, result)
				_ = f.Close()
			}
		}
	}
	return result, nil
}

// inetDiagReqV2 mirrors Linux struct inet_diag_req_v2 (56 bytes).
type inetDiagReqV2 struct {
	Family   uint8
	Protocol uint8
	Ext      uint8
	Pad      uint8
	States   uint32
	ID       [48]byte
}

func querySockDiag(family, proto uint8, states uint32, isTCP, isIPv6 bool, out map[uint16]*ListeningPort) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	// Set bounded socket timeout and larger receive buffer for 3,000+ listening socket dumps.
	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1024*1024)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	const hdrLen = 16
	const reqLen = 56
	buf := make([]byte, hdrLen+reqLen)
	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = hdrLen + reqLen
	hdr.Type = sockDiagByFamily
	hdr.Flags = unix.NLM_F_REQUEST | unix.NLM_F_DUMP
	hdr.Seq = 1

	req := (*inetDiagReqV2)(unsafe.Pointer(&buf[hdrLen]))
	req.Family = family
	req.Protocol = proto
	req.States = states

	if err := unix.Sendto(fd, buf, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	recvBuf := make([]byte, 64*1024)
	for {
		n, _, err := unix.Recvfrom(fd, recvBuf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return err
		}
		if n == 0 {
			return nil
		}
		msgs, err := syscall.ParseNetlinkMessage(recvBuf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					errno := int32(binary.LittleEndian.Uint32(m.Data[:4]))
					if errno == 0 {
						return nil
					}
					return syscall.Errno(-errno)
				}
				return syscall.EIO
			case sockDiagByFamily:
				// struct inet_diag_msg is 72 bytes; sport is at offset 4..5 (BE), dport at 6..7 (BE), src IP at 8..23.
				if len(m.Data) < 72 {
					continue
				}
				sport := binary.BigEndian.Uint16(m.Data[4:6])
				dport := binary.BigEndian.Uint16(m.Data[6:8])
				if sport == 0 {
					continue
				}
				if !isTCP && dport != 0 {
					// Skip connected outbound UDP sockets.
					continue
				}
				var ip net.IP
				if isIPv6 {
					ip = make(net.IP, 16)
					copy(ip, m.Data[8:24])
				} else {
					ip = net.IPv4(m.Data[8], m.Data[9], m.Data[10], m.Data[11])
				}
				if isLoopbackIP(ip) {
					continue
				}
				entry, ok := out[sport]
				if !ok {
					entry = &ListeningPort{Port: sport, BindIP: ip.String()}
					out[sport] = entry
				}
				if isTCP {
					entry.TCP = true
				} else {
					entry.UDP = true
				}
				if isIPv6 {
					entry.IPv6 = true
				} else {
					entry.IPv4 = true
				}
			}
		}
	}
}

// DetectSSHProtectedPorts finds active SSH ports (always including 22, plus sshd_config
// and current SSH_CONNECTION) so rate limiting can never lag or lock out SSH access.
func DetectSSHProtectedPorts() map[uint16]bool {
	prot := map[uint16]bool{22: true}

	addFile := func(path string) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		for _, p := range ParseSSHDConfigPorts(f) {
			prot[p] = true
		}
	}

	addFile("/etc/ssh/sshd_config")
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sort.Strings(matches)
		for _, m := range matches {
			addFile(m)
		}
	}

	// Also protect the local port of an active SSH session if present.
	if sshConn := os.Getenv("SSH_CONNECTION"); sshConn != "" {
		fields := strings.Fields(sshConn)
		if len(fields) >= 4 {
			if p, err := strconv.Atoi(fields[3]); err == nil && p >= 1 && p <= 65535 {
				prot[uint16(p)] = true
			}
		}
	}

	return prot
}
