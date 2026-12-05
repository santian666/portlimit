//go:build !linux

package discovery

// ScanListeningPorts returns a stub empty map on non-Linux hosts.
func ScanListeningPorts() (map[uint16]*ListeningPort, error) {
	return map[uint16]*ListeningPort{}, nil
}

// DetectSSHProtectedPorts returns default port 22 on non-Linux hosts.
func DetectSSHProtectedPorts() map[uint16]bool {
	return map[uint16]bool{22: true}
}
