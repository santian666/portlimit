//go:build !linux

package discovery

import "runtime"

// DiscoverExternalNICs returns a simulated NIC on non-Linux hosts for testing.
func DiscoverExternalNICs(explicitNames []string) ([]NICInfo, error) {
	return []NICInfo{
		{
			Name:       "eth0",
			Index:      2,
			MTU:        1500,
			RootQdisc:  "fq",
			SupportsFQ: true,
			IPCount:    1,
		},
	}, nil
}

// SyncDefaultFQOnNICs is a no-op stub on non-Linux hosts.
func SyncDefaultFQOnNICs(nics []NICInfo) ([]string, error) {
	return nil, nil
}

// ReadLocalPortRange returns standard Linux ephemeral port bounds on non-Linux hosts.
func ReadLocalPortRange() (uint16, uint16) {
	return 32768, 60999
}

// CollectSystemInfo returns stub system info on non-Linux hosts.
func CollectSystemInfo(explicitNICs []string) SystemInfo {
	nics, _ := DiscoverExternalNICs(explicitNICs)
	return SystemInfo{
		KernelVersion:     runtime.GOOS + "-stub",
		CongestionControl: "bbr",
		DefaultQdisc:      "fq",
		EphemeralPortMin:  32768,
		EphemeralPortMax:  60999,
		SingBoxRunning:    false,
		SSHProtectedPorts: []uint16{22},
		NICs:              nics,
	}
}
