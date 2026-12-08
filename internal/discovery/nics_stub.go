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

// CollectSystemInfo returns stub system info on non-Linux hosts.
func CollectSystemInfo(explicitNICs []string) SystemInfo {
	nics, _ := DiscoverExternalNICs(explicitNICs)
	return SystemInfo{
		KernelVersion:     runtime.GOOS + "-stub",
		CongestionControl: "bbr",
		DefaultQdisc:      "fq",
		SingBoxRunning:    false,
		SSHProtectedPorts: []uint16{22},
		NICs:              nics,
	}
}
