//go:build linux

package engine

import "fmt"

// NewDefaultEngine initializes the primary eBPF clsact engine, automatically falling back
// to isolated nftables only if the kernel forbids eBPF loading.
func NewDefaultEngine() (Engine, error) {
	// Clean any stale leftover hooks from a prior unclean SIGKILL before attaching fresh ones.
	CleanupAllEBPFHooks()
	CleanupNFTFallback()

	ebpfEng, err := NewEBPFEngine()
	if err == nil {
		return ebpfEng, nil
	}

	nftEng, nftErr := NewNFTEngine(err.Error())
	if nftErr == nil {
		return nftEng, nil
	}
	return nil, fmt.Errorf("failed to initialize datapath engine: eBPF=%v; nftables=%v", err, nftErr)
}

// CleanupAllHooks forcefully removes all portlimit kernel hooks (eBPF + nftables).
func CleanupAllHooks() {
	CleanupAllEBPFHooks()
	CleanupNFTFallback()
}
