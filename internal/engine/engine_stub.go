//go:build !linux

package engine

import (
	"sync"

	"portlimit/internal/discovery"
)

// StubEngine is an in-memory engine used on non-Linux hosts for unit testing.
type StubEngine struct {
	mu       sync.Mutex
	enabled  bool
	dirFlags uint32
	nics     []discovery.NICInfo
	ports    map[uint16]PortConfig
}

func NewDefaultEngine() (Engine, error) {
	return &StubEngine{
		enabled:  true,
		dirFlags: 3,
		ports:    make(map[uint16]PortConfig),
	}, nil
}

func CleanupAllHooks() {}

func (s *StubEngine) Info() EngineInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	atts := make([]NICAttachment, 0, len(s.nics))
	for _, n := range s.nics {
		atts = append(atts, NICAttachment{
			Name:       n.Name,
			Index:      n.Index,
			RootQdisc:  n.RootQdisc,
			EgressMode: "EDT (stub)",
			ECNActive:  true,
			Attached:   true,
		})
	}
	return EngineInfo{
		Backend:      "stub",
		EDTSupported: true,
		ECNSupported: true,
		Attachments:  atts,
	}
}

func (s *StubEngine) SyncNICs(nics []discovery.NICInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nics = append([]discovery.NICInfo(nil), nics...)
	return nil
}

func (s *StubEngine) SetGlobal(enabled bool, dirFlags uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = enabled
	s.dirFlags = dirFlags
	return nil
}

func (s *StubEngine) SyncPorts(desired map[uint16]PortConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ports = make(map[uint16]PortConfig, len(desired))
	for k, v := range desired {
		s.ports[k] = v
	}
	return nil
}

func (s *StubEngine) ReadCounters(ports []uint16) (map[uint16]PortCounters, error) {
	res := make(map[uint16]PortCounters, len(ports))
	for _, p := range ports {
		res[p] = PortCounters{}
	}
	return res, nil
}

func (s *StubEngine) Close() error { return nil }
