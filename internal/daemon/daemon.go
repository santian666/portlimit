package daemon

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"sort"
	"sync"
	"time"

	"portlimit/internal/config"
	"portlimit/internal/discovery"
	"portlimit/internal/engine"
	"portlimit/internal/ipc"
)

// Version is injected at build time or defaults here.
var Version = "1.0.8"

// rateLimitedLog suppresses repeated identical warning logs to guarantee zero log explosion.
type rateLimitedLog struct {
	mu       sync.Mutex
	lastSent map[string]time.Time
	interval time.Duration
}

func newRateLimitedLog(interval time.Duration) *rateLimitedLog {
	return &rateLimitedLog{
		lastSent: make(map[string]time.Time),
		interval: interval,
	}
}

func (l *rateLimitedLog) Warnf(key, format string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	if prev, ok := l.lastSent[key]; ok && now.Sub(prev) < l.interval {
		l.mu.Unlock()
		return
	}
	l.lastSent[key] = now
	l.mu.Unlock()
	log.Printf("[WARN] "+format, args...)
}

type counterSnapshot struct {
	at       time.Time
	counters engine.PortCounters
	txRate   uint64
	rxRate   uint64
}

// Daemon orchestrates kernel datapath programming, port/NIC discovery, and IPC management.
type Daemon struct {
	configPath string
	socketPath string

	mu             sync.Mutex
	sampleMu       sync.Mutex
	cfg            *config.Config
	eng           engine.Engine
	srv           *ipc.Server
	startedAt     time.Time
	listening     map[uint16]*discovery.ListeningPort
	sshProtected  map[uint16]bool
	ephMin        uint16
	ephMax        uint16
	portsDirty    bool
	activeLimited  int
	snapshots      map[uint16]*counterSnapshot
	lastStatusAt   time.Time
	lastCounterAt  time.Time
	lastErr        string
	warnLog        *rateLimitedLog
}

// New creates a new Daemon instance using the provided config/socket paths and engine.
func New(configPath, socketPath string, eng engine.Engine) (*Daemon, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	cfg.Normalize()

	ephMin, ephMax := discovery.ReadLocalPortRange()

	return &Daemon{
		configPath:   configPath,
		socketPath:   socketPath,
		cfg:          cfg,
		eng:          eng,
		startedAt:    time.Now(),
		listening:    make(map[uint16]*discovery.ListeningPort),
		sshProtected: discovery.DetectSSHProtectedPorts(),
		ephMin:       ephMin,
		ephMax:       ephMax,
		portsDirty:   true,
		snapshots:    make(map[uint16]*counterSnapshot),
		warnLog:      newRateLimitedLog(10 * time.Minute),
	}, nil
}

// Run starts the datapath hooks, IPC server, and background reconcile loops until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	// Persist initial default config if file didn't exist yet.
	d.mu.Lock()
	_ = config.Save(d.configPath, d.cfg)
	d.mu.Unlock()

	// Initial NIC attachment, listening-port discovery, and BPF map population.
	d.reconcileNICs()
	d.reconcilePorts()
	d.sampleCounters()

	srv, err := ipc.NewServer(d.socketPath, d.handleIPC)
	if err != nil {
		_ = d.eng.Close()
		return err
	}
	d.mu.Lock()
	d.srv = srv
	d.mu.Unlock()

	go srv.Serve()

	info := d.eng.Info()
	log.Printf("[INFO] portlimit %s started (backend=%s, ecn=%v, nics=%d, default=%s, range=%d-%d)",
		Version, info.Backend, info.ECNSupported, len(info.Attachments),
		config.FormatRate(d.cfg.DefaultRateBps, d.cfg.DisplayUnit), d.cfg.PortMin, d.cfg.PortMax)

	// Adaptive sampling:
	// - Counter ticker runs at 1s while a user is actively viewing the panel/CLI (within last 15s),
	//   and relaxes to 3s when idle so background CPU stays near 0%.
	// - Listening-port discovery runs every 2s so newly opened proxy ports (including inside
	//   32768-60999) are armed almost immediately while un-listened ephemeral ports stay exempt.
	// - NIC / qdisc self-heal runs every 30s.
	counterTicker := time.NewTicker(1 * time.Second)
	portTicker := time.NewTicker(2 * time.Second)
	nicTicker := time.NewTicker(30 * time.Second)
	defer counterTicker.Stop()
	defer portTicker.Stop()
	defer nicTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[INFO] portlimit shutting down, detaching kernel hooks cleanly...")
			_ = srv.Close()
			_ = d.eng.Close()
			return nil
		case <-counterTicker.C:
			d.mu.Lock()
			activeViewer := time.Since(d.lastStatusAt) < 15*time.Second
			dueIdle := time.Since(d.lastCounterAt) >= 3*time.Second
			d.mu.Unlock()
			if activeViewer || dueIdle {
				d.sampleCounters()
			}
		case <-portTicker.C:
			d.reconcilePorts()
		case <-nicTicker.C:
			d.reconcileNICs()
		}
	}
}

func (d *Daemon) reconcileNICs() {
	d.mu.Lock()
	explicit := append([]string(nil), d.cfg.Interfaces...)
	d.mu.Unlock()

	nics, err := discovery.DiscoverExternalNICs(explicit)
	if err != nil {
		d.recordErr("discover_nics", "发现网卡失败: %v", err)
		return
	}
	if len(nics) == 0 {
		d.recordErr("no_nics", "未发现可用的外部以太网卡，等待网卡就绪")
		return
	}

	// If the host configured net.core.default_qdisc=fq (e.g. via BBR deploy script without reboot),
	// refresh physical NICs still stuck on stock fq_codel / mq+fq_codel to fq / mq+fq before attaching
	// so EDT zero-loss pacing activates immediately without touching custom qdiscs like cake.
	if changes, fqErr := discovery.SyncDefaultFQOnNICs(nics); fqErr != nil {
		d.warnLog.Warnf("sync_fq", "同步 default_qdisc=fq 到物理网卡失败 (不影响 GCRA 限速): %v", fqErr)
	} else if len(changes) > 0 {
		log.Printf("[INFO] synced NIC root qdisc to match default_qdisc=fq: %v", changes)
	}

	sshProt := discovery.DetectSSHProtectedPorts()
	ephMin, ephMax := discovery.ReadLocalPortRange()

	d.mu.Lock()
	if !sameBoolMap(d.sshProtected, sshProt) || d.ephMin != ephMin || d.ephMax != ephMax {
		d.sshProtected = sshProt
		d.ephMin = ephMin
		d.ephMax = ephMax
		d.portsDirty = true
	}
	err = d.eng.SyncNICs(nics)
	if err == nil {
		d.lastErr = ""
	}
	d.mu.Unlock()

	if err != nil {
		d.recordErr("sync_nics", "挂载网卡规则失败: %v", err)
	}
}

func (d *Daemon) reconcilePorts() {
	ports, err := discovery.ScanListeningPorts()
	if err != nil {
		d.recordErr("scan_ports", "扫描监听端口失败: %v", err)
		ports = make(map[uint16]*discovery.ListeningPort)
	}

	d.mu.Lock()
	listeningChanged := !sameListeningKeys(d.listening, ports)
	d.listening = ports
	var syncErr error
	// Re-sync whenever config/SSH/ephemeral bounds changed OR the listening port set changed
	// (SyncPorts diffs against shadowCfg so steady-state ticks do 0 syscalls, and adding 1 port does 1 syscall).
	if d.portsDirty || listeningChanged {
		syncErr = d.applyConfigLocked()
		if syncErr == nil {
			d.portsDirty = false
		}
	}
	d.mu.Unlock()

	if syncErr != nil {
		d.recordErr("sync_ports", "同步端口限速表失败: %v", syncErr)
	}
}

func (d *Daemon) sampleCounters() {
	d.sampleMu.Lock()
	defer d.sampleMu.Unlock()

	d.mu.Lock()
	if !d.lastCounterAt.IsZero() && time.Since(d.lastCounterAt) < 500*time.Millisecond {
		d.mu.Unlock()
		return
	}
	interesting := d.collectInterestingPortsLocked()
	d.mu.Unlock()

	if len(interesting) == 0 {
		return
	}
	counters, err := d.eng.ReadCounters(interesting)
	if err != nil {
		return
	}
	now := time.Now()
	d.mu.Lock()
	d.lastCounterAt = now
	d.updateSnapshotsLocked(now, counters)
	d.mu.Unlock()
}

// applyConfigLocked syncs global pause/direction flags and port_cfg map into the engine.
// Caller must hold d.mu.
func (d *Daemon) applyConfigLocked() error {
	if err := d.eng.SetGlobal(d.cfg.Enabled, d.cfg.DirectionFlags()); err != nil {
		return err
	}

	desired := make(map[uint16]engine.PortConfig)
	limitedCount := 0
	if d.cfg.Mode == config.ModeRange && d.cfg.DefaultRateBps > 0 {
		for p := int(d.cfg.PortMin); p <= int(d.cfg.PortMax); p++ {
			port := uint16(p)
			_, isList := d.listening[port]
			rate := d.cfg.EffectiveRateWithEphemeral(port, isList, d.sshProtected, d.ephMin, d.ephMax)
			if rate > 0 {
				desired[port] = engine.PortConfig{
					RateBps:   rate,
					HorizonNs: config.ComputeHorizonNs(rate, d.cfg.HorizonMs),
				}
				limitedCount++
			}
		}
	} else {
		// Auto-listening mode or default unlimited (0): program active listening ports in range.
		// Unlimited listening ports get RateBps=0, HorizonNs=1 (monitor-only: live speeds with zero throttling).
		for port := range d.listening {
			if port < d.cfg.PortMin || port > d.cfg.PortMax {
				continue
			}
			rate := d.cfg.EffectiveRateWithEphemeral(port, true, d.sshProtected, d.ephMin, d.ephMax)
			if rate > 0 {
				desired[port] = engine.PortConfig{
					RateBps:   rate,
					HorizonNs: config.ComputeHorizonNs(rate, d.cfg.HorizonMs),
				}
				limitedCount++
			} else if !d.sshProtected[port] {
				desired[port] = engine.PortConfig{
					RateBps:   0,
					HorizonNs: 1, // monitor-only, no throttling
				}
			}
		}
	}

	// Always apply explicit per-port overrides (even if outside range or not yet listening).
	for port := range d.cfg.PortOverrides {
		_, isList := d.listening[port]
		rate := d.cfg.EffectiveRateWithEphemeral(port, isList, d.sshProtected, d.ephMin, d.ephMax)
		prev, existed := desired[port]
		if rate > 0 {
			if !existed || prev.RateBps == 0 {
				limitedCount++
			}
			desired[port] = engine.PortConfig{
				RateBps:   rate,
				HorizonNs: config.ComputeHorizonNs(rate, d.cfg.HorizonMs),
			}
		} else {
			if existed && prev.RateBps > 0 {
				limitedCount--
			}
			if isList && !d.sshProtected[port] {
				desired[port] = engine.PortConfig{RateBps: 0, HorizonNs: 1}
			} else {
				delete(desired, port)
			}
		}
	}

	d.activeLimited = limitedCount
	return d.eng.SyncPorts(desired)
}

func (d *Daemon) collectInterestingPortsLocked() []uint16 {
	seen := make(map[uint16]struct{})
	for p := range d.listening {
		if p >= d.cfg.PortMin && p <= d.cfg.PortMax {
			seen[p] = struct{}{}
		}
	}
	for p := range d.cfg.PortOverrides {
		seen[p] = struct{}{}
	}
	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	// Support up to 16384 active listening/overridden ports (covers 5,300+ port servers completely).
	if len(out) > 16384 {
		out = out[:16384]
	}
	return out
}

func sameBoolMap(a, b map[uint16]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func sameListeningKeys(a, b map[uint16]*discovery.ListeningPort) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func (d *Daemon) updateSnapshotsLocked(now time.Time, cur map[uint16]engine.PortCounters) {
	// Clean stale snapshots for ports no longer tracked.
	for p := range d.snapshots {
		if _, ok := cur[p]; !ok {
			delete(d.snapshots, p)
		}
	}
	for p, c := range cur {
		prev, ok := d.snapshots[p]
		if !ok {
			d.snapshots[p] = &counterSnapshot{
				at:       now,
				counters: c,
			}
			continue
		}
		dt := now.Sub(prev.at).Seconds()
		var txRate, rxRate uint64
		if dt > 0.2 {
			if c.EgressBytes >= prev.counters.EgressBytes {
				txRate = uint64(float64(c.EgressBytes-prev.counters.EgressBytes) / dt)
			}
			if c.IngressBytes >= prev.counters.IngressBytes {
				rxRate = uint64(float64(c.IngressBytes-prev.counters.IngressBytes) / dt)
			}
		}
		prev.at = now
		prev.counters = c
		prev.txRate = txRate
		prev.rxRate = rxRate
	}
}

func (d *Daemon) recordErr(key, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	d.mu.Lock()
	d.lastErr = msg
	d.mu.Unlock()
	d.warnLog.Warnf(key, "%s", msg)
}

func (d *Daemon) handleIPC(req *ipc.Request) *ipc.Response {
	switch req.Action {
	case ipc.ActionStatus:
		d.mu.Lock()
		d.lastStatusAt = time.Now()
		stale := time.Since(d.lastCounterAt) >= 850*time.Millisecond
		d.mu.Unlock()
		if stale {
			d.sampleCounters()
		}
		return &ipc.Response{OK: true, Status: d.buildStatus()}

	case ipc.ActionDiagnostics:
		return &ipc.Response{OK: true, Diagnostics: d.buildDiagnostics()}

	case ipc.ActionPause:
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.Enabled = false
			return "已暂停全部端口限速 (内核即时放行，零丢包)", nil
		})

	case ipc.ActionResume:
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.Enabled = true
			return "已恢复端口限速", nil
		})

	case ipc.ActionSetPort:
		if req.Port == 0 {
			return &ipc.Response{OK: false, Error: "无效端口号"}
		}
		if req.RateBps > 0 && req.RateBps < config.MinNonZeroRateBps {
			return &ipc.Response{OK: false, Error: "限速值不能低于 10 KB/s (设为 0 表示不限速)"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.PortOverrides[req.Port] = req.RateBps
			return fmt.Sprintf("端口 %d 限速已设为 %s", req.Port, config.FormatRate(req.RateBps, cfg.DisplayUnit)), nil
		})

	case ipc.ActionSetRange:
		if req.PortStart == 0 || req.PortEnd == 0 {
			return &ipc.Response{OK: false, Error: "无效端口范围"}
		}
		p1, p2 := req.PortStart, req.PortEnd
		if p1 > p2 {
			p1, p2 = p2, p1
		}
		if req.RateBps > 0 && req.RateBps < config.MinNonZeroRateBps {
			return &ipc.Response{OK: false, Error: "限速值不能低于 10 KB/s (设为 0 表示不限速)"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			for p := int(p1); p <= int(p2); p++ {
				cfg.PortOverrides[uint16(p)] = req.RateBps
			}
			return fmt.Sprintf("端口段 %d-%d (%d个端口) 限速已设为 %s",
				p1, p2, int(p2)-int(p1)+1, config.FormatRate(req.RateBps, cfg.DisplayUnit)), nil
		})

	case ipc.ActionClearPort:
		p1, p2 := req.PortStart, req.PortEnd
		if p1 == 0 && req.Port > 0 {
			p1, p2 = req.Port, req.Port
		}
		if p1 == 0 {
			return &ipc.Response{OK: false, Error: "无效端口"}
		}
		if p2 == 0 {
			p2 = p1
		}
		if p1 > p2 {
			p1, p2 = p2, p1
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			removed := 0
			for p := int(p1); p <= int(p2); p++ {
				if _, ok := cfg.PortOverrides[uint16(p)]; ok {
					delete(cfg.PortOverrides, uint16(p))
					removed++
				}
			}
			if p1 == p2 {
				return fmt.Sprintf("已清除端口 %d 的自定义规则 (恢复默认限速策略)", p1), nil
			}
			return fmt.Sprintf("已清除端口段 %d-%d 中的 %d 条自定义规则", p1, p2, removed), nil
		})

	case ipc.ActionClearAllOverrides:
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			n := len(cfg.PortOverrides)
			cfg.PortOverrides = make(map[uint16]uint64)
			return fmt.Sprintf("已清除全部 %d 条自定义端口规则，所有端口恢复默认限速", n), nil
		})

	case ipc.ActionSetDefault:
		if req.RateBps > 0 && req.RateBps < config.MinNonZeroRateBps {
			return &ipc.Response{OK: false, Error: "默认限速不能低于 10 KB/s (设为 0 表示默认不限速)"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.DefaultRateBps = req.RateBps
			return fmt.Sprintf("默认单端口限速已修改为 %s", config.FormatRate(req.RateBps, cfg.DisplayUnit)), nil
		})

	case ipc.ActionSetUnit:
		if req.Unit != config.UnitMBps && req.Unit != config.UnitMbps {
			return &ipc.Response{OK: false, Error: "仅支持 MB/s 或 Mbps"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.DisplayUnit = req.Unit
			return fmt.Sprintf("默认显示/输入单位已切换为 %s", req.Unit), nil
		})

	case ipc.ActionSetDirection:
		switch req.Direction {
		case config.DirBoth, config.DirEgress, config.DirIngress:
		default:
			return &ipc.Response{OK: false, Error: "无效限速方向 (支持 both / egress / ingress)"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.Direction = req.Direction
			return fmt.Sprintf("限速方向已切换为 %s", req.Direction), nil
		})

	case ipc.ActionSetMode:
		if req.Mode != config.ModeAuto && req.Mode != config.ModeRange {
			return &ipc.Response{OK: false, Error: "无效模式 (支持 auto / range)"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.Mode = req.Mode
			return fmt.Sprintf("端口发现模式已切换为 %s", req.Mode), nil
		})

	case ipc.ActionSetPortBounds:
		if req.PortStart == 0 || req.PortEnd == 0 {
			return &ipc.Response{OK: false, Error: "无效默认端口范围"}
		}
		p1, p2 := req.PortStart, req.PortEnd
		if p1 > p2 {
			p1, p2 = p2, p1
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			cfg.PortMin = p1
			cfg.PortMax = p2
			return fmt.Sprintf("默认控速端口范围已修改为 %d-%d", p1, p2), nil
		})

	case ipc.ActionAddWhitelist:
		if req.Port == 0 {
			return &ipc.Response{OK: false, Error: "无效端口号"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			if !cfg.IsWhitelisted(req.Port) {
				cfg.WhitelistPorts = append(cfg.WhitelistPorts, req.Port)
				cfg.Normalize()
			}
			return fmt.Sprintf("端口 %d 已加入免限速白名单", req.Port), nil
		})

	case ipc.ActionRemoveWhitelist:
		if req.Port == 0 {
			return &ipc.Response{OK: false, Error: "无效端口号"}
		}
		return d.mutateConfig(func(cfg *config.Config) (string, error) {
			out := make([]uint16, 0, len(cfg.WhitelistPorts))
			for _, p := range cfg.WhitelistPorts {
				if p != req.Port {
					out = append(out, p)
				}
			}
			cfg.WhitelistPorts = out
			return fmt.Sprintf("端口 %d 已移出白名单", req.Port), nil
		})

	default:
		return &ipc.Response{OK: false, Error: "未知操作: " + req.Action}
	}
}

func (d *Daemon) mutateConfig(fn func(*config.Config) (string, error)) *ipc.Response {
	d.mu.Lock()
	defer d.mu.Unlock()

	candidate := d.cfg.Clone()
	msg, err := fn(candidate)
	if err != nil {
		return &ipc.Response{OK: false, Error: err.Error()}
	}
	candidate.Normalize()

	if err := config.Save(d.configPath, candidate); err != nil {
		return &ipc.Response{OK: false, Error: "保存配置失败: " + err.Error()}
	}
	d.cfg = candidate
	d.portsDirty = true
	if err := d.applyConfigLocked(); err != nil {
		return &ipc.Response{OK: false, Error: "配置已保存但下发内核失败: " + err.Error()}
	}
	d.portsDirty = false
	return &ipc.Response{OK: true, Message: msg}
}

func (d *Daemon) buildStatus() *ipc.StatusData {
	d.mu.Lock()
	defer d.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	seen := make(map[uint16]struct{})
	listeningInRange := 0
	for p := range d.listening {
		if p >= d.cfg.PortMin && p <= d.cfg.PortMax {
			listeningInRange++
			seen[p] = struct{}{}
		}
	}
	for p := range d.cfg.PortOverrides {
		seen[p] = struct{}{}
	}

	views := make([]ipc.PortLiveView, 0, len(seen))
	var totalTx, totalRx uint64
	for p := range seen {
		lp, isList := d.listening[p]
		_, isOverride := d.cfg.PortOverrides[p]
		v := ipc.PortLiveView{
			Port:           p,
			Listening:      isList,
			CustomOverride: isOverride,
			Whitelisted:    d.cfg.IsWhitelisted(p),
			SSHProtected:   d.sshProtected[p],
			EffectiveRate:  d.cfg.EffectiveRateWithEphemeral(p, isList, d.sshProtected, d.ephMin, d.ephMax),
		}
		if lp != nil {
			v.TCP = lp.TCP
			v.UDP = lp.UDP
		}
		if snap, ok := d.snapshots[p]; ok {
			v.TxRateBps = snap.txRate
			v.RxRateBps = snap.rxRate
			v.EgressBytes = snap.counters.EgressBytes
			v.IngressBytes = snap.counters.IngressBytes
			v.EgressDrops = snap.counters.EgressDrops
			v.IngressDrops = snap.counters.IngressDrops
			v.EgressECN = snap.counters.EgressECN
			v.IngressECN = snap.counters.IngressECN
			totalTx += snap.txRate
			totalRx += snap.rxRate
		}
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Port < views[j].Port })

	sshList := make([]uint16, 0, len(d.sshProtected))
	for p := range d.sshProtected {
		sshList = append(sshList, p)
	}
	sort.Slice(sshList, func(i, j int) bool { return sshList[i] < sshList[j] })

	return &ipc.StatusData{
		Version:           Version,
		UptimeSeconds:     int64(time.Since(d.startedAt).Seconds()),
		Config:            d.cfg.Clone(),
		Engine:            d.eng.Info(),
		ActiveLimitedCnt:  d.activeLimited,
		ListeningInRange:  listeningInRange,
		TotalTxRateBps:    totalTx,
		TotalRxRateBps:    totalRx,
		SSHProtectedPorts: sshList,
		EphemeralPortMin:  d.ephMin,
		EphemeralPortMax:  d.ephMax,
		Ports:             views,
		MemAllocBytes:     ms.Alloc,
		Goroutines:        runtime.NumGoroutine(),
	}
}

func (d *Daemon) buildDiagnostics() *ipc.DiagnosticsData {
	d.mu.Lock()
	explicit := append([]string(nil), d.cfg.Interfaces...)
	lastErr := d.lastErr
	startedAt := d.startedAt
	d.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	return &ipc.DiagnosticsData{
		Version:       Version,
		UptimeSeconds: int64(time.Since(startedAt).Seconds()),
		Engine:        d.eng.Info(),
		System:        discovery.CollectSystemInfo(explicit),
		MemAllocBytes: ms.Alloc,
		MemSysBytes:   ms.Sys,
		Goroutines:    runtime.NumGoroutine(),
		LastError:     lastErr,
	}
}
