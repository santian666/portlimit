package ui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"portlimit/internal/config"
	"portlimit/internal/ipc"
	"portlimit/internal/service"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

type Panel struct {
	client  *ipc.Client
	lineCh  chan string
	out     io.Writer
	noColor bool
}

// NewPanel constructs an interactive management panel talking to the daemon over IPC.
func NewPanel(client *ipc.Client) *Panel {
	ch := make(chan string, 1)
	go func() {
		r := bufio.NewReader(os.Stdin)
		for {
			line, err := r.ReadString('\n')
			if err != nil && len(line) == 0 {
				close(ch)
				return
			}
			ch <- strings.TrimSpace(line)
			if err != nil {
				close(ch)
				return
			}
		}
	}()
	return &Panel{
		client:  client,
		lineCh:  ch,
		out:     os.Stdout,
		noColor: os.Getenv("NO_COLOR") != "",
	}
}

func (p *Panel) c(code, text string) string {
	if p.noColor {
		return text
	}
	return code + text + ansiReset
}

func (p *Panel) clearScreen() {
	if !p.noColor {
		fmt.Fprint(p.out, "\033[2J\033[H")
	}
}

func (p *Panel) readLine(prompt string) (string, bool) {
	fmt.Fprint(p.out, prompt)
	line, ok := <-p.lineCh
	return line, ok
}

func (p *Panel) pausePrompt() {
	_, _ = p.readLine("\n" + p.c(ansiDim, "按回车键返回面板..."))
}

// Run starts the main interactive loop until the user chooses exit or uninstall.
func (p *Panel) Run() error {
	for {
		resp, err := p.client.Call(&ipc.Request{Action: ipc.ActionStatus})
		if err != nil {
			p.clearScreen()
			fmt.Fprintln(p.out, p.c(ansiCyan+ansiBold, "================ PortLimit 端口限速管理面板 ================"))
			fmt.Fprintln(p.out, p.c(ansiRed, "后台服务未运行或无法连接:"))
			fmt.Fprintf(p.out, "  %v\n\n", err)
			fmt.Fprintln(p.out, "  [1] 立即安装并启动后台服务 (默认不限速，进入面板设置后生效)")
			fmt.Fprintln(p.out, "  [9] 卸载软件 (清理残留服务与规则)")
			fmt.Fprintln(p.out, "  [0] 退出面板")
			choice, ok := p.readLine("\n请选择 [0-9]: ")
			if !ok || choice == "0" {
				return nil
			}
			switch choice {
			case "1":
				fmt.Fprintln(p.out, "\n正在安装并启动 portlimit 服务...")
				if err := service.Install(); err != nil {
					fmt.Fprintln(p.out, p.c(ansiRed, "安装失败: "+err.Error()))
				} else {
					fmt.Fprintln(p.out, p.c(ansiGreen, "安装成功！已开启开机自启动，当前默认不限速，请在面板中设置限速后生效。"))
				}
				p.pausePrompt()
			case "9":
				if p.confirmUninstall() {
					return nil
				}
			}
			continue
		}

		if !resp.OK || resp.Status == nil {
			fmt.Fprintln(p.out, p.c(ansiRed, "获取状态失败: "+resp.Error))
			return nil
		}

		st := resp.Status
		p.clearScreen()
		p.renderDashboard(st)

		pauseLabel := "暂停限速 (即时全端口放行)"
		if !st.Config.Enabled {
			pauseLabel = p.c(ansiGreen, "恢复限速 (当前已暂停)")
		}

		fmt.Fprintln(p.out, p.c(ansiBold, "操作菜单:"))
		fmt.Fprintln(p.out, "  [1] 查看活跃端口与实时速率 (支持直接选端口调速)")
		fmt.Fprintln(p.out, "  [2] 设置单个端口限速")
		fmt.Fprintln(p.out, "  [3] 批量设置端口段限速")
		fmt.Fprintf(p.out, "  [4] 修改默认限速值 / 切换单位 (当前: %s)\n", config.FormatRate(st.Config.DefaultRateBps, st.Config.DisplayUnit))
		fmt.Fprintln(p.out, "  [5] 高级设置 (限速方向 / 发现模式 / 端口范围 / 白名单)")
		fmt.Fprintf(p.out, "  [6] %s\n", pauseLabel)
		fmt.Fprintln(p.out, "  [7] 清除自定义端口规则 / 恢复全部默认")
		fmt.Fprintln(p.out, "  [8] 系统兼容与网卡队列诊断 (BBR / fq / sing-box)")
		fmt.Fprintln(p.out, "  [9] 卸载软件")
		fmt.Fprintln(p.out, "  [0] 退出面板")

		choice, ok := p.readLine("\n请输入选项 [0-9]: ")
		if !ok || choice == "0" || strings.EqualFold(choice, "q") {
			fmt.Fprintln(p.out, p.c(ansiDim, "已退出管理面板，后台限速服务继续平稳运行。"))
			return nil
		}

		switch choice {
		case "1":
			p.menuActivePorts(st.Config.DisplayUnit)
		case "2":
			p.menuSetSinglePort(st.Config)
		case "3":
			p.menuSetPortRange(st.Config)
		case "4":
			p.menuDefaultAndUnit(st.Config)
		case "5":
			p.menuAdvanced(st.Config)
		case "6":
			p.menuTogglePause(st.Config.Enabled)
		case "7":
			p.menuClearOverrides(st.Config)
		case "8":
			p.menuDiagnostics()
		case "9":
			if p.confirmUninstall() {
				return nil
			}
		default:
			fmt.Fprintln(p.out, p.c(ansiYellow, "无效选项，请输入 0-9。"))
			p.pausePrompt()
		}
	}
}

func (p *Panel) renderDashboard(st *ipc.StatusData) {
	cfg := st.Config
	fmt.Fprintln(p.out, p.c(ansiCyan+ansiBold, "=================================================================="))
	fmt.Fprintf(p.out, "  %s  %s\n", p.c(ansiBold, "PortLimit 服务器端口限速面板"), p.c(ansiDim, "v"+st.Version))
	fmt.Fprintln(p.out, p.c(ansiCyan+ansiBold, "=================================================================="))

	statusStr := p.c(ansiGreen+ansiBold, "● 运行中 (限速生效)")
	if !cfg.Enabled {
		statusStr = p.c(ansiYellow+ansiBold, "● 已暂停 (全端口无限制放行)")
	} else if st.ActiveLimitedCnt == 0 {
		statusStr = p.c(ansiYellow+ansiBold, "● 运行中 (未设限速，全端口放行 — 请按 [2]/[3]/[4] 设置)")
	}
	fmt.Fprintf(p.out, "  状态: %s   | 运行时长: %s | 守护内存: %.1f MB\n",
		statusStr, formatUptime(st.UptimeSeconds), float64(st.MemAllocBytes)/(1024*1024))

	// Render engine and attached NICs summary.
	var nicParts []string
	for _, a := range st.Engine.Attachments {
		nicParts = append(nicParts, fmt.Sprintf("%s[%s -> %s]", a.Name, a.RootQdisc, a.EgressMode))
	}
	nicSummary := strings.Join(nicParts, ", ")
	if nicSummary == "" {
		nicSummary = "等待网卡..."
	}
	fmt.Fprintf(p.out, "  引擎: %s | 网卡: %s\n", p.c(ansiCyan, st.Engine.Backend), nicSummary)
	if st.Engine.FallbackNote != "" {
		fmt.Fprintf(p.out, "  %s\n", p.c(ansiYellow, "提示: 已降级运行 ("+st.Engine.FallbackNote+")"))
	}

	dirLabel := map[string]string{
		config.DirBoth:    "双向独立限速",
		config.DirEgress:  "仅出站(用户下载)",
		config.DirIngress: "仅入站(用户上传)",
	}[cfg.Direction]
	modeLabel := fmt.Sprintf("全端口范围模式 (自动避开 %d-%d 未监听临时出站口，防止双重限速)", st.EphemeralPortMin, st.EphemeralPortMax)
	if st.EphemeralPortMin == 0 {
		modeLabel = "全端口范围模式 (自动避开系统未监听临时出站口，防止双重限速)"
	}
	if cfg.Mode == config.ModeAuto {
		modeLabel = "智能监听模式 (仅对范围内正在监听的代理端口限速)"
	}

	fmt.Fprintf(p.out, "  默认: 端口 %d-%d 每端口 %s | %s\n",
		cfg.PortMin, cfg.PortMax, p.c(ansiGreen, config.FormatRate(cfg.DefaultRateBps, cfg.DisplayUnit)), dirLabel)
	fmt.Fprintf(p.out, "  模式: %s\n", modeLabel)
	fmt.Fprintf(p.out, "  统计: 已控速 %d 端口 | 活跃监听 %d | 自定义规则 %d | SSH免限速 %v\n",
		st.ActiveLimitedCnt, st.ListeningInRange, len(cfg.PortOverrides), st.SSHProtectedPorts)
	fmt.Fprintf(p.out, "  实时: 总出站(下载) %s | 总入站(上传) %s\n",
		p.c(ansiCyan, config.FormatLiveRate(st.TotalTxRateBps, cfg.DisplayUnit)),
		p.c(ansiCyan, config.FormatLiveRate(st.TotalRxRateBps, cfg.DisplayUnit)))
	fmt.Fprintln(p.out, p.c(ansiCyan, "------------------------------------------------------------------"))
}

func (p *Panel) menuActivePorts(unit string) {
	page := 0
	sortByTraffic := true // default: show live active traffic ports at top
	const pageSize = 25

	// Enter 1-second live auto-refresh immediately so the user sees rates updating in real time.
	// Pressing Enter pauses refresh to allow paging/sorting/returning; typing a port number directly
	// jumps straight into editing that port's limit.
	for {
		in, ok, st := p.watchPortsLive(page, pageSize, sortByTraffic)
		if !ok {
			return
		}
		if st == nil {
			fmt.Fprintln(p.out, p.c(ansiRed, "获取端口列表失败"))
			p.pausePrompt()
			return
		}
		// If user typed a command directly during live mode, handle it immediately.
		if in != "" {
			if done, nextPage, nextSort := p.handlePortsAction(in, st, page, pageSize, sortByTraffic); done {
				return
			} else {
				page, sortByTraffic = nextPage, nextSort
				continue
			}
		}

		// User pressed plain Enter: pause refresh and show interactive prompt bar.
		for {
			st, ok = p.fetchStatus()
			if !ok {
				fmt.Fprintln(p.out, p.c(ansiRed, "获取端口列表失败"))
				p.pausePrompt()
				return
			}
			ports := sortPorts(st.Ports, sortByTraffic)
			p.clearScreen()
			p.renderPortsTable(st, ports, page, pageSize, sortByTraffic, false)
			if len(ports) == 0 {
				p.pausePrompt()
				return
			}
			fmt.Fprintln(p.out, "  操作: 输入端口号调速 | [w]继续1秒实时刷新 | [s]切换排序 | [n]下页 | [p]上页 | 回车返回主菜单")

			cmd, ok := p.readLine("\n请输入: ")
			if !ok || cmd == "" || strings.EqualFold(cmd, "q") || cmd == "0" {
				return
			}
			if strings.EqualFold(cmd, "w") {
				break // resume 1-second live auto-refresh
			}
			done, nextPage, nextSort := p.handlePortsAction(cmd, st, page, pageSize, sortByTraffic)
			page, sortByTraffic = nextPage, nextSort
			if done {
				return
			}
		}
	}
}

func (p *Panel) handlePortsAction(in string, st *ipc.StatusData, page, pageSize int, sortByTraffic bool) (done bool, nextPage int, nextSort bool) {
	totalPages := (len(st.Ports) + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	switch strings.ToLower(in) {
	case "q", "0":
		return true, page, sortByTraffic
	case "r", "w":
		return false, page, sortByTraffic
	case "s":
		return false, 0, !sortByTraffic
	case "n":
		if page+1 < totalPages {
			page++
		}
		return false, page, sortByTraffic
	case "p":
		if page > 0 {
			page--
		}
		return false, page, sortByTraffic
	default:
		portNum, err := strconv.Atoi(in)
		if err != nil || portNum < 1 || portNum > 65535 {
			fmt.Fprintln(p.out, p.c(ansiYellow, "无效输入"))
			p.pausePrompt()
			return false, page, sortByTraffic
		}
		p.promptRateForPort(uint16(portNum), st.Config)
		return false, page, sortByTraffic
	}
}

// WatchLive runs a standalone 1-second auto-refreshing real-time rate monitor until Enter is pressed.
func (p *Panel) WatchLive() {
	_, _, _ = p.watchPortsLive(0, 25, true)
}

func liveBodyRows(maxRows int) int {
	rows := terminalRows()
	// Reserve 10 lines for fixed top header (7 lines) + fixed footer/prompt (3 lines) so
	// the terminal NEVER scrolls vertically during 1-second in-place redraws.
	avail := rows - 10
	if avail < 5 {
		avail = 5
	}
	if avail > maxRows {
		avail = maxRows
	}
	return avail
}

func (p *Panel) watchPortsLive(page, pageSize int, sortByTraffic bool) (string, bool, *ipc.StatusData) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var lastStatus *ipc.StatusData
	firstFrame := true

	draw := func() bool {
		st, ok := p.fetchStatus()
		if !ok {
			return false
		}
		lastStatus = st
		ports := sortPorts(st.Ports, sortByTraffic)
		fitRows := liveBodyRows(pageSize)

		// Build the entire fixed-height frame in memory and flush in ONE atomic Write():
		// - Fit body rows to actual terminal height so the screen NEVER scrolls vertically
		// - Clear screen only on the very first frame (never \033[2J on ticks!)
		// - On every subsequent 1s tick, jump cursor home (\033[H) and overwrite in-place
		//   with per-line \033[K + DEC synchronized update (\033[?2026h...\033[?2026l).
		// Result: fixed top/bottom chrome with ZERO flicker over SSH.
		var b strings.Builder
		b.Grow(4096)
		if !p.noColor {
			b.WriteString("\033[?2026h\033[?25l")
			if firstFrame {
				b.WriteString("\033[2J\033[H")
				firstFrame = false
			} else {
				b.WriteString("\033[H")
			}
		}
		p.writePortsTable(&b, st, ports, page, fitRows, sortByTraffic, true)
		b.WriteString("  " + p.c(ansiGreen, "● 1秒实时刷新中") + " — " + p.c(ansiDim, "按回车暂停操作(翻页/排序/返回)，或直接输入端口号+回车调速: "))
		if !p.noColor {
			b.WriteString("\033[K\033[J\033[?25h\033[?2026l")
		}
		_, _ = io.WriteString(p.out, b.String())
		return true
	}

	if !draw() {
		return "", true, nil
	}

	for {
		select {
		case line, ok := <-p.lineCh:
			if !ok {
				return "", false, lastStatus
			}
			return line, true, lastStatus
		case <-ticker.C:
			if !draw() {
				return "", true, nil
			}
		}
	}
}

func (p *Panel) fetchStatus() (*ipc.StatusData, bool) {
	resp, err := p.client.Call(&ipc.Request{Action: ipc.ActionStatus})
	if err != nil || !resp.OK || resp.Status == nil {
		return nil, false
	}
	return resp.Status, true
}

func sortPorts(src []ipc.PortLiveView, byTraffic bool) []ipc.PortLiveView {
	ports := append([]ipc.PortLiveView(nil), src...)
	if byTraffic {
		sort.Slice(ports, func(i, j int) bool {
			ti := ports[i].TxRateBps + ports[i].RxRateBps
			tj := ports[j].TxRateBps + ports[j].RxRateBps
			if ti != tj {
				return ti > tj
			}
			return ports[i].Port < ports[j].Port
		})
	} else {
		sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	}
	return ports
}

// FormatPortsTableHeader returns the display-width-aligned header and separator lines.
func FormatPortsTableHeader() (string, string) {
	hdr := "  " +
		PadRight("端口", 7) + "  " +
		PadRight("协议", 7) + "  " +
		PadRight("来源", 12) + "  " +
		PadLeft("当前限速", 12) + "  " +
		PadLeft("出站(下载)", 12) + "  " +
		PadLeft("入站(上传)", 12) + "  " +
		PadLeft("ECN标记", 8) + "  " +
		PadLeft("溢出丢包", 10)
	sep := "  " + strings.Repeat("-", DisplayWidth(hdr)-2)
	return hdr, sep
}

// FormatPortsTableRow renders one display-width-aligned port row (safe for CJK + ANSI colors).
func FormatPortsTableRow(pv ipc.PortLiveView, tag string, unit string) string {
	proto := formatProto(pv.TCP, pv.UDP)
	limStr := config.FormatShortRate(pv.EffectiveRate, unit)
	txStr := formatLiveSpeed(pv.TxRateBps, unit)
	rxStr := formatLiveSpeed(pv.RxRateBps, unit)
	ecnTotal := strconv.FormatUint(pv.EgressECN+pv.IngressECN, 10)
	dropTotal := strconv.FormatUint(pv.EgressDrops+pv.IngressDrops, 10)

	return "  " +
		PadRight(strconv.Itoa(int(pv.Port)), 7) + "  " +
		PadRight(proto, 7) + "  " +
		PadRight(tag, 12) + "  " +
		PadLeft(limStr, 12) + "  " +
		PadLeft(txStr, 12) + "  " +
		PadLeft(rxStr, 12) + "  " +
		PadLeft(ecnTotal, 8) + "  " +
		PadLeft(dropTotal, 10)
}

func (p *Panel) renderPortsTable(st *ipc.StatusData, ports []ipc.PortLiveView, page, pageSize int, sortByTraffic, liveMode bool) {
	var b strings.Builder
	b.Grow(4096)
	p.writePortsTable(&b, st, ports, page, pageSize, sortByTraffic, liveMode)
	_, _ = io.WriteString(p.out, b.String())
}

func (p *Panel) writePortsTable(b *strings.Builder, st *ipc.StatusData, ports []ipc.PortLiveView, page, pageSize int, sortByTraffic, liveMode bool) {
	eol := "\n"
	if !p.noColor {
		eol = "\033[K\n"
	}
	writeln := func(s string) {
		b.WriteString(s)
		b.WriteString(eol)
	}

	unit := st.Config.DisplayUnit
	title := "======================= 活跃端口与实时速率 ======================="
	if liveMode {
		title = "================= 活跃端口实时监控 (1秒自动刷新) ================="
	}
	writeln(p.c(ansiCyan+ansiBold, title))
	writeln(fmt.Sprintf("  时间: %s | 总出站(下载): %s | 总入站(上传): %s",
		time.Now().Format("15:04:05"),
		p.c(ansiCyan, config.FormatLiveRate(st.TotalTxRateBps, unit)),
		p.c(ansiCyan, config.FormatLiveRate(st.TotalRxRateBps, unit))))
	if st.ActiveLimitedCnt == 0 {
		writeln(fmt.Sprintf("  模式: 当前未开启限速 (仅实时监控，活跃监听 %d — 按端口号或 [4] 设置限速后生效)",
			st.ListeningInRange))
	} else if st.Config.Mode == config.ModeRange {
		writeln(fmt.Sprintf("  模式: 全范围 %d-%d (共 %d 端口内核限速生效 | 活跃监听 %d)",
			st.Config.PortMin, st.Config.PortMax, st.ActiveLimitedCnt, st.ListeningInRange))
	} else {
		writeln(fmt.Sprintf("  模式: 智能监听 %d-%d (已控速 %d | 活跃监听 %d)",
			st.Config.PortMin, st.Config.PortMax, st.ActiveLimitedCnt, st.ListeningInRange))
	}
	if len(ports) == 0 {
		writeln("")
		writeln(fmt.Sprintf("  当前未在 %d-%d 范围内检测到外部监听端口，也没有自定义规则。", st.Config.PortMin, st.Config.PortMax))
		return
	}

	totalPages := (len(ports) + pageSize - 1) / pageSize
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * pageSize
	end := start + pageSize
	if end > len(ports) {
		end = len(ports)
	}

	hdr, sep := FormatPortsTableHeader()
	writeln("")
	writeln(p.c(ansiBold, hdr))
	writeln(p.c(ansiDim, sep))

	rendered := 0
	for _, pv := range ports[start:end] {
		tag := "默认监听"
		if pv.SSHProtected {
			tag = p.c(ansiYellow, "SSH保护")
		} else if pv.Whitelisted {
			tag = p.c(ansiYellow, "白名单")
		} else if pv.CustomOverride {
			if pv.Listening {
				tag = p.c(ansiCyan, "自定义*")
			} else {
				tag = p.c(ansiDim, "自定义(未听)")
			}
		}
		writeln(FormatPortsTableRow(pv, tag, unit))
		rendered++
	}
	// Keep fixed body height during live mode so the footer stays anchored at the exact same row.
	if liveMode {
		for rendered < pageSize {
			writeln("")
			rendered++
		}
	}

	sortLabel := "按端口号"
	if sortByTraffic {
		sortLabel = "按实时流量(高→低)"
	}
	writeln("")
	writeln(fmt.Sprintf("  第 %d/%d 页 (共 %d 个活跃/自定义端口 | 排序: %s)",
		page+1, totalPages, len(ports), sortLabel))
}

func (p *Panel) promptRateForPort(port uint16, cfg *config.Config) {
	fmt.Fprintf(p.out, "\n设置端口 %d 的限速 (当前默认单位: %s)\n", port, cfg.DisplayUnit)
	fmt.Fprintln(p.out, "  示例: 30 (即 30 "+cfg.DisplayUnit+"), 50MB/s, 100Mbps, 0 (不限速), default (恢复默认)")
	raw, ok := p.readLine("请输入目标速率 (留空取消): ")
	if !ok || raw == "" {
		return
	}
	if strings.EqualFold(raw, "default") || raw == "默认" {
		p.execAndShow(&ipc.Request{Action: ipc.ActionClearPort, Port: port})
		return
	}
	bps, err := config.ParseSpeedInput(raw, cfg.DisplayUnit)
	if err != nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
		p.pausePrompt()
		return
	}
	p.execAndShow(&ipc.Request{Action: ipc.ActionSetPort, Port: port, RateBps: bps})
}

func (p *Panel) menuSetSinglePort(cfg *config.Config) {
	fmt.Fprintln(p.out, "")
	rawPort, ok := p.readLine("请输入要限速的端口号 (1-65535，留空返回): ")
	if !ok || rawPort == "" {
		return
	}
	portNum, err := strconv.Atoi(rawPort)
	if err != nil || portNum < 1 || portNum > 65535 {
		fmt.Fprintln(p.out, p.c(ansiRed, "无效端口号"))
		p.pausePrompt()
		return
	}
	p.promptRateForPort(uint16(portNum), cfg)
}

func (p *Panel) menuSetPortRange(cfg *config.Config) {
	fmt.Fprintln(p.out, "")
	rawRange, ok := p.readLine("请输入端口段 (例如 10000-20000，留空返回): ")
	if !ok || rawRange == "" {
		return
	}
	p1, p2, err := config.ParsePortRange(rawRange)
	if err != nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
		p.pausePrompt()
		return
	}
	fmt.Fprintf(p.out, "为端口段 %d-%d (%d 个端口) 设置速率 (默认单位 %s, 输入 0 表示不限速, default 恢复默认):\n",
		p1, p2, int(p2)-int(p1)+1, cfg.DisplayUnit)
	rawSpeed, ok := p.readLine("请输入目标速率 (留空取消): ")
	if !ok || rawSpeed == "" {
		return
	}
	if strings.EqualFold(rawSpeed, "default") || rawSpeed == "默认" {
		p.execAndShow(&ipc.Request{Action: ipc.ActionClearPort, PortStart: p1, PortEnd: p2})
		return
	}
	bps, err := config.ParseSpeedInput(rawSpeed, cfg.DisplayUnit)
	if err != nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
		p.pausePrompt()
		return
	}
	p.execAndShow(&ipc.Request{Action: ipc.ActionSetRange, PortStart: p1, PortEnd: p2, RateBps: bps})
}

func (p *Panel) menuDefaultAndUnit(cfg *config.Config) {
	fmt.Fprintln(p.out, "")
	fmt.Fprintf(p.out, "  当前默认单端口限速: %s\n", config.FormatRate(cfg.DefaultRateBps, cfg.DisplayUnit))
	fmt.Fprintf(p.out, "  当前显示/输入单位 : %s (1 MB/s = 8 Mbps)\n\n", cfg.DisplayUnit)
	fmt.Fprintln(p.out, "  [1] 修改默认限速值 (例如 30, 50Mbps, 10MB/s, 0=默认不限速)")
	fmt.Fprintln(p.out, "  [2] 切换显示/输入单位为 MB/s (字节/秒)")
	fmt.Fprintln(p.out, "  [3] 切换显示/输入单位为 Mbps (兆带宽/比特每秒，默认)")
	fmt.Fprintln(p.out, "  [0] 返回")

	ch, ok := p.readLine("\n请选择: ")
	if !ok || ch == "0" || ch == "" {
		return
	}
	switch ch {
	case "1":
		raw, ok := p.readLine(fmt.Sprintf("请输入新的默认限速 (默认单位 %s): ", cfg.DisplayUnit))
		if !ok || raw == "" {
			return
		}
		bps, err := config.ParseSpeedInput(raw, cfg.DisplayUnit)
		if err != nil {
			fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
			p.pausePrompt()
			return
		}
		p.execAndShow(&ipc.Request{Action: ipc.ActionSetDefault, RateBps: bps})
	case "2":
		p.execAndShow(&ipc.Request{Action: ipc.ActionSetUnit, Unit: config.UnitMBps})
	case "3":
		p.execAndShow(&ipc.Request{Action: ipc.ActionSetUnit, Unit: config.UnitMbps})
	}
}

func (p *Panel) menuAdvanced(cfg *config.Config) {
	fmt.Fprintln(p.out, "")
	fmt.Fprintln(p.out, p.c(ansiBold, "高级设置:"))
	fmt.Fprintf(p.out, "  [1] 限速方向      (当前: %s -> 双向/仅出站/仅入站)\n", cfg.Direction)
	fmt.Fprintf(p.out, "  [2] 端口发现模式  (当前: %s -> auto智能监听 / range全端口范围)\n", cfg.Mode)
	fmt.Fprintf(p.out, "  [3] 默认端口范围  (当前: %d-%d)\n", cfg.PortMin, cfg.PortMax)
	fmt.Fprintf(p.out, "  [4] 添加白名单端口 (当前白名单: %v)\n", cfg.WhitelistPorts)
	fmt.Fprintln(p.out, "  [5] 移除白名单端口")
	fmt.Fprintln(p.out, "  [0] 返回")

	ch, ok := p.readLine("\n请选择: ")
	if !ok || ch == "0" || ch == "" {
		return
	}
	switch ch {
	case "1":
		fmt.Fprintln(p.out, "\n  [1] both    - 双向独立限速 (默认: 上传/下载各限设定值)")
		fmt.Fprintln(p.out, "  [2] egress  - 仅出站限速 (仅限制客户端下载速度)")
		fmt.Fprintln(p.out, "  [3] ingress - 仅入站限速 (仅限制客户端上传速度)")
		sub, ok := p.readLine("请选择 [1-3]: ")
		if !ok {
			return
		}
		switch sub {
		case "1":
			p.execAndShow(&ipc.Request{Action: ipc.ActionSetDirection, Direction: config.DirBoth})
		case "2":
			p.execAndShow(&ipc.Request{Action: ipc.ActionSetDirection, Direction: config.DirEgress})
		case "3":
			p.execAndShow(&ipc.Request{Action: ipc.ActionSetDirection, Direction: config.DirIngress})
		}
	case "2":
		fmt.Fprintln(p.out, "\n  [1] range - 全端口范围模式 (默认: 10000-60000 全部 50,001 个端口立即在内核开启限速，即使端口暂未监听)")
		fmt.Fprintln(p.out, "  [2] auto  - 智能监听模式 (仅对 10000-60000 内正在监听的 TCP/UDP 端口限速，绝不误伤 32768-60000 出站临时端口)")
		sub, ok := p.readLine("请选择 [1-2]: ")
		if !ok {
			return
		}
		if sub == "1" {
			p.execAndShow(&ipc.Request{Action: ipc.ActionSetMode, Mode: config.ModeRange})
		} else if sub == "2" {
			p.execAndShow(&ipc.Request{Action: ipc.ActionSetMode, Mode: config.ModeAuto})
		}
	case "3":
		raw, ok := p.readLine("请输入新的默认控速端口范围 (例如 10000-60000): ")
		if !ok || raw == "" {
			return
		}
		p1, p2, err := config.ParsePortRange(raw)
		if err != nil {
			fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
			p.pausePrompt()
			return
		}
		p.execAndShow(&ipc.Request{Action: ipc.ActionSetPortBounds, PortStart: p1, PortEnd: p2})
	case "4":
		raw, ok := p.readLine("请输入要加入白名单的端口号: ")
		if !ok || raw == "" {
			return
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			fmt.Fprintln(p.out, p.c(ansiRed, "无效端口号"))
			p.pausePrompt()
			return
		}
		p.execAndShow(&ipc.Request{Action: ipc.ActionAddWhitelist, Port: uint16(n)})
	case "5":
		raw, ok := p.readLine("请输入要移出白名单的端口号: ")
		if !ok || raw == "" {
			return
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			fmt.Fprintln(p.out, p.c(ansiRed, "无效端口号"))
			p.pausePrompt()
			return
		}
		p.execAndShow(&ipc.Request{Action: ipc.ActionRemoveWhitelist, Port: uint16(n)})
	}
}

func (p *Panel) menuTogglePause(currentlyEnabled bool) {
	if currentlyEnabled {
		p.execAndShow(&ipc.Request{Action: ipc.ActionPause})
	} else {
		p.execAndShow(&ipc.Request{Action: ipc.ActionResume})
	}
}

func (p *Panel) menuClearOverrides(cfg *config.Config) {
	fmt.Fprintf(p.out, "\n当前共有 %d 条自定义端口规则。\n", len(cfg.PortOverrides))
	fmt.Fprintln(p.out, "  [1] 清除单个端口或端口段的自定义规则")
	fmt.Fprintln(p.out, "  [2] 清空全部自定义规则 (所有端口恢复默认限速)")
	fmt.Fprintln(p.out, "  [0] 返回")
	ch, ok := p.readLine("\n请选择: ")
	if !ok || ch == "0" || ch == "" {
		return
	}
	switch ch {
	case "1":
		raw, ok := p.readLine("请输入端口或端口段 (如 20001 或 10000-20000): ")
		if !ok || raw == "" {
			return
		}
		p1, p2, err := config.ParsePortRange(raw)
		if err != nil {
			fmt.Fprintln(p.out, p.c(ansiRed, "输入错误: "+err.Error()))
			p.pausePrompt()
			return
		}
		p.execAndShow(&ipc.Request{Action: ipc.ActionClearPort, PortStart: p1, PortEnd: p2})
	case "2":
		confirm, ok := p.readLine("确认清空所有自定义端口规则？[y/N]: ")
		if ok && strings.EqualFold(confirm, "y") {
			p.execAndShow(&ipc.Request{Action: ipc.ActionClearAllOverrides})
		}
	}
}

func (p *Panel) menuDiagnostics() {
	resp, err := p.client.Call(&ipc.Request{Action: ipc.ActionDiagnostics})
	if err != nil || !resp.OK || resp.Diagnostics == nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "获取诊断信息失败"))
		p.pausePrompt()
		return
	}
	d := resp.Diagnostics
	p.clearScreen()
	PrintDiagnostics(p.out, d)
	p.pausePrompt()
}

// PrintDiagnostics formats system & engine compatibility diagnostics.
func PrintDiagnostics(w io.Writer, d *ipc.DiagnosticsData) {
	fmt.Fprintln(w, "==================== PortLimit 系统兼容诊断 ====================")
	fmt.Fprintf(w, "  程序版本     : v%s (运行 %s)\n", d.Version, formatUptime(d.UptimeSeconds))
	fmt.Fprintf(w, "  内核版本     : %s\n", d.System.KernelVersion)
	fmt.Fprintf(w, "  限速引擎     : %s (EDT支持: %v | ECN无损标记支持: %v)\n", d.Engine.Backend, d.Engine.EDTSupported, d.Engine.ECNSupported)
	fmt.Fprintf(w, "  TCP 拥塞算法 : %s (portlimit 不修改 sysctl，与 BBR/网络优化脚本完全共存)\n", d.System.CongestionControl)
	fmt.Fprintf(w, "  系统默认队列 : %s\n", d.System.DefaultQdisc)
	fmt.Fprintf(w, "  sing-box 状态: %v (UDP 出站采用 TC_ACT_STOLEN，不会触发 EPERM/ENOBUFS 断流或刷日志)\n", d.System.SingBoxRunning)
	fmt.Fprintf(w, "  SSH 保护端口 : %v (自动免限速，防止锁死终端)\n", d.System.SSHProtectedPorts)
	if d.System.EphemeralPortMin > 0 && d.System.EphemeralPortMax >= d.System.EphemeralPortMin {
		fmt.Fprintf(w, "  出站临时端口 : %d-%d (未监听端口自动豁免，防止 sing-box/链式SOCKS5 双重限速)\n",
			d.System.EphemeralPortMin, d.System.EphemeralPortMax)
	}
	fmt.Fprintf(w, "  TCP 控制优化 : <=120B 纯ACK/SYN/SACK 永不丢包与延迟 | Check-Before-Add 防GRO大包饿死 | 75%%轻柔RED防RTO\n")
	fmt.Fprintf(w, "  守护进程占用 : 堆内存 %.2f MB | 系统保留 %.2f MB | 协程数 %d\n",
		float64(d.MemAllocBytes)/(1024*1024), float64(d.MemSysBytes)/(1024*1024), d.Goroutines)
	if d.LastError != "" {
		fmt.Fprintf(w, "  最近告警     : %s\n", d.LastError)
	}
	fmt.Fprintln(w, "\n  外部网卡挂载状态 (自动跳过 lo/tun/docker/dummy/VLAN重复计数):")
	hasNonFQ := false
	for _, a := range d.Engine.Attachments {
		state := "已挂载"
		if !a.Attached {
			state = "未完全挂载"
		}
		fmt.Fprintf(w, "    - %-10s | 根队列: %-12s | 出站算法: %-18s | 状态: %s\n",
			a.Name, a.RootQdisc, a.EgressMode, state)
		if !strings.Contains(a.EgressMode, "EDT") {
			hasNonFQ = true
		}
	}
	for _, n := range d.System.NICs {
		if n.IPCount > 1 {
			fmt.Fprintf(w, "    * 网卡 %s 绑定了 %d 个公网 IP (多 IP 站群按端口 O(1) 统一限速，无额外 CPU/内存开销)\n", n.Name, n.IPCount)
		}
	}
	if hasNonFQ && d.Engine.Backend == "ebpf-clsact" && d.Engine.EDTSupported {
		fmt.Fprintln(w, "\n  [优化建议] 检测到部分网卡根队列不是 fq (我们不会强行覆盖你的队列设置)。")
		fmt.Fprintln(w, "             当前已自动启用 GCRA 平滑令牌桶 + ECN 标记限速，同样安全稳定。")
		fmt.Fprintln(w, "             如果你希望升级为 BBR+fq 的 EDT 零丢包时间轴限速，可执行:")
		fmt.Fprintln(w, "             sysctl -w net.core.default_qdisc=fq  (portlimit 会在 30 秒内自动同步物理网卡为 mq+fq / fq 并切换为 EDT)")
	} else if d.Engine.Backend == "ebpf-clsact" && !d.Engine.EDTSupported {
		fmt.Fprintln(w, "\n  [内核说明] 当前内核版本 < 5.0 (不支持 BPF skb->tstamp)，已自动运行原生 eBPF GCRA 平滑令牌桶模式，")
		fmt.Fprintln(w, "             出站 UDP 同样采用 TC_ACT_STOLEN 无损消费，与 sing-box 及千级 VLAN 完全兼容。")
	}
	fmt.Fprintln(w, "================================================================")
}

func (p *Panel) confirmUninstall() bool {
	fmt.Fprintln(p.out, "")
	fmt.Fprintln(p.out, p.c(ansiRed+ansiBold, "警告: 即将完全卸载 portlimit！"))
	fmt.Fprintln(p.out, "  将会执行以下清理:")
	fmt.Fprintln(p.out, "  1. 停止并取消 portlimit 开机自启动服务")
	fmt.Fprintln(p.out, "  2. 立即卸载所有网卡上的 portlimit 内核限速过滤器 (不影响 BBR/fq/ufw/sing-box)")
	fmt.Fprintln(p.out, "  3. 删除 /usr/local/bin/portlimit、/usr/local/bin/pt、/etc/portlimit 和 systemd 服务文件")
	ans, ok := p.readLine("\n确认卸载请输入 yes (其他任意键取消): ")
	if !ok || !strings.EqualFold(ans, "yes") {
		fmt.Fprintln(p.out, "已取消卸载。")
		p.pausePrompt()
		return false
	}
	if err := service.Uninstall(); err != nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "卸载失败: "+err.Error()))
		p.pausePrompt()
		return false
	}
	fmt.Fprintln(p.out, p.c(ansiGreen+ansiBold, "卸载完成！所有内核限速规则、服务和文件已彻底清理干净。"))
	return true
}

func (p *Panel) execAndShow(req *ipc.Request) {
	resp, err := p.client.Call(req)
	if err != nil {
		fmt.Fprintln(p.out, p.c(ansiRed, "执行失败: "+err.Error()))
	} else if !resp.OK {
		fmt.Fprintln(p.out, p.c(ansiRed, "操作被拒绝: "+resp.Error))
	} else {
		fmt.Fprintln(p.out, p.c(ansiGreen, "✓ "+resp.Message))
	}
	p.pausePrompt()
}

func formatProto(tcp, udp bool) string {
	switch {
	case tcp && udp:
		return "TCP/UDP"
	case tcp:
		return "TCP"
	case udp:
		return "UDP"
	default:
		return "-"
	}
}

func formatLiveSpeed(bps uint64, unit string) string {
	return config.FormatLiveRate(bps, unit)
}

func formatUptime(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm%ds", sec/60, sec%60)
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	if h < 24 {
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dd%dh", h/24, h%24)
}
