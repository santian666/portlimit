package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"portlimit/internal/config"
	"portlimit/internal/daemon"
	"portlimit/internal/engine"
	"portlimit/internal/ipc"
	"portlimit/internal/service"
	"portlimit/internal/ui"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime)

	if len(os.Args) < 2 {
		panel := ui.NewPanel(ipc.NewClient(config.DefaultSocketPath))
		if err := panel.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		return
	}

	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]

	switch cmd {
	case "daemon":
		runDaemon()
	case "install":
		if err := service.Install(); err != nil {
			fmt.Fprintf(os.Stderr, "安装失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✓ portlimit 安装并启动成功！")
		fmt.Println("  - 开机自启动: 已启用 (systemd portlimit.service)")
		fmt.Println("  - 默认策略  : 当前不限速 (全端口放行，已开启实时速率监控)")
		fmt.Println("  - 管理面板  : 直接输入 pt (或 portlimit) 进入面板设置限速后立即生效")
	case "uninstall":
		force := len(args) > 0 && (args[0] == "-y" || args[0] == "--yes")
		if !force {
			fmt.Print("确认完全卸载 portlimit 并清理全部限速规则？输入 yes 确认: ")
			var ans string
			_, _ = fmt.Scanln(&ans)
			if !strings.EqualFold(strings.TrimSpace(ans), "yes") {
				fmt.Println("已取消卸载。")
				return
			}
		}
		if err := service.Uninstall(); err != nil {
			fmt.Fprintf(os.Stderr, "卸载失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✓ portlimit 已彻底卸载，内核限速规则与开机自启已清理。")
	case "cleanup":
		engine.CleanupAllHooks()
	case "status":
		cliStatus()
	case "ports":
		cliPorts()
	case "watch":
		panel := ui.NewPanel(ipc.NewClient(config.DefaultSocketPath))
		panel.WatchLive()
	case "diag", "diagnostics":
		cliDiag()
	case "pause":
		cliSimple(&ipc.Request{Action: ipc.ActionPause})
	case "resume":
		cliSimple(&ipc.Request{Action: ipc.ActionResume})
	case "set":
		cliSetPort(args)
	case "range":
		cliSetRange(args)
	case "default":
		cliSetDefault(args)
	case "clear":
		cliClear(args)
	case "version", "-v", "--version":
		fmt.Printf("portlimit v%s\n", daemon.Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func runDaemon() {
	eng, err := engine.NewDefaultEngine()
	if err != nil {
		log.Fatalf("[FATAL] init datapath engine failed: %v", err)
	}
	d, err := daemon.New(config.DefaultConfigPath, config.DefaultSocketPath, eng)
	if err != nil {
		_ = eng.Close()
		log.Fatalf("[FATAL] init daemon failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := d.Run(ctx); err != nil {
		log.Fatalf("[FATAL] daemon error: %v", err)
	}
}

func cliSimple(req *ipc.Request) {
	cli := ipc.NewClient(config.DefaultSocketPath)
	resp, err := cli.Call(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "失败: %v\n", err)
		os.Exit(1)
	}
	if !resp.OK {
		fmt.Fprintf(os.Stderr, "错误: %s\n", resp.Error)
		os.Exit(1)
	}
	fmt.Println("✓ " + resp.Message)
}

func cliStatus() {
	cli := ipc.NewClient(config.DefaultSocketPath)
	resp, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus})
	if err != nil || !resp.OK || resp.Status == nil {
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "%s\n", resp.Error)
		}
		os.Exit(1)
	}
	st := resp.Status
	state := "运行中 (限速生效)"
	if !st.Config.Enabled {
		state = "已暂停 (全端口放行)"
	} else if st.ActiveLimitedCnt == 0 {
		state = "运行中 (未设限速，全端口放行)"
	} else if st.ActiveLimitedCnt == 0 {
		state = "运行中 (待命·全速直通)"
	}
	backendLabel := st.Engine.Backend
	for _, att := range st.Engine.Attachments {
		if strings.Contains(att.EgressMode, "EDT") {
			backendLabel = st.Engine.Backend + " [EDT fq无损平滑]"
			break
		}
	}
	fmt.Printf("PortLimit v%s | 状态: %s | 引擎: %s\n", st.Version, state, backendLabel)
	fmt.Printf("默认范围: %d-%d | 默认限速: %s | 模式: %s | 方向: %s\n",
		st.Config.PortMin, st.Config.PortMax,
		config.FormatRate(st.Config.DefaultRateBps, st.Config.DisplayUnit),
		st.Config.Mode, st.Config.Direction)
	fmt.Printf("已控速端口: %d | 活跃监听: %d | 自定义规则: %d | 总出站: %s | 总入站: %s\n",
		st.ActiveLimitedCnt, st.ListeningInRange, len(st.Config.PortOverrides),
		config.FormatLiveRate(st.TotalTxRateBps, st.Config.DisplayUnit),
		config.FormatLiveRate(st.TotalRxRateBps, st.Config.DisplayUnit))
}

func cliPorts() {
	cli := ipc.NewClient(config.DefaultSocketPath)
	resp, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus})
	if err != nil || !resp.OK || resp.Status == nil {
		fmt.Fprintf(os.Stderr, "获取端口列表失败: %v\n", err)
		os.Exit(1)
	}
	st := resp.Status
	unit := st.Config.DisplayUnit
	ports := append([]ipc.PortLiveView(nil), st.Ports...)
	sort.Slice(ports, func(i, j int) bool {
		ti := ports[i].TxRateBps + ports[i].RxRateBps
		tj := ports[j].TxRateBps + ports[j].RxRateBps
		if ti != tj {
			return ti > tj
		}
		return ports[i].Port < ports[j].Port
	})
	hdr, sep := ui.FormatPortsTableHeader()
	fmt.Println(hdr)
	fmt.Println(sep)
	for _, pv := range ports {
		tag := "默认监听"
		if pv.SSHProtected {
			tag = "SSH保护"
		} else if pv.Whitelisted {
			tag = "白名单"
		} else if pv.CustomOverride {
			if pv.Listening {
				tag = "自定义*"
			} else {
				tag = "自定义(未听)"
			}
		}
		fmt.Println(ui.FormatPortsTableRow(pv, tag, unit))
	}
}

func cliDiag() {
	cli := ipc.NewClient(config.DefaultSocketPath)
	resp, err := cli.Call(&ipc.Request{Action: ipc.ActionDiagnostics})
	if err != nil || !resp.OK || resp.Diagnostics == nil {
		fmt.Fprintf(os.Stderr, "获取诊断失败: %v\n", err)
		os.Exit(1)
	}
	ui.PrintDiagnostics(os.Stdout, resp.Diagnostics)
}

func currentUnit() string {
	cli := ipc.NewClient(config.DefaultSocketPath)
	resp, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus})
	if err == nil && resp.OK && resp.Status != nil {
		return resp.Status.Config.DisplayUnit
	}
	return config.UnitMbps
}

func cliSetPort(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: portlimit set <端口号> <速率>  (例: portlimit set 20001 50  或  portlimit set 20001 0)")
		os.Exit(1)
	}
	p, err := strconv.Atoi(args[0])
	if err != nil || p < 1 || p > 65535 {
		fmt.Fprintf(os.Stderr, "无效端口: %s\n", args[0])
		os.Exit(1)
	}
	bps, err := config.ParseSpeedInput(args[1], currentUnit())
	if err != nil {
		fmt.Fprintf(os.Stderr, "无效速率: %v\n", err)
		os.Exit(1)
	}
	cliSimple(&ipc.Request{Action: ipc.ActionSetPort, Port: uint16(p), RateBps: bps})
}

func cliSetRange(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: portlimit range <起始-结束> <速率>  (例: portlimit range 10000-20000 10MB/s)")
		os.Exit(1)
	}
	p1, p2, err := config.ParsePortRange(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "无效端口段: %v\n", err)
		os.Exit(1)
	}
	bps, err := config.ParseSpeedInput(args[1], currentUnit())
	if err != nil {
		fmt.Fprintf(os.Stderr, "无效速率: %v\n", err)
		os.Exit(1)
	}
	cliSimple(&ipc.Request{Action: ipc.ActionSetRange, PortStart: p1, PortEnd: p2, RateBps: bps})
}

func cliSetDefault(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "用法: portlimit default <速率>  (例: portlimit default 30MB/s)")
		os.Exit(1)
	}
	bps, err := config.ParseSpeedInput(args[0], currentUnit())
	if err != nil {
		fmt.Fprintf(os.Stderr, "无效速率: %v\n", err)
		os.Exit(1)
	}
	cliSimple(&ipc.Request{Action: ipc.ActionSetDefault, RateBps: bps})
}

func cliClear(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "用法: portlimit clear <端口|端口段|all>")
		os.Exit(1)
	}
	if strings.EqualFold(args[0], "all") {
		cliSimple(&ipc.Request{Action: ipc.ActionClearAllOverrides})
		return
	}
	p1, p2, err := config.ParsePortRange(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "无效端口: %v\n", err)
		os.Exit(1)
	}
	cliSimple(&ipc.Request{Action: ipc.ActionClearPort, PortStart: p1, PortEnd: p2})
}

func printUsage() {
	fmt.Println(`PortLimit (快捷命令: pt) - Debian/Ubuntu 高性能低开销 eBPF 端口限速工具

用法 (pt 与 portlimit 完全等价):
  pt                          打开交互式管理面板
  pt install                  安装并启用开机自启动 (默认不限速，进入面板设置后生效)
  pt uninstall [-y]           彻底卸载软件、服务与内核规则
  pt status                   查看当前运行状态
  pt ports                    查看活跃端口与实时速率
  pt watch                    1秒自动刷新实时速率监控
  pt set <端口> <速率>         设置单个端口限速 (例: pt set 20001 50, 0=不限速)
  pt range <a-b> <速率>        批量设置端口段限速 (例: pt range 10000-20000 20Mbps)
  pt default <速率>            修改默认单端口限速 (例: pt default 30Mbps)
  pt clear <端口|a-b|all>      清除自定义规则恢复默认
  pt pause                    暂停全部限速 (内核微秒级即时放行)
  pt resume                   恢复限速
  pt diag                     查看内核、BBR、网卡队列(fq)与兼容诊断`)
}
