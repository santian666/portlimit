//go:build linux

package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"portlimit/internal/config"
	"portlimit/internal/engine"
	"portlimit/internal/ipc"
)

const (
	systemdUnitPath = "/etc/systemd/system/portlimit.service"
	configDir       = "/etc/portlimit"
	runtimeDir      = "/run/portlimit"
)

const systemdUnitContent = `[Unit]
Description=PortLimit - Low-Overhead eBPF Per-Port Rate Limiter (10000-60000)
After=network-online.target systemd-sysctl.service
Wants=network-online.target
StartLimitIntervalSec=60s
StartLimitBurst=5

[Service]
Type=simple
ExecStart=/usr/local/bin/portlimit daemon
ExecStopPost=-/usr/local/bin/portlimit cleanup
Restart=on-failure
RestartSec=5s
# Hard resource & log guards: never compete with sing-box or flood journald
Nice=10
OOMScoreAdjust=-200
MemoryMax=128M
CPUQuota=15%
LimitMEMLOCK=infinity
StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=30s
LogRateLimitBurst=20

[Install]
WantedBy=multi-user.target
`

// Install installs the binary to /usr/local/bin/portlimit, initializes default 30MB/s config
// (preserving any existing config), registers and enables systemd auto-start, and starts the daemon.
func Install() error {
	if os.Geteuid() != 0 {
		return errors.New("安装需要 root 权限，请使用 sudo 或 root 用户运行")
	}

	// 1. Copy running binary to /usr/local/bin/portlimit atomically.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取当前程序路径失败: %w", err)
	}
	exeReal, _ := filepath.EvalSymlinks(exe)
	if exeReal == "" {
		exeReal = exe
	}
	dstReal, _ := filepath.EvalSymlinks(config.DefaultBinaryPath)
	if exeReal != config.DefaultBinaryPath && exeReal != dstReal {
		if err := atomicCopyFile(exeReal, config.DefaultBinaryPath, 0o755); err != nil {
			return fmt.Errorf("安装可执行文件到 %s 失败: %w", config.DefaultBinaryPath, err)
		}
	}

	// 1b. Create short command alias /usr/local/bin/pt -> /usr/local/bin/portlimit
	// without overwriting any unrelated third-party binary named pt.
	if err := ensureAliasSymlink(); err != nil {
		return err
	}

	// 2. Ensure default config exists (default 10000-60000, 30 MB/s).
	if _, err := os.Stat(config.DefaultConfigPath); errors.Is(err, os.ErrNotExist) {
		if err := config.Save(config.DefaultConfigPath, config.Default()); err != nil {
			return fmt.Errorf("初始化默认配置失败: %w", err)
		}
	}

	// 3. Write systemd service unit.
	if err := os.WriteFile(systemdUnitPath, []byte(systemdUnitContent), 0o644); err != nil {
		return fmt.Errorf("写入 systemd 服务文件失败: %w", err)
	}

	// 4. Reload systemd and enable + restart service.
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload 失败: %w (%s)", err, string(out))
	}
	if out, err := exec.Command("systemctl", "enable", "portlimit.service").CombinedOutput(); err != nil {
		return fmt.Errorf("设置开机自启失败: %w (%s)", err, string(out))
	}
	if out, err := exec.Command("systemctl", "restart", "portlimit.service").CombinedOutput(); err != nil {
		return fmt.Errorf("启动服务失败: %w (%s)", err, string(out))
	}

	// 5. Wait up to 10s for daemon IPC socket to come up (extra headroom on 2,500+ VLAN hosts).
	cli := ipc.NewClient(config.DefaultSocketPath)
	for i := 0; i < 50; i++ {
		if resp, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus}); err == nil && resp.OK {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("服务已启动但 10 秒内未响应，请执行 journalctl -u portlimit -n 30 --no-pager -o cat 查看详情")
}

// Uninstall cleanly stops & disables systemd auto-start, detaches all kernel eBPF/nftables hooks,
// and removes service files, config, runtime socket, and binary.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("卸载需要 root 权限，请使用 sudo 或 root 用户运行")
	}

	// 1. Stop and disable systemd service (best effort).
	_ = exec.Command("systemctl", "disable", "--now", "portlimit.service").Run()

	// 2. Directly guarantee zero leftover TC clsact filters or fallback nftables tables.
	engine.CleanupAllHooks()

	// 3. Remove systemd unit and reload.
	_ = os.Remove(systemdUnitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = exec.Command("systemctl", "reset-failed", "portlimit.service").Run()

	// 4. Remove runtime socket, config directory, short alias, and installed binary.
	_ = os.RemoveAll(runtimeDir)
	_ = os.RemoveAll(configDir)
	removeAliasSymlink()
	_ = os.Remove(config.DefaultBinaryPath)

	return nil
}

func ensureAliasSymlink() error {
	fi, err := os.Lstat(config.DefaultAliasPath)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(config.DefaultAliasPath)
		} else {
			// Leave unrelated regular file untouched rather than clobbering user software.
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("检查快捷命令 %s 失败: %w", config.DefaultAliasPath, err)
	}
	if err := os.Symlink(config.DefaultBinaryPath, config.DefaultAliasPath); err != nil {
		return fmt.Errorf("创建快捷命令 %s 失败: %w", config.DefaultAliasPath, err)
	}
	return nil
}

func removeAliasSymlink() {
	target, err := os.Readlink(config.DefaultAliasPath)
	if err == nil && (target == config.DefaultBinaryPath || filepath.Base(target) == "portlimit") {
		_ = os.Remove(config.DefaultAliasPath)
	}
}

func atomicCopyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
