#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 权限运行 (例如: sudo bash scripts/uninstall.sh)" >&2
  exit 1
fi

if [[ -x /usr/local/bin/portlimit ]]; then
  /usr/local/bin/portlimit uninstall -y
  exit 0
fi

# Fallback manual cleanup if binary was already removed
systemctl disable --now portlimit.service 2>/dev/null || true
rm -f /etc/systemd/system/portlimit.service
systemctl daemon-reload 2>/dev/null || true
rm -rf /run/portlimit /etc/portlimit
if [[ -L /usr/local/bin/pt ]] && [[ "$(readlink /usr/local/bin/pt)" == "/usr/local/bin/portlimit" ]]; then
  rm -f /usr/local/bin/pt
fi
rm -f /usr/local/bin/portlimit

# Clean only portlimit's TC filters (priority 49152) without touching root qdisc
if command -v tc >/dev/null 2>&1; then
  for dev in /sys/class/net/*; do
    name="$(basename "$dev")"
    tc filter del dev "$name" egress pref 49152 2>/dev/null || true
    tc filter del dev "$name" ingress pref 49152 2>/dev/null || true
  done
fi

if command -v nft >/dev/null 2>&1; then
  nft delete table inet portlimit_fb 2>/dev/null || true
fi

echo "✓ 清理完成。"
