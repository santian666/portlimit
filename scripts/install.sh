#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 权限运行 (例如: sudo bash install.sh)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *)
    echo "暂不支持的 CPU 架构: $ARCH" >&2
    exit 1
    ;;
esac

REPO="${PORTLIMIT_REPO:-santian666/portlimit}"
BIN_CANDIDATE=""
TMP_BIN=""

cleanup() {
  if [[ -n "$TMP_BIN" ]]; then
    rm -f "$TMP_BIN"
  fi
}
trap cleanup EXIT

SELF_SRC="${BASH_SOURCE[0]:-}"
if [[ -n "$SELF_SRC" && -f "$SELF_SRC" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "$SELF_SRC")" && pwd)"
  ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  if [[ -x "$ROOT_DIR/dist/portlimit-linux-${GOARCH}" ]]; then
    BIN_CANDIDATE="$ROOT_DIR/dist/portlimit-linux-${GOARCH}"
  elif [[ -x "$ROOT_DIR/portlimit-linux-${GOARCH}" ]]; then
    BIN_CANDIDATE="$ROOT_DIR/portlimit-linux-${GOARCH}"
  elif [[ -x "$ROOT_DIR/portlimit" ]]; then
    BIN_CANDIDATE="$ROOT_DIR/portlimit"
  elif command -v go >/dev/null 2>&1 && [[ -f "$ROOT_DIR/go.mod" ]]; then
    TMP_BIN="$(mktemp /tmp/portlimit.XXXXXX)"
    (cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" ./cmd/portlimit)
    BIN_CANDIDATE="$TMP_BIN"
  fi
fi

if [[ -z "$BIN_CANDIDATE" ]]; then
  URL="https://github.com/${REPO}/releases/latest/download/portlimit-linux-${GOARCH}"
  TMP_BIN="$(mktemp /tmp/portlimit.XXXXXX)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$URL" -o "$TMP_BIN"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_BIN" "$URL"
  else
    echo "缺少 curl 或 wget，无法下载发布文件。" >&2
    exit 1
  fi
  BIN_CANDIDATE="$TMP_BIN"
fi

chmod +x "$BIN_CANDIDATE"
"$BIN_CANDIDATE" install
