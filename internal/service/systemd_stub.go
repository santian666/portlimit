//go:build !linux

package service

import "errors"

// Install is only supported on Debian/Ubuntu Linux.
func Install() error {
	return errors.New("install 仅支持在 Debian/Ubuntu Linux 服务器上运行")
}

// Uninstall is only supported on Debian/Ubuntu Linux.
func Uninstall() error {
	return errors.New("uninstall 仅支持在 Debian/Ubuntu Linux 服务器上运行")
}
