//go:build !linux

package ui

func terminalRows() int {
	return 30
}
