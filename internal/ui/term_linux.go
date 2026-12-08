//go:build linux

package ui

import (
	"os"

	"golang.org/x/sys/unix"
)

// terminalRows returns the current terminal height (rows), defaulting to 24 if unknown.
func terminalRows() int {
	ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Row == 0 {
		return 24
	}
	return int(ws.Row)
}
