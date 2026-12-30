//go:build windows

package tty

import (
	"sync"

	"golang.org/x/sys/windows"
)

// IsTerminalFD reports whether fd refers to an interactive Windows console.
func IsTerminalFD(fd uintptr) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func disableTerminalEcho(fd uintptr) (func(), bool) {
	h := windows.Handle(fd)
	var orig uint32
	if err := windows.GetConsoleMode(h, &orig); err != nil {
		return nil, false
	}
	noEcho := orig &^ windows.ENABLE_ECHO_INPUT
	if err := windows.SetConsoleMode(h, noEcho); err != nil {
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = windows.SetConsoleMode(h, orig)
		})
	}, true
}
