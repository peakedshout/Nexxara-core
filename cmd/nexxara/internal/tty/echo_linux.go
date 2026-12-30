//go:build linux

package tty

import (
	"sync"

	"golang.org/x/sys/unix"
)

// IsTerminalFD reports whether fd refers to an interactive terminal.
func IsTerminalFD(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	return err == nil
}

func disableTerminalEcho(fd uintptr) (func(), bool) {
	orig, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	if err != nil {
		return nil, false
	}
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(fd), unix.TCSETS, &noEcho); err != nil {
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.IoctlSetTermios(int(fd), unix.TCSETS, orig)
		})
	}, true
}
