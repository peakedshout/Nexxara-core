//go:build darwin || freebsd || openbsd || netbsd

package tty

import (
	"sync"

	"golang.org/x/sys/unix"
)

// IsTerminalFD reports whether fd refers to an interactive terminal.
func IsTerminalFD(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	return err == nil
}

func disableTerminalEcho(fd uintptr) (func(), bool) {
	orig, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	if err != nil {
		return nil, false
	}
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(fd), unix.TIOCSETA, &noEcho); err != nil {
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.IoctlSetTermios(int(fd), unix.TIOCSETA, orig)
		})
	}, true
}
