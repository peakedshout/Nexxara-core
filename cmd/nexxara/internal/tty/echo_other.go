//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package tty

// IsTerminalFD reports whether fd refers to an interactive terminal.
func IsTerminalFD(_ uintptr) bool {
	return false
}

func disableTerminalEcho(_ uintptr) (func(), bool) {
	return nil, false
}
