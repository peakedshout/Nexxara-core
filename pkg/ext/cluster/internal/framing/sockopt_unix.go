//go:build unix

package framing

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// ReusePortSocketControl sets SO_REUSEADDR and SO_REUSEPORT on Unix sockets for TCP P2P punching.
func ReusePortSocketControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			sockErr = err
			return
		}
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			sockErr = err
		}
	}); err != nil {
		return err
	}
	return sockErr
}
