//go:build !unix

package framing

import "syscall"

// ReusePortSocketControl is a no-op fallback on non-Unix platforms.
func ReusePortSocketControl(_, _ string, _ syscall.RawConn) error {
	return nil
}
