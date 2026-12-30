//go:build unix

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
)

// Owner records a Unix (uid, gid) pair captured before replacing or creating a file.
type Owner struct {
	uid   int
	gid   int
	valid bool
}

// CaptureOwner returns the (uid, gid) of path if it exists, or falls back to
// its parent directory when the parent is owned by a non-root service account
// (for example /etc/nexxara owned by nexxara:nexxara).
func CaptureOwner(path string) Owner {
	if info, err := os.Stat(path); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			return Owner{uid: int(st.Uid), gid: int(st.Gid), valid: true}
		}
	}
	dir := filepath.Dir(path)
	if info, err := os.Stat(dir); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && (st.Uid != 0 || st.Gid != 0) {
			return Owner{uid: int(st.Uid), gid: int(st.Gid), valid: true}
		}
	}
	return Owner{}
}

// RestoreOwner restores previously captured file ownership when running as root,
// preventing `sudo nexxara init -i` or `sudo nexxara config edit` from clobbering
// an unprivileged service user's ownership (e.g. nexxara:nexxara 0600).
func RestoreOwner(path string, owner Owner) {
	if !owner.valid || os.Geteuid() != 0 {
		return
	}
	_ = os.Chown(path, owner.uid, owner.gid)
}
