//go:build !unix

package fsutil

// Owner is a no-op ownership handle on non-Unix platforms.
type Owner struct{}

// CaptureOwner is a no-op on non-Unix platforms.
func CaptureOwner(_ string) Owner {
	return Owner{}
}

// RestoreOwner is a no-op on non-Unix platforms.
func RestoreOwner(_ string, _ Owner) {}
