//go:build !linux && !darwin && !windows

package main

import "io"

func defaultSystemManagerConfigPath() string {
	return ""
}

func detectActiveManagedService(_ string) (string, bool) {
	return "", false
}

func restartManagedService(_ io.Writer, _ string) error {
	return nil
}
