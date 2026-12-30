//go:build unix

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
)

// startReloadSignalWatcher listens for SIGHUP on Unix platforms and triggers
// a validated hot reload of the workspace configuration without dropping active traffic.
func startReloadSignalWatcher(ctx context.Context, c *command.Cmd) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				if c == nil || c.SDK() == nil {
					continue
				}
				if err := c.SDK().EditReload(); err != nil {
					slog.Warn("SIGHUP config rescan failed", "component", "cli", "err", err)
					continue
				}
				if err := c.SDK().Reload(); err != nil {
					slog.Warn("SIGHUP hot reload failed", "component", "cli", "err", err)
				} else if err := c.ReloadExtensions(); err != nil {
					slog.Warn("SIGHUP extension runtime reload failed", "component", "cli", "err", err)
				} else {
					slog.Info("SIGHUP hot reload succeeded", "component", "cli")
				}
			}
		}
	}()
}

// runServePlatform runs fn directly on Unix platforms.
func runServePlatform(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
