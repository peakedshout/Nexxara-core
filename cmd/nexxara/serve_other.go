//go:build !unix && !windows

package main

import (
	"context"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
)

func startReloadSignalWatcher(ctx context.Context, c *command.Cmd) {}

func runServePlatform(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
