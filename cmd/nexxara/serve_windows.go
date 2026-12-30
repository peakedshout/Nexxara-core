//go:build windows

package main

import (
	"context"
	"log/slog"

	"golang.org/x/sys/windows/svc"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
)

func startReloadSignalWatcher(ctx context.Context, c *command.Cmd) {}

type windowsServiceHandler struct {
	run func(context.Context) error
}

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run(ctx)
	}()

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				slog.Error("windows service exited with error", "component", "cli", "err", err)
				s <- svc.Status{State: svc.Stopped}
				return false, 1
			}
			s <- svc.Status{State: svc.Stopped}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				s <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				<-errCh
				s <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		}
	}
}

// runServePlatform integrates seamlessly with Windows Service Control Manager (SCM)
// when launched as a Windows Service, and runs interactively otherwise.
func runServePlatform(ctx context.Context, fn func(context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		return svc.Run("nexxara", &windowsServiceHandler{run: fn})
	}
	return fn(ctx)
}
