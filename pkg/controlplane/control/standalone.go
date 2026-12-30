package control

import (
	"context"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// RunStandalone executes a service config directly using the engine registered in pkg/kernel.
func RunStandalone(ctx context.Context, cfg *model.ServiceConfig) error {
	if err := cfg.Checkout(ctx); err != nil {
		return err
	}
	runner, err := kernel.DefaultRegistry().NewEngine(ctx, "", cfg)
	if err != nil {
		return err
	}
	defer func() { _ = runner.Close() }()
	return runner.Serve()
}
