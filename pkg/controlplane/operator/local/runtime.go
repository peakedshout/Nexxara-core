package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxnet"
)

// Runtime implements operator.Runtime backed by an in-process local SDK runtime.
type Runtime struct {
	cmd        *command.Cmd
	ctx        context.Context
	cancel     context.CancelCauseFunc
	once       sync.Once
	errCh      chan error
	endpoint   operator.CommandEndpoint
	endpointOk bool
}

var _ operator.Runtime = (*Runtime)(nil)

// New creates a local Runtime from the given manager config path and starts it.
func New(ctx context.Context, configPath string) (*Runtime, error) {
	if configPath == "" {
		return nil, errors.New("config path is empty")
	}
	bCtx, cancel := context.WithCancelCause(ctx)
	cfg := command.ConfigFromContext(bCtx)
	if cfg.Ln == nil {
		if cfg.Network == "" {
			cfg.Network = "tcp"
		}
		if cfg.Address == _defaultCommandAddress {
			cfg.Address = _localRuntimeCommandAddress
		}
		ln, err := nxnet.GetStreamListener(cfg.Network, cfg.Address)
		if err != nil {
			cancel(err)
			return nil, err
		}
		cfg.Ln = ln
		cfg.Address = ln.Addr().String()
	}
	cmd, err := command.InitWithConfig(bCtx, configPath, cfg)
	if err != nil {
		if cfg.Ln != nil {
			_ = cfg.Ln.Close()
		}
		cancel(err)
		return nil, err
	}
	b := &Runtime{
		cmd:    cmd,
		ctx:    bCtx,
		cancel: cancel,
		errCh:  make(chan error, 1),
	}
	if cfg.Dr == nil {
		b.endpoint = operator.CommandEndpoint{Network: cfg.Network, Address: cfg.Address}
		b.endpointOk = true
	}
	go func() {
		err := b.cmd.AsyncServe()
		if err == nil {
			err = b.cmd.SDKServe()
		}
		b.errCh <- err
	}()
	return b, nil
}

const (
	_defaultCommandAddress      = "127.0.0.1:5202"
	_localRuntimeCommandAddress = "127.0.0.1:0"
)

// Close releases all resources owned by the local runtime.
func (b *Runtime) Close() error {
	var err error
	b.once.Do(func() {
		b.cancel(model.ErrManagerClosed)
		err = b.cmd.Close()
	})
	return err
}

// ManagerView returns the current manager status view.
func (b *Runtime) ManagerView(ctx context.Context) (*model.ManagerView, error) {
	_ = ctx
	return b.cmd.SDK().ManageView()
}

// ManagerConfig returns the active manager configuration.
func (b *Runtime) ManagerConfig(ctx context.Context) (*model.ManagerConfig, error) {
	_ = ctx
	return b.cmd.SDK().Config(), nil
}

// ManagerReload triggers a full manager configuration reload.
func (b *Runtime) ManagerReload(ctx context.Context) error {
	_ = ctx
	return b.cmd.SDK().Reload()
}

// ManagerReloadView returns the summary of the most recent reload operation.
func (b *Runtime) ManagerReloadView(ctx context.Context) (*model.ReloadResult, error) {
	_ = ctx
	return b.cmd.SDK().ReloadView(), nil
}

// ManagerClose shuts down the local manager runtime.
func (b *Runtime) ManagerClose(ctx context.Context) error {
	_ = ctx
	return b.Close()
}

// LinkView returns the list view of managed service instances.
func (b *Runtime) LinkView(ctx context.Context) ([]*model.ViewManagerLinkUnit, error) {
	_ = ctx
	return b.cmd.SDK().LinkView(), nil
}

// LinkStart starts the specified managed service instance.
func (b *Runtime) LinkStart(ctx context.Context, path string) error {
	_ = ctx
	return b.cmd.SDK().LinkStart(path)
}

// LinkStop stops the specified managed service instance.
func (b *Runtime) LinkStop(ctx context.Context, path string) error {
	_ = ctx
	return b.cmd.SDK().LinkStop(path)
}

// LinkReload reloads the specified managed service instance.
func (b *Runtime) LinkReload(ctx context.Context, path string) error {
	_ = ctx
	return b.cmd.SDK().LinkReload(path)
}

// LinkLog returns a live log stream for the specified managed service instance.
func (b *Runtime) LinkLog(ctx context.Context, path string) (io.ReadCloser, error) {
	_ = ctx
	return b.cmd.SDK().LinkLog(path)
}

// LinkSessionList returns the active session map for the specified service instance.
func (b *Runtime) LinkSessionList(ctx context.Context, path string) (map[uint64]string, error) {
	_ = ctx
	return b.cmd.SDK().LinkSessionList(path)
}

// LinkSessionView returns details for a single session of the specified service instance.
func (b *Runtime) LinkSessionView(ctx context.Context, path string, id uint64) (*model.SessionView, error) {
	_ = ctx
	return b.cmd.SDK().LinkSessionView(path, id)
}

// EditViewFull returns the full configuration editor index view.
func (b *Runtime) EditViewFull(ctx context.Context) (*editor.EditView, error) {
	_ = ctx
	return b.cmd.SDK().EditViewFull(), nil
}

// EditCheckout returns the configuration document at the specified workspace path.
func (b *Runtime) EditCheckout(ctx context.Context, path string, full bool) (any, error) {
	return b.cmd.SDK().EditCheckout(ctx, path, full)
}

// EditReload reloads the given config tag, or performs a full reload when tag is empty.
func (b *Runtime) EditReload(ctx context.Context, tag model.ConfigTag) error {
	_ = ctx
	if tag == "" {
		return b.cmd.SDK().EditReload()
	}
	return b.cmd.SDK().EditLoad(tag)
}

// EditValidate validates the configuration matching the given path and tag.
func (b *Runtime) EditValidate(ctx context.Context, path string, tag model.ConfigTag) (*model.ValidateResult, error) {
	return b.cmd.SDK().EditValidate(ctx, path, tag), nil
}

// EditValidateBytes dry-run validates raw config bytes.
func (b *Runtime) EditValidateBytes(ctx context.Context, path string, bs []byte) (*model.ValidateResult, error) {
	return b.cmd.SDK().EditValidateBytes(ctx, path, bs), nil
}

// SubscribeEvents subscribes to real-time manager events (metrics, instance, tunnel).
func (b *Runtime) SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	return b.cmd.SDK().SubscribeEvents(ctx, topics)
}

// LinkRestart stops and restarts one managed instance.
func (b *Runtime) LinkRestart(ctx context.Context, path string) error {
	_ = ctx
	return b.cmd.SDK().LinkRestart(path)
}

// EditUnused returns the list of unreferenced configuration files in the workspace.
func (b *Runtime) EditUnused(ctx context.Context) (*model.UnusedConfigsView, error) {
	return b.cmd.SDK().EditUnused(ctx)
}

// EditSave persists configuration bytes to the specified workspace path.
func (b *Runtime) EditSave(ctx context.Context, path string, bs []byte) error {
	_ = ctx
	return b.cmd.SDK().EditSave(path, bs)
}

// EditDelete removes a configuration file from the workspace.
func (b *Runtime) EditDelete(ctx context.Context, path string) error {
	_ = ctx
	return b.cmd.SDK().EditDelete(path)
}

// ModuleList returns available module names grouped by the requested config tags.
func (b *Runtime) ModuleList(ctx context.Context, tags []model.ConfigTag) ([][]string, error) {
	_ = ctx
	return b.cmd.SDK().ModuleList(tags), nil
}

// ModuleTemplate returns the configuration template for the given config tag and module name.
func (b *Runtime) ModuleTemplate(ctx context.Context, tag model.ConfigTag, name string) (any, error) {
	_ = ctx
	return b.cmd.SDK().ModuleTemplate(tag, name)
}

// Endpoint reports the local command endpoint exposed by this runtime, if any.
func (b *Runtime) Endpoint() (operator.CommandEndpoint, bool) {
	return b.endpoint, b.endpointOk
}

// Wait blocks until the local runtime exits or ctx is canceled, returning any exit error.
func (b *Runtime) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case err := <-b.errCh:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, model.ErrManagerClosed) {
			return fmt.Errorf("local backend runtime exited: %w", err)
		}
		return err
	}
}
