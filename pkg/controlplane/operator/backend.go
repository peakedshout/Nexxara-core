package operator

import (
	"context"
	"io"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// ManagerAPI defines manager-level control operations.
type ManagerAPI interface {
	ManagerView(ctx context.Context) (*model.ManagerView, error)
	ManagerConfig(ctx context.Context) (*model.ManagerConfig, error)
	ManagerReload(ctx context.Context) error
	ManagerReloadView(ctx context.Context) (*model.ReloadResult, error)
	ManagerClose(ctx context.Context) error
	SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error)
}

// LinkAPI defines link/instance-level lifecycle and inspection operations.
type LinkAPI interface {
	LinkView(ctx context.Context) ([]*model.ViewManagerLinkUnit, error)
	LinkStart(ctx context.Context, path string) error
	LinkStop(ctx context.Context, path string) error
	LinkRestart(ctx context.Context, path string) error
	LinkReload(ctx context.Context, path string) error
	LinkLog(ctx context.Context, path string) (io.ReadCloser, error)
	LinkSessionList(ctx context.Context, path string) (map[uint64]string, error)
	LinkSessionView(ctx context.Context, path string, id uint64) (*model.SessionView, error)
}

// EditAPI defines configuration editing and validation operations.
type EditAPI interface {
	EditViewFull(ctx context.Context) (*editor.EditView, error)
	EditCheckout(ctx context.Context, path string, full bool) (any, error)
	EditReload(ctx context.Context, tag model.ConfigTag) error
	EditValidate(ctx context.Context, path string, tag model.ConfigTag) (*model.ValidateResult, error)
	EditValidateBytes(ctx context.Context, path string, bs []byte) (*model.ValidateResult, error)
	EditUnused(ctx context.Context) (*model.UnusedConfigsView, error)
	EditSave(ctx context.Context, path string, bs []byte) error
	EditDelete(ctx context.Context, path string) error
}

// ModuleAPI defines module catalog query operations.
type ModuleAPI interface {
	ModuleList(ctx context.Context, tags []model.ConfigTag) ([][]string, error)
	ModuleTemplate(ctx context.Context, tag model.ConfigTag, name string) (any, error)
}

// Backend defines the unified operator control interface shared across local and remote frontends.
type Backend interface {
	ManagerAPI
	LinkAPI
	EditAPI
	ModuleAPI

	Close() error
}

// CommandEndpoint describes the listener exposed by the command transport for remote clients.
type CommandEndpoint struct {
	Network string
	Address string
}

// Runtime represents an active local operator runtime.
type Runtime interface {
	Backend

	Endpoint() (CommandEndpoint, bool)
	Wait(ctx context.Context) error
}
