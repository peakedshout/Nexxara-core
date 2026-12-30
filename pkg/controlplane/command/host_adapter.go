package command

import (
	"context"
	"maps"
	"net"
	"net/http"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

type cmdHostContext struct {
	c *Cmd
}

func (c *Cmd) hostContext() kernel.HostContext {
	c.hostCtxOnce.Do(func() {
		c.hostCtx = &cmdHostContext{c: c}
	})
	return c.hostCtx
}

// HostContext returns the kernel.HostContext bound to this Cmd runtime.
func (c *Cmd) HostContext() kernel.HostContext {
	return c.hostContext()
}

// LocalPeerID returns the active extension-provided PeerID for this host (if any).
func (c *Cmd) LocalPeerID() string {
	return kernel.DefaultRegistry().LocalPeerID(c.hostContext())
}

func (h *cmdHostContext) LocalDir() string {
	if h.c._sdk == nil || h.c._sdk.Config() == nil {
		return ""
	}
	return h.c._sdk.Config().LocalDir
}

func (h *cmdHostContext) ManagerConfig() *model.ManagerConfig {
	if h.c._sdk == nil {
		return nil
	}
	return h.c._sdk.Config()
}

func (h *cmdHostContext) TrustStore() *identity.TrustStore {
	return h.c.trustStore
}

func (h *cmdHostContext) ManageView() (*model.ManagerView, error) {
	if h.c._sdk == nil {
		return nil, model.ErrManagerClosed
	}
	return h.c._sdk.ManageView()
}

func (h *cmdHostContext) LinkView() []*model.ViewManagerLinkUnit {
	if h.c._sdk == nil {
		return nil
	}
	return h.c._sdk.LinkView()
}

func (h *cmdHostContext) PublishEvent(ev model.Event) {
	if h.c._sdk != nil {
		h.c._sdk.PublishEvent(ev)
	}
}

func (h *cmdHostContext) ServeAdminListener(ln net.Listener) error {
	if h.c.XCmd == nil || ln == nil {
		return nil
	}
	return h.c.XCmd.AsyncServePlainListener(ln)
}

func (h *cmdHostContext) EditViewService() []kernel.ServiceConfigEntry {
	if h.c._sdk == nil {
		return nil
	}
	raw := h.c._sdk.EditViewService()
	out := make([]kernel.ServiceConfigEntry, 0, len(raw))
	for _, u := range raw {
		out = append(out, kernel.ServiceConfigEntry{
			Path:   u.Path,
			Config: u.Config,
		})
	}
	return out
}

func (h *cmdHostContext) EditReadRaw(path string) ([]byte, error) {
	if h.c._sdk == nil {
		return nil, model.ErrManagerClosed
	}
	return h.c._sdk.EditReadRaw(path)
}

func (h *cmdHostContext) EditSave(path string, content []byte) error {
	if h.c._sdk == nil {
		return model.ErrManagerClosed
	}
	return h.c._sdk.EditSave(path, content)
}

func (h *cmdHostContext) Reload() error {
	if h.c._sdk == nil {
		return model.ErrManagerClosed
	}
	if err := h.c._sdk.Reload(); err != nil {
		return err
	}
	return h.c.ReloadExtensions()
}

func (h *cmdHostContext) ReloadInstance(path string) error {
	if h.c._sdk == nil {
		return model.ErrManagerClosed
	}
	return h.c._sdk.LinkReload(path)
}

// ReloadExtensions invokes OnReload on all registered extension lifecycle hooks (e.g. runtime/cluster.yaml).
func (c *Cmd) ReloadExtensions() error {
	if c == nil {
		return nil
	}
	return kernel.DefaultRegistry().ReloadLifecycleHooks(c.hostContext())
}

func (h *cmdHostContext) SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	if h.c._sdk == nil {
		return nil, model.ErrManagerClosed
	}
	return h.c._sdk.SubscribeEvents(ctx, topics)
}

func (h *cmdHostContext) AuthenticateRequest(r *http.Request) (kernel.AuthPrincipal, bool) {
	p, ok := h.c.authenticateRequest(r)
	if !ok || p == nil {
		return kernel.AuthPrincipal{}, false
	}
	cp := *p
	if len(p.Roles) > 0 {
		cp.Roles = append([]string(nil), p.Roles...)
	}
	if len(p.Groups) > 0 {
		cp.Groups = append([]string(nil), p.Groups...)
	}
	if len(p.Attrs) > 0 {
		cp.Attrs = maps.Clone(p.Attrs)
	}
	return cp, true
}

func (h *cmdHostContext) HandleLocalAPI(w http.ResponseWriter, r *http.Request) {
	h.c.handleAPIv1(w, r)
}

func (h *cmdHostContext) CollectSubprocessSessions(ctx context.Context, instanceID string) []model.LocalSessionRecord {
	if h.c._sdk == nil {
		return nil
	}
	return h.c._sdk.CollectSubprocessSessions(ctx, instanceID)
}
