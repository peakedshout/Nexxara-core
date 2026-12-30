package sdk

import (
	"context"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"sort"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/control"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// LoadManagerConfig loads a ManagerConfig from the given file path.
func LoadManagerConfig(ctx context.Context, fp string) (*model.ManagerConfig, error) {
	var mc model.ManagerConfig
	err := model.LoadUrlData(ctx, fp, &mc)
	if err != nil {
		return nil, err
	}
	resolveManagerLocalDir(fp, &mc)
	return &mc, nil
}

// resolveManagerLocalDir resolves a relative localDir against the config file directory.
func resolveManagerLocalDir(fp string, mc *model.ManagerConfig) {
	if mc == nil || mc.LocalDir == "" || filepath.IsAbs(mc.LocalDir) {
		return
	}
	u, err := url.Parse(fp)
	if err != nil {
		return
	}
	if u.Scheme != "" && u.Scheme != "file" {
		return
	}
	configPath := fp
	if u.Scheme == "file" {
		configPath = u.Path
	}
	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return
	}
	mc.LocalDir = filepath.Clean(filepath.Join(filepath.Dir(configPath), mc.LocalDir))
}

// New constructs a local runtime SDK from an already-loaded ManagerConfig.
func New(ctx context.Context, mc *model.ManagerConfig) (*SDK, error) {
	if mc == nil {
		return nil, errors.New("manager config is nil")
	}
	m, err := control.NewManager(ctx, mc)
	if err != nil {
		return nil, err
	}
	return &SDK{m: m, mc: mc}, nil
}

// Init loads ManagerConfig from path and constructs a local runtime SDK.
func Init(ctx context.Context, fp string) (*SDK, error) {
	mc, err := LoadManagerConfig(ctx, fp)
	if err != nil {
		return nil, err
	}
	return New(ctx, mc)
}

type SDK struct {
	m  *control.Manager
	mc *model.ManagerConfig
}

func (s *SDK) Serve() error {
	return s.m.Serve()
}

func (s *SDK) Close() error {
	return s.m.Close()
}

func (s *SDK) Reload() error {
	return s.m.Reload()
}

func (s *SDK) ReloadView() *model.ReloadResult {
	return s.m.ReloadView()
}

func (s *SDK) Config() *model.ManagerConfig {
	return s.mc
}

func (s *SDK) ManageView() (*model.ManagerView, error) {
	return s.m.ManageView()
}

func (s *SDK) SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	return s.m.SubscribeEvents(ctx, topics)
}

func (s *SDK) PublishEvent(ev model.Event) {
	s.m.PublishEvent(ev)
}

func (s *SDK) LinkView() []*model.ViewManagerLinkUnit {
	return s.m.ViewLinkList()
}

func (s *SDK) LinkStart(p string) error {
	return s.m.CallLinkStart(p)
}

func (s *SDK) LinkStop(p string) error {
	return s.m.CallLinkStop(p)
}

func (s *SDK) LinkRestart(p string) error {
	return s.m.CallLinkRestart(p)
}

func (s *SDK) LinkReload(p string) error {
	return s.m.CallLinkReload(p)
}

func (s *SDK) Logs(q model.LogQuery) model.LogSnapshot {
	return s.m.QueryLogs(q)
}

func (s *SDK) SubscribeLogs(ctx context.Context, q model.LogQuery) ([]model.LogEntry, <-chan model.LogEntry, func()) {
	return s.m.SubscribeLogs(ctx, q)
}

func (s *SDK) LinkLog(p string) (io.ReadCloser, error) {
	return s.m.CallLinkLog(p)
}

func (s *SDK) LinkLogQuery(p string, q model.LogQuery) (*model.LogSnapshot, error) {
	return s.m.CallLinkLogQuery(p, q)
}

func (s *SDK) LinkLogSubscribe(ctx context.Context, p string, q model.LogQuery) ([]model.LogEntry, <-chan model.LogEntry, io.ReadCloser, func(), error) {
	return s.m.CallLinkLogSubscribe(ctx, p, q)
}

func (s *SDK) LinkSessionList(p string) (map[uint64]string, error) {
	return s.m.CallLinkSessionList(p)
}

func (s *SDK) LinkSessionView(p string, id uint64) (*model.SessionView, error) {
	return s.m.CallLinkSessionView(p, id)
}

func (s *SDK) CollectSubprocessSessions(ctx context.Context, instanceID string) []model.LocalSessionRecord {
	return s.m.CollectSubprocessSessions(ctx, instanceID)
}

func (s *SDK) EditViewFull() *editor.EditView {
	return s.m.Editor.ViewFull()
}

func (s *SDK) EditViewService() []editor.EditViewUnit[*model.ServiceConfig] {
	return s.m.Editor.ViewService()
}

func (s *SDK) EditReload() error {
	return s.m.Editor.Reload()
}

func (s *SDK) EditLoad(tag model.ConfigTag) error {
	return s.m.LoadTag(tag)
}

func (s *SDK) EditSave(p string, bs []byte) error {
	return s.m.Editor.SaveConfig(p, bs)
}

func (s *SDK) EditDelete(p string) error {
	return s.m.Editor.Delete(p)
}

func (s *SDK) EditRename(from, to string) error {
	return s.m.Editor.Rename(from, to)
}

func (s *SDK) EditCheckout(ctx context.Context, p string, full bool) (any, error) {
	return s.m.Editor.ViewCheckout(ctx, p, full)
}

func (s *SDK) EditReadRaw(p string) ([]byte, error) {
	return s.m.Editor.ReadRaw(p)
}

func (s *SDK) EditViewUrl(ctx context.Context, u string, tag model.ConfigTag) (any, error) {
	return s.m.Editor.ViewUrl(ctx, u, tag)
}

func (s *SDK) EditValidate(ctx context.Context, p string, tag model.ConfigTag) *model.ValidateResult {
	return s.m.Editor.Validate(ctx, p, tag)
}

func (s *SDK) EditValidateBytes(ctx context.Context, p string, bs []byte) *model.ValidateResult {
	return s.m.Editor.ValidateBytes(ctx, p, bs)
}

func (s *SDK) EditUnused(ctx context.Context) (*model.UnusedConfigsView, error) {
	return s.m.Editor.UnusedConfigs(ctx)
}

// Templates returns configuration templates aggregated from compiled extensions via kernel.Registry.
func (s *SDK) Templates() map[string]any {
	return kernel.DefaultRegistry().Templates()
}

func (s *SDK) templateBlocks(tag model.ConfigTag) map[string]any {
	all := kernel.DefaultRegistry().Templates()
	blocks, ok := all["blocks"].(map[string]any)
	if !ok {
		return nil
	}
	sub, _ := blocks[string(tag)].(map[string]any)
	return sub
}

func (s *SDK) ModuleList(tags []model.ConfigTag) [][]string {
	if len(tags) == 0 {
		return nil
	}
	sl := make([][]string, 0, len(tags))
	for _, tag := range tags {
		m := s.templateBlocks(tag)
		l := make([]string, 0, len(m))
		for k := range m {
			l = append(l, k)
		}
		sort.Strings(l)
		sl = append(sl, l)
	}
	return sl
}

func (s *SDK) ModuleTemplate(tag model.ConfigTag, name string) (any, error) {
	m := s.templateBlocks(tag)
	t, ok := m[name]
	if !ok {
		return nil, model.ErrModuleInvalid.Errorf(name)
	}
	return t, nil
}
