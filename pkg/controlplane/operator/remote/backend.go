package remote

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// Backend implements operator.Backend strictly over the unified /api/v1/* REST + SSE API.
type Backend struct{}

var _ operator.Backend = (*Backend)(nil)

// New creates a remote operator Backend.
func New() *Backend {
	return &Backend{}
}

func (b *Backend) wrapCtx(ctx context.Context) context.Context {
	return ctx
}

func (b *Backend) Close() error {
	return nil
}

func (b *Backend) ManagerView(ctx context.Context) (*model.ManagerView, error) {
	var resp model.ManagerView
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/node/status", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) ManagerConfig(ctx context.Context) (*model.ManagerConfig, error) {
	var resp model.ManagerConfig
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/node/config", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) ManagerReload(ctx context.Context) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/node/reload", nil, nil)
}

func (b *Backend) ManagerReloadView(ctx context.Context) (*model.ReloadResult, error) {
	var resp model.ReloadResult
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/node/reload", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) ManagerClose(ctx context.Context) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/node/stop", nil, nil)
}

func (b *Backend) SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	return command.SubscribeAPIv1Events(b.wrapCtx(ctx), topics)
}

func (b *Backend) LinkView(ctx context.Context) ([]*model.ViewManagerLinkUnit, error) {
	var resp []*model.ViewManagerLinkUnit
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/instances", nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (b *Backend) LinkStart(ctx context.Context, path string) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/instances/"+path+"/start", nil, nil)
}

func (b *Backend) LinkStop(ctx context.Context, path string) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/instances/"+path+"/stop", nil, nil)
}

func (b *Backend) LinkRestart(ctx context.Context, path string) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/instances/"+path+"/restart", nil, nil)
}

func (b *Backend) LinkReload(ctx context.Context, path string) error {
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/instances/"+path+"/reload", nil, nil)
}

func buildLogQueryString(q model.LogQuery, format string, follow bool) string {
	vals := url.Values{}
	if q.Tail > 0 {
		vals.Set("tail", strconv.Itoa(q.Tail))
	}
	if q.AfterSeq > 0 {
		vals.Set("afterSeq", strconv.FormatUint(q.AfterSeq, 10))
	}
	if q.Level != "" {
		vals.Set("level", q.Level)
	}
	if q.Component != "" {
		vals.Set("component", q.Component)
	}
	if q.Search != "" {
		vals.Set("q", q.Search)
	}
	if !q.Since.IsZero() {
		vals.Set("since", q.Since.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"))
	}
	if format != "" {
		vals.Set("format", format)
	}
	if follow {
		vals.Set("follow", "true")
	}
	return vals.Encode()
}

func (b *Backend) NodeLogs(ctx context.Context, q model.LogQuery) (*model.LogSnapshot, error) {
	apiPath := "/api/v1/logs"
	if qs := buildLogQueryString(q, "json", false); qs != "" {
		apiPath += "?" + qs
	}
	var resp model.LogSnapshot
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, apiPath, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) NodeLogsStream(ctx context.Context, q model.LogQuery, format string) (io.ReadCloser, error) {
	apiPath := "/api/v1/logs?" + buildLogQueryString(q, format, true)
	return command.CallAPIv1Stream(b.wrapCtx(ctx), http.MethodGet, apiPath)
}

func (b *Backend) InstanceLogs(ctx context.Context, path string, q model.LogQuery) (*model.LogSnapshot, error) {
	apiPath := "/api/v1/instances/" + path + "/logs"
	if qs := buildLogQueryString(q, "json", false); qs != "" {
		apiPath += "?" + qs
	}
	var resp model.LogSnapshot
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, apiPath, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) InstanceLogsStream(ctx context.Context, path string, q model.LogQuery, format string) (io.ReadCloser, error) {
	apiPath := "/api/v1/instances/" + path + "/logs?" + buildLogQueryString(q, format, true)
	return command.CallAPIv1Stream(b.wrapCtx(ctx), http.MethodGet, apiPath)
}

func (b *Backend) LinkLog(ctx context.Context, path string) (io.ReadCloser, error) {
	return command.CallAPIv1Stream(b.wrapCtx(ctx), http.MethodGet, "/api/v1/instances/"+path+"/logs?follow=true&format=text")
}

func (b *Backend) LinkSessionList(ctx context.Context, path string) (map[uint64]string, error) {
	_ = ctx
	_ = path
	return map[uint64]string{}, nil
}

func (b *Backend) LinkSessionView(ctx context.Context, path string, id uint64) (*model.SessionView, error) {
	_ = ctx
	_ = path
	_ = id
	return nil, nil
}

func (b *Backend) EditViewFull(ctx context.Context) (*editor.EditView, error) {
	var resp editor.EditView
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/configs", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) EditCheckout(ctx context.Context, path string, full bool) (any, error) {
	q := url.Values{}
	q.Set("path", path)
	q.Set("full", strconv.FormatBool(full))
	var resp map[string]any
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/configs/item?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (b *Backend) EditReload(ctx context.Context, tag model.ConfigTag) error {
	apiPath := "/api/v1/configs/reload"
	if tag != "" {
		apiPath += "?tag=" + url.QueryEscape(string(tag))
	}
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, apiPath, nil, nil)
}

func (b *Backend) EditValidate(ctx context.Context, path string, tag model.ConfigTag) (*model.ValidateResult, error) {
	var resp model.ValidateResult
	payload := map[string]any{
		"path": path,
		"tag":  tag,
	}
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/configs/validate", payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) EditValidateBytes(ctx context.Context, path string, bs []byte) (*model.ValidateResult, error) {
	var resp model.ValidateResult
	payload := map[string]any{
		"path":    path,
		"content": string(bs),
	}
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/configs/validate", payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) EditUnused(ctx context.Context) (*model.UnusedConfigsView, error) {
	var resp model.UnusedConfigsView
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/configs/unused", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (b *Backend) EditSave(ctx context.Context, path string, bs []byte) error {
	q := url.Values{}
	q.Set("path", path)
	return command.CallAPIv1RawBody(b.wrapCtx(ctx), http.MethodPut, "/api/v1/configs/item?"+q.Encode(), bs, nil)
}

func (b *Backend) EditDelete(ctx context.Context, path string) error {
	q := url.Values{}
	q.Set("path", path)
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodDelete, "/api/v1/configs/item?"+q.Encode(), nil, nil)
}

func (b *Backend) EditRename(ctx context.Context, from, to string, reload bool) error {
	payload := map[string]any{
		"from":   from,
		"to":     to,
		"reload": reload,
	}
	return command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodPost, "/api/v1/configs/rename", payload, nil)
}

func (b *Backend) ModuleList(ctx context.Context, tags []model.ConfigTag) ([][]string, error) {
	_ = ctx
	out := make([][]string, len(tags))
	return out, nil
}

func (b *Backend) ModuleTemplate(ctx context.Context, tag model.ConfigTag, name string) (any, error) {
	var resp map[string]any
	if err := command.CallAPIv1JSON(b.wrapCtx(ctx), http.MethodGet, "/api/v1/templates", nil, &resp); err != nil {
		return nil, err
	}
	_ = tag
	_ = name
	return resp, nil
}
