package command

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

func buildAPIv1HTTPClient(ctx context.Context) (*http.Client, string, map[string]string, func() error) {
	cfg := ConfigFromContext(ctx)
	args, _ := ctx.Value(Args).(map[string]string)

	scheme := "http"
	var tlsCfg *tls.Config
	switch cfg.TlsType {
	case nxcmd.TlsTypeEnable:
		scheme = "https"
	case nxcmd.TlsTypeInsecure:
		scheme = "https"
		tlsCfg = &tls.Config{InsecureSkipVerify: true}
	}

	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
	}
	if cfg.Dr != nil {
		dr := cfg.Dr
		tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dr.DialContext(dctx, network, addr)
		}
	} else {
		netType := cfg.Network
		if netType == "" {
			netType = "tcp"
		}
		tr.DialContext = func(dctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, netType, addr)
		}
	}

	headers := map[string]string{
		CmdHClientName:    "nexxara-cli",
		CmdHClientVersion: CmdVersion,
	}
	if args != nil && args[ArgBearerToken] != "" {
		headers["Authorization"] = "Bearer " + args[ArgBearerToken]
	}

	baseURL := fmt.Sprintf("%s://%s", scheme, cfg.Address)
	client := &http.Client{Transport: tr}
	return client, baseURL, headers, func() error {
		tr.CloseIdleConnections()
		return nil
	}
}

// CallAPIv1JSON performs a JSON request against /api/v1/* over HTTP/TLS.
func CallAPIv1JSON(ctx context.Context, method, apiPath string, reqBody any, respOut any) error {
	client, baseURL, headers, cleanup := buildAPIv1HTTPClient(ctx)
	defer func() { _ = cleanup() }()

	var bodyReader io.Reader
	if reqBody != nil {
		bs, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(bs)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+apiPath, bodyReader)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg := ConfigFromContext(ctx); cfg.Auth != nil && cfg.Auth.UserName != "" && req.Header.Get("Authorization") == "" {
		req.SetBasicAuth(cfg.Auth.UserName, cfg.Auth.Password)
	}

	resp, err := client.Do(req) //nolint:bodyclose // closed on non-200 error path or asynchronously by SSE reader goroutine
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr model.APIError
		if json.Unmarshal(respBytes, &apiErr) == nil && (apiErr.Message != "" || apiErr.Code != "") {
			return &apiErr
		}
		return fmt.Errorf("api %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if respOut != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, respOut); err != nil {
			return fmt.Errorf("decode api %s response: %w", apiPath, err)
		}
	}
	return nil
}

// CallAPIv1RawBody sends raw bytes (e.g. YAML/JSON/TOML config payloads) to /api/v1/*.
func CallAPIv1RawBody(ctx context.Context, method, apiPath string, rawBody []byte, respOut any) error {
	client, baseURL, headers, cleanup := buildAPIv1HTTPClient(ctx)
	defer func() { _ = cleanup() }()

	req, err := http.NewRequestWithContext(ctx, method, baseURL+apiPath, bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if cfg := ConfigFromContext(ctx); cfg.Auth != nil && cfg.Auth.UserName != "" && req.Header.Get("Authorization") == "" {
		req.SetBasicAuth(cfg.Auth.UserName, cfg.Auth.Password)
	}

	resp, err := client.Do(req) //nolint:bodyclose // closed on non-200 error path or asynchronously by SSE reader goroutine
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr model.APIError
		if json.Unmarshal(respBytes, &apiErr) == nil && (apiErr.Message != "" || apiErr.Code != "") {
			return &apiErr
		}
		return fmt.Errorf("api %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if respOut != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, respOut); err != nil {
			return fmt.Errorf("decode api %s response: %w", apiPath, err)
		}
	}
	return nil
}

// CallAPIv1Stream opens a streaming HTTP response body against /api/v1/* (e.g. live instance logs).
func CallAPIv1Stream(ctx context.Context, method, apiPath string) (io.ReadCloser, error) {
	client, baseURL, headers, cleanup := buildAPIv1HTTPClient(ctx)
	req, err := http.NewRequestWithContext(ctx, method, baseURL+apiPath, nil)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cfg := ConfigFromContext(ctx); cfg.Auth != nil && cfg.Auth.UserName != "" && req.Header.Get("Authorization") == "" {
		req.SetBasicAuth(cfg.Auth.UserName, cfg.Auth.Password)
	}

	resp, err := client.Do(req) //nolint:bodyclose // closed on non-200 error path or asynchronously by SSE reader goroutine
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bs, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = cleanup()
		var apiErr model.APIError
		if json.Unmarshal(bs, &apiErr) == nil && (apiErr.Message != "" || apiErr.Code != "") {
			return nil, &apiErr
		}
		return nil, fmt.Errorf("stream %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(bs)))
	}
	return &streamReadCloser{ReadCloser: resp.Body, cleanup: cleanup}, nil
}

type streamReadCloser struct {
	io.ReadCloser
	cleanup func() error
}

func (s *streamReadCloser) Close() error {
	err := s.ReadCloser.Close()
	if s.cleanup != nil {
		_ = s.cleanup()
	}
	return err
}

// SubscribeAPIv1Events opens an SSE subscription to /api/v1/events and streams decoded events until ctx is canceled.
func SubscribeAPIv1Events(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	client, baseURL, headers, cleanup := buildAPIv1HTTPClient(ctx)

	apiPath := "/api/v1/events"
	if len(topics) > 0 {
		q := url.Values{}
		parts := make([]string, 0, len(topics))
		for _, t := range topics {
			parts = append(parts, string(t))
		}
		q.Set("topics", strings.Join(parts, ","))
		apiPath += "?" + q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+apiPath, nil)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "text/event-stream")
	if cfg := ConfigFromContext(ctx); cfg.Auth != nil && cfg.Auth.UserName != "" && req.Header.Get("Authorization") == "" {
		req.SetBasicAuth(cfg.Auth.UserName, cfg.Auth.Password)
	}

	resp, err := client.Do(req) //nolint:bodyclose // closed on non-200 error path or asynchronously by SSE reader goroutine
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		bs, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = cleanup()
		var apiErr model.APIError
		if json.Unmarshal(bs, &apiErr) == nil && (apiErr.Message != "" || apiErr.Code != "") {
			return nil, &apiErr
		}
		return nil, fmt.Errorf("subscribe %s failed (%d): %s", apiPath, resp.StatusCode, strings.TrimSpace(string(bs)))
	}

	ch := make(chan model.Event, 64)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		defer func() { _ = cleanup() }()

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

		var (
			evID   uint64
			evType string
			data   bytes.Buffer
		)
		flush := func() {
			if data.Len() == 0 {
				return
			}
			var ev model.Event
			if err := json.Unmarshal(data.Bytes(), &ev); err == nil {
				if ev.ID == 0 {
					ev.ID = evID
				}
				if ev.Type == "" {
					ev.Type = model.EventType(evType)
				}
				select {
				case ch <- ev:
				case <-ctx.Done():
				}
			}
			evID = 0
			evType = ""
			data.Reset()
		}

		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				flush()
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "id:") {
				evID, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "id:")), 10, 64)
			} else if strings.HasPrefix(line, "event:") {
				evType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				if data.Len() > 0 {
					data.WriteByte('\n')
				}
				data.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		flush()
	}()

	return ch, nil
}
