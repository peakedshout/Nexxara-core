package sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
)

// StartResponseJSON is returned by StartNodeJSON for handle-based JSON lifecycle hosts.
type StartResponseJSON struct {
	HandleID string   `json:"handleId"`
	Info     NodeInfo `json:"info"`
}

var (
	bridgeMu    sync.RWMutex
	bridgeNodes = map[string]*Node{}
)

// StartNodeJSON parses NodeOptions JSON, starts an embedded Nexxara node in-process
// (defaulting to ForceBuiltin=true and ListenAddr="127.0.0.1:0" when omitted), and returns
// StartResponseJSON containing an opaque handleId and the bound local API endpoint.
//
// This pure string/JSON handle bridge is intentionally language- and runtime-agnostic:
// external wrappers (e.g. cgo C-shared libraries, gomobile bindings, desktop/mobile shells,
// or IPC launchers) only need to bind these few lifecycle calls and perform all management
// operations over standard HTTP/SSE /api/v1/*.
func StartNodeJSON(optsJSON string) (string, error) {
	var opts NodeOptions
	if err := json.Unmarshal([]byte(optsJSON), &opts); err != nil {
		return "", fmt.Errorf("sdk: parse options json: %w", err)
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	opts.ForceBuiltin = true

	node, err := NewNode(opts)
	if err != nil {
		return "", err
	}
	if err := node.Start(context.Background()); err != nil {
		return "", err
	}

	handleID := idgen.NewV4()
	bridgeMu.Lock()
	bridgeNodes[handleID] = node
	bridgeMu.Unlock()

	bs, err := json.Marshal(&StartResponseJSON{
		HandleID: handleID,
		Info:     node.Info(),
	})
	if err != nil {
		_ = StopNode(handleID)
		return "", err
	}
	return string(bs), nil
}

// StopNode stops and releases the embedded node identified by handleID.
func StopNode(handleID string) error {
	bridgeMu.Lock()
	node, ok := bridgeNodes[handleID]
	if ok {
		delete(bridgeNodes, handleID)
	}
	bridgeMu.Unlock()
	if !ok || node == nil {
		return fmt.Errorf("sdk: unknown node handle %q", handleID)
	}
	return node.Stop()
}

// StopAllNodes cleanly shuts down all handle-managed embedded nodes.
func StopAllNodes() error {
	bridgeMu.Lock()
	all := make([]*Node, 0, len(bridgeNodes))
	for k, n := range bridgeNodes {
		all = append(all, n)
		delete(bridgeNodes, k)
	}
	bridgeMu.Unlock()
	var firstErr error
	for _, n := range all {
		if err := n.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// NodeInfoJSON returns the JSON-encoded NodeInfo (apiVersion, extensions, addr) for handleID.
func NodeInfoJSON(handleID string) (string, error) {
	bridgeMu.RLock()
	node := bridgeNodes[handleID]
	bridgeMu.RUnlock()
	if node == nil {
		return "", fmt.Errorf("sdk: unknown node handle %q", handleID)
	}
	bs, err := json.Marshal(node.Info())
	return string(bs), err
}

// NodeStatusJSON returns the JSON-encoded ManagerView for handleID.
func NodeStatusJSON(handleID string) (string, error) {
	bridgeMu.RLock()
	node := bridgeNodes[handleID]
	bridgeMu.RUnlock()
	if node == nil {
		return "", fmt.Errorf("sdk: unknown node handle %q", handleID)
	}
	st, err := node.Status()
	if err != nil {
		return "", err
	}
	bs, err := json.Marshal(st)
	return string(bs), err
}

// ValidateConfigJSON performs offline validation of a YAML/JSON/TOML config string and returns ValidateResult JSON.
func ValidateConfigJSON(workDir, path, content string) (string, error) {
	res := ValidateConfigBytes(context.Background(), workDir, path, []byte(content))
	bs, err := json.Marshal(res)
	return string(bs), err
}

// NotifyNetworkChangeJSON signals an OS network transition (e.g. Wi-Fi <-> 4G/5G roaming)
// for handleID (or process-wide when handleID is empty), resetting P2P backoff immediately.
func NotifyNetworkChangeJSON(handleID string) (string, error) {
	var count int
	if handleID != "" {
		bridgeMu.RLock()
		node := bridgeNodes[handleID]
		bridgeMu.RUnlock()
		if node == nil {
			return "", fmt.Errorf("sdk: unknown node handle %q", handleID)
		}
		count = node.NotifyNetworkChange()
	} else {
		count = (&Node{}).NotifyNetworkChange()
	}
	bs, err := json.Marshal(map[string]any{"ok": true, "notified": count})
	return string(bs), err
}
