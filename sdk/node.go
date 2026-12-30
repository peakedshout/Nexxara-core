// Package sdk provides the stable public embedding facade for external Go applications
// and cross-language host bridges that embed Nexxara-core in-process.
//
// Callers selectively enable capabilities at compile time by blank-importing any combination of:
//   - github.com/peakedshout/Nexxara-core/pkg/ext/xray
//   - github.com/peakedshout/Nexxara-core/pkg/ext/nxrpc
//   - github.com/peakedshout/Nexxara-core/pkg/ext/cluster
//   - github.com/peakedshout/Nexxara-core/pkg/ext/admission
//   - github.com/peakedshout/Nexxara-core/pkg/ext/graph
package sdk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	csdk "github.com/peakedshout/Nexxara-core/pkg/controlplane/sdk"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

const (
	// APIVersion matches the /api/v1 contract version exposed by the embedded management host.
	APIVersion = command.APIVersion
	// MinAPIVersion is the minimum compatible /api/v1 client version.
	MinAPIVersion = command.MinAPIVersion
)

var initCryptoOnce sync.Once

// NodeOptions configures an embedded Nexxara node instance.
type NodeOptions struct {
	// ConfigPath loads ManagerConfig from a .yaml/.json/.toml file on disk.
	// Mutually optional with Config; if both are set, Config takes precedence.
	ConfigPath string `json:"configPath,omitempty"`
	// Config provides an in-memory ManagerConfig directly.
	Config *model.ManagerConfig `json:"config,omitempty"`
	// ListenAddr binds the node's HTTP/HTTPS management server (e.g. "127.0.0.1:5202" or "127.0.0.1:0").
	// Leave empty when embedding strictly via Node.Handler() inside an external HTTP server.
	ListenAddr string `json:"listenAddr,omitempty"`
	// ForceBuiltin forces linkMode=0 (in-process instances, no subprocess spawning).
	// Recommended for sandboxed, mobile, or single-binary embedded hosts.
	ForceBuiltin bool `json:"forceBuiltin,omitempty"`
	// EnableTLS serves HTTPS on ListenAddr using CertFile/KeyFile.
	EnableTLS bool   `json:"enableTls,omitempty"`
	CertFile  string `json:"certFile,omitempty"`
	KeyFile   string `json:"keyFile,omitempty"`
}

// NodeInfo describes the running embedded node's version, API contract, and compiled extensions.
type NodeInfo struct {
	Core          string                 `json:"core"`
	Version       string                 `json:"version"`
	APIVersion    string                 `json:"apiVersion"`
	MinAPIVersion string                 `json:"minApiVersion"`
	Addr          string                 `json:"addr,omitempty"`
	PeerID        string                 `json:"peerId,omitempty"`
	Features      []string               `json:"features"`
	Extensions    []kernel.ExtensionMeta `json:"extensions,omitempty"`
}

// Node manages the lifecycle of one embedded Nexxara Layer 1+2 + extensions runtime.
type Node struct {
	opts NodeOptions

	mu      sync.RWMutex
	started bool
	cmd     *command.Cmd
	cancel  context.CancelFunc
	doneCh  chan error
}

// NewNode constructs an embedded Nexxara node ready to Start.
func NewNode(opts NodeOptions) (*Node, error) {
	if opts.Config == nil && opts.ConfigPath == "" {
		return nil, errors.New("sdk: either Config or ConfigPath is required")
	}
	return &Node{opts: opts}, nil
}

// Start boots the embedded Manager, extension hooks, and (when ListenAddr != "") the HTTP API server.
func (n *Node) Start(ctx context.Context) error {
	initCryptoOnce.Do(pcrypto.RegisterAll)

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.started {
		return errors.New("sdk: node already started")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		mc  *model.ManagerConfig
		err error
	)
	if n.opts.Config != nil {
		cp := *n.opts.Config
		mc = &cp
	} else {
		mc, err = csdk.LoadManagerConfig(ctx, n.opts.ConfigPath)
		if err != nil {
			return fmt.Errorf("sdk: load manager config: %w", err)
		}
	}
	if n.opts.ForceBuiltin {
		mc.LinkMode = 0
	}

	runCtx, cancel := context.WithCancel(ctx)
	tlsType := nxcmd.TlsTypeDisable
	if n.opts.ListenAddr != "" {
		if n.opts.EnableTLS || n.opts.CertFile != "" {
			tlsType = nxcmd.TlsTypeEnable
		} else if mc != nil && mc.API != nil && (mc.API.TLS || mc.API.CertFile != "") {
			tlsType = nxcmd.TlsTypeDefault
		}
	}
	cmdCfg := &nxcmd.Config{
		Network:  "tcp",
		Address:  n.opts.ListenAddr,
		TlsType:  tlsType,
		CertFile: n.opts.CertFile,
		KeyFile:  n.opts.KeyFile,
	}
	cmd, err := command.InitWithManagerConfig(runCtx, mc, cmdCfg)
	if err != nil {
		cancel()
		return err
	}

	if n.opts.ListenAddr != "" {
		if err := cmd.AsyncServe(); err != nil {
			_ = cmd.Close()
			cancel()
			return err
		}
	} else {
		if err := cmd.StartEmbeddedHooks(); err != nil {
			_ = cmd.Close()
			cancel()
			return err
		}
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.SDKServe()
	}()

	n.cmd = cmd
	n.cancel = cancel
	n.doneCh = doneCh
	n.started = true
	return nil
}

// Stop gracefully shuts down the embedded node, all managed instances, and extension hooks.
func (n *Node) Stop() error {
	n.mu.Lock()
	if !n.started {
		n.mu.Unlock()
		return nil
	}
	cmd := n.cmd
	cancel := n.cancel
	doneCh := n.doneCh
	n.started = false
	n.cmd = nil
	n.cancel = nil
	n.doneCh = nil
	n.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if cmd != nil {
		err = cmd.Close()
	}
	if doneCh != nil {
		if stopErr := <-doneCh; stopErr != nil && !errors.Is(stopErr, context.Canceled) && err == nil {
			err = stopErr
		}
	}
	return err
}

// Addr returns the bound HTTP management address (e.g. "127.0.0.1:41235"), or "" in handler-only mode.
func (n *Node) Addr() string {
	n.mu.RLock()
	cmd := n.cmd
	listen := n.opts.ListenAddr
	n.mu.RUnlock()
	if cmd == nil || listen == "" {
		return ""
	}
	return cmd.ListenAddr()
}

// Handler returns an http.Handler serving /api/v1/* and /metrics for direct mounting in an external HTTP server.
func (n *Node) Handler() http.Handler {
	n.mu.RLock()
	cmd := n.cmd
	n.mu.RUnlock()
	if cmd == nil {
		return http.NotFoundHandler()
	}
	return cmd.Handler()
}

// Info returns version, API negotiation metadata, active address, and compiled extensions.
func (n *Node) Info() NodeInfo {
	n.mu.RLock()
	cmd := n.cmd
	addr := ""
	if cmd != nil && n.opts.ListenAddr != "" {
		addr = cmd.ListenAddr()
	}
	n.mu.RUnlock()

	peerID := ""
	if cmd != nil {
		peerID = cmd.LocalPeerID()
	}
	return NodeInfo{
		Core:          command.CmdProject,
		Version:       command.CmdVersion,
		APIVersion:    APIVersion,
		MinAPIVersion: MinAPIVersion,
		Addr:          addr,
		PeerID:        peerID,
		Features:      kernel.DefaultRegistry().Features(),
		Extensions:    kernel.DefaultRegistry().Extensions(),
	}
}

// Status returns the live ManagerView of the embedded node.
func (n *Node) Status() (*model.ManagerView, error) {
	n.mu.RLock()
	cmd := n.cmd
	n.mu.RUnlock()
	if cmd == nil || cmd.SDK() == nil {
		return nil, errors.New("sdk: node is not running")
	}
	return cmd.SDK().ManageView()
}

// Reload triggers a pre-validated hot reload of workspace service configurations.
func (n *Node) Reload() error {
	n.mu.RLock()
	cmd := n.cmd
	n.mu.RUnlock()
	if cmd == nil || cmd.SDK() == nil {
		return errors.New("sdk: node is not running")
	}
	return cmd.SDK().Reload()
}

// NotifyNetworkChange notifies all active tunnel backends of an OS interface or network
// transition (e.g. Wi-Fi <-> cellular roaming), resetting P2P anti-flapping backoff so direct
// connectivity re-establishes immediately. Returns the number of notified transport hooks.
func (n *Node) NotifyNetworkChange() int {
	return kernel.DefaultRegistry().NotifyNetworkChange()
}

// ValidateConfigBytes performs offline dry-run validation of a single config payload.
func ValidateConfigBytes(ctx context.Context, workDir, path string, content []byte) *model.ValidateResult {
	ed := editor.Init(workDir)
	return ed.ValidateBytes(ctx, path, content)
}
