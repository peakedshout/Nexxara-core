package command

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/sdk"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// Cmd wraps the management HTTP/API transport and local SDK runtime.
type Cmd struct {
	*nxcmd.XCmd
	ctx         context.Context
	_sdk        *sdk.SDK
	fp          string
	network     string
	address     string
	basicAuth   *nxcmd.Auth
	authMgr     *apiAuthManager
	trustStore  *identity.TrustStore
	unsubCRL    func()
	hostCtxOnce sync.Once
	hostCtx     kernel.HostContext
	hooksOn     atomic.Bool
	closeOnce   sync.Once
	closeErr    error
	closed      atomic.Bool
}

// Init initializes a command runtime using configuration attached to ctx.
func Init(ctx context.Context, fp string) (*Cmd, error) {
	cfg := ConfigFromContext(ctx)
	explicitAddr, explicitTLS := explicitConfigOverridesFromContext(ctx)
	return initWithConfig(ctx, fp, cfg, explicitAddr, explicitTLS)
}

// InitWithConfig initializes a command runtime with an explicit Config.
func InitWithConfig(ctx context.Context, fp string, cfg *nxcmd.Config) (*Cmd, error) {
	var explicitAddr, explicitTLS bool
	if cfg == nil {
		cfg = ConfigFromContext(ctx)
		explicitAddr, explicitTLS = explicitConfigOverridesFromContext(ctx)
	} else {
		cfg = cloneConfig(cfg)
		explicitAddr, explicitTLS = explicitConfigOverrides(cfg)
	}
	return initWithConfig(ctx, fp, cfg, explicitAddr, explicitTLS)
}

func initWithConfig(ctx context.Context, fp string, cfg *nxcmd.Config, explicitAddr, explicitTLS bool) (*Cmd, error) {
	cfg.OnlyClient = fp == ""
	var localSDK *sdk.SDK
	var err error
	if !cfg.OnlyClient {
		localSDK, err = sdk.Init(ctx, fp)
		if err != nil {
			return nil, err
		}
		applyAPIConfigDefaults(cfg, localSDK.Config(), explicitAddr, explicitTLS)
	}
	newXCmd, err := nxcmd.NewXCmd(ctx, cfg)
	if err != nil {
		if localSDK != nil {
			_ = localSDK.Close()
		}
		return nil, err
	}
	cmd := &Cmd{
		XCmd:      newXCmd,
		ctx:       ctx,
		_sdk:      localSDK,
		network:   cfg.Network,
		address:   cfg.Address,
		basicAuth: cfg.Auth,
	}
	if !cfg.OnlyClient {
		cmd.fp = fp
		var apiCfg *model.APIConfig
		if cmd._sdk.Config() != nil {
			apiCfg = cmd._sdk.Config().API
		}
		cmd.authMgr = newAPIAuthManager(apiCfg)
		if ts, unsub, tErr := initHostTrustStore(cmd._sdk.Config()); tErr != nil {
			_ = newXCmd.Close()
			_ = localSDK.Close()
			return nil, tErr
		} else {
			cmd.trustStore = ts
			cmd.unsubCRL = unsub
		}
		cmd.setHandler()
	}
	return cmd, nil
}

// InitWithManagerConfig initializes a command runtime from an in-memory ManagerConfig
// (ideal for embedded Go, Web, Desktop, and Mobile SDK hosts).
func InitWithManagerConfig(ctx context.Context, mc *model.ManagerConfig, cfg *nxcmd.Config) (*Cmd, error) {
	var explicitAddr, explicitTLS bool
	if cfg == nil {
		cfg = ConfigFromContext(ctx)
		explicitAddr, explicitTLS = explicitConfigOverridesFromContext(ctx)
	} else {
		cfg = cloneConfig(cfg)
		explicitAddr, explicitTLS = explicitConfigOverrides(cfg)
	}
	cfg.OnlyClient = false
	localSDK, err := sdk.New(ctx, mc)
	if err != nil {
		return nil, err
	}
	applyAPIConfigDefaults(cfg, localSDK.Config(), explicitAddr, explicitTLS)
	newXCmd, err := nxcmd.NewXCmd(ctx, cfg)
	if err != nil {
		_ = localSDK.Close()
		return nil, err
	}
	cmd := &Cmd{
		XCmd:      newXCmd,
		ctx:       ctx,
		_sdk:      localSDK,
		network:   cfg.Network,
		address:   cfg.Address,
		basicAuth: cfg.Auth,
	}
	var apiCfg *model.APIConfig
	if cmd._sdk.Config() != nil {
		apiCfg = cmd._sdk.Config().API
	}
	cmd.authMgr = newAPIAuthManager(apiCfg)
	if ts, unsub, tErr := initHostTrustStore(cmd._sdk.Config()); tErr != nil {
		_ = newXCmd.Close()
		_ = localSDK.Close()
		return nil, tErr
	} else {
		cmd.trustStore = ts
		cmd.unsubCRL = unsub
	}
	cmd.setHandler()
	return cmd, nil
}

func initHostTrustStore(mc *model.ManagerConfig) (*identity.TrustStore, func(), error) {
	if mc == nil {
		return nil, nil, nil
	}
	eff := mc.EffectiveIdentity()
	if eff == nil {
		return nil, nil, nil
	}
	baseDir := strings.TrimSpace(mc.LocalDir)
	resolveOpt := func(p string) (string, error) {
		p = strings.TrimSpace(p)
		if p == "" || baseDir == "" {
			return p, nil
		}
		return model.ResolvePathInWorkspace(baseDir, p)
	}

	var (
		id  *identity.Identity
		err error
	)
	if eff.KeyPath != "" {
		kp, kerr := resolveOpt(eff.KeyPath)
		if kerr != nil {
			return nil, nil, kerr
		}
		id, err = identity.LoadOrCreate(kp)
	} else {
		id, err = identity.Generate()
	}
	if err != nil {
		return nil, nil, err
	}

	crlPath := ""
	if eff.CertPath != "" || eff.CACertPath != "" || eff.CRLPath != "" {
		certP, rerr := resolveOpt(eff.CertPath)
		if rerr != nil {
			return nil, nil, rerr
		}
		caP, rerr := resolveOpt(eff.CACertPath)
		if rerr != nil {
			return nil, nil, rerr
		}
		crlP, rerr := resolveOpt(eff.CRLPath)
		if rerr != nil {
			return nil, nil, rerr
		}
		crlPath = crlP
		loadCRLP := crlP
		if loadCRLP != "" {
			if _, statErr := os.Stat(loadCRLP); os.IsNotExist(statErr) {
				loadCRLP = ""
			}
		}
		if err := id.AttachClusterCertFiles(certP, caP, loadCRLP); err != nil {
			return nil, nil, err
		}
	}

	ts, err := identity.NewTrustStore(id, eff.ClusterToken, crlPath)
	if err != nil {
		return nil, nil, err
	}
	unsub := ts.OnCRLUpdate(func(_ *identity.SignedCRL, newlyRevoked []string) {
		for _, pid := range newlyRevoked {
			kernel.DefaultRegistry().KickPeer(pid, "revoked")
		}
	})
	return ts, unsub, nil
}

func explicitConfigOverridesFromContext(ctx context.Context) (explicitAddr, explicitTLS bool) {
	m, ok := ctx.Value(Args).(map[string]string)
	if !ok {
		return false, false
	}
	explicitAddr = strings.TrimSpace(m[ArgAddress]) != ""
	tt := nxcmd.TlsType(strings.TrimSpace(m[ArgTlsType]))
	explicitTLS = (tt != "" && tt != nxcmd.TlsTypeDefault) ||
		strings.TrimSpace(m[ArgCertFile]) != "" ||
		strings.TrimSpace(m[ArgKeyFile]) != ""
	return explicitAddr, explicitTLS
}

func explicitConfigOverrides(cfg *nxcmd.Config) (explicitAddr, explicitTLS bool) {
	if cfg == nil {
		return false, false
	}
	explicitAddr = strings.TrimSpace(cfg.Address) != ""
	explicitTLS = (cfg.TlsType != "" && cfg.TlsType != nxcmd.TlsTypeDefault) ||
		len(cfg.Cert) > 0 || len(cfg.Key) > 0 ||
		strings.TrimSpace(cfg.CertFile) != "" ||
		strings.TrimSpace(cfg.KeyFile) != ""
	return explicitAddr, explicitTLS
}

func applyAPIConfigDefaults(cfg *nxcmd.Config, mc *model.ManagerConfig, explicitAddr, explicitTLS bool) {
	if cfg == nil {
		return
	}
	var apiCfg *model.APIConfig
	var baseDir string
	if mc != nil {
		apiCfg = mc.API
		baseDir = strings.TrimSpace(mc.LocalDir)
	}
	if !explicitAddr && apiCfg != nil && strings.TrimSpace(apiCfg.ListenAddr) != "" {
		cfg.Address = strings.TrimSpace(apiCfg.ListenAddr)
	}
	if strings.TrimSpace(cfg.Address) == "" {
		cfg.Address = _address
	}
	if cfg.TlsType == nxcmd.TlsTypeDisable {
		return
	}
	if apiCfg != nil {
		resolvePath := func(p string) string {
			p = strings.TrimSpace(p)
			if p == "" || filepath.IsAbs(p) || baseDir == "" {
				return p
			}
			return filepath.Clean(filepath.Join(baseDir, p))
		}
		if len(cfg.Cert) == 0 && strings.TrimSpace(cfg.CertFile) == "" && strings.TrimSpace(apiCfg.CertFile) != "" {
			cfg.CertFile = resolvePath(apiCfg.CertFile)
		}
		if len(cfg.Key) == 0 && strings.TrimSpace(cfg.KeyFile) == "" && strings.TrimSpace(apiCfg.KeyFile) != "" {
			cfg.KeyFile = resolvePath(apiCfg.KeyFile)
		}
		if !explicitTLS && (apiCfg.TLS || strings.TrimSpace(apiCfg.CertFile) != "" || strings.TrimSpace(apiCfg.KeyFile) != "") {
			cfg.TlsType = nxcmd.TlsTypeEnable
		}
	}
}

// StartEmbeddedHooks starts all registered extension lifecycle hooks (cluster,
// admission, graph, etc.) without opening a local TCP HTTP listener.
// Used when the caller mounts Cmd.Handler() directly inside an external HTTP server.
func (c *Cmd) StartEmbeddedHooks() error {
	if c._sdk == nil {
		return nil
	}
	if c.hooksOn.CompareAndSwap(false, true) {
		hookCtx := c.ctx
		if hookCtx == nil {
			hookCtx = context.Background()
		}
		if err := kernel.DefaultRegistry().StartLifecycleHooks(hookCtx, c.hostContext()); err != nil {
			c.hooksOn.Store(false)
			return err
		}
	}
	return nil
}

// Handler returns the HTTP handler serving /api/v1/* and /metrics for direct embedding.
func (c *Cmd) Handler() http.Handler {
	if c.XCmd == nil {
		return nil
	}
	return c.XCmd.Handler()
}

// ListenAddr returns the actual bound address once AsyncServe has started (resolves :0 ports).
func (c *Cmd) ListenAddr() string {
	if c.XCmd != nil {
		return c.XCmd.ListenAddr()
	}
	return c.address
}

// AsyncServe starts the local HTTP management server (/api/v1/* and /metrics) and
// extension lifecycle hooks.
func (c *Cmd) AsyncServe() error {
	if err := c.checkNonLoopbackAuthPolicy(); err != nil {
		return err
	}
	if err := c.XCmd.AsyncServe(); err != nil {
		return err
	}
	if err := c.StartEmbeddedHooks(); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

// Close closes extension hooks, sdk, and xcmd resources safely once.
func (c *Cmd) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.hooksOn.CompareAndSwap(true, false) {
			kernel.DefaultRegistry().StopLifecycleHooks(c.hostContext())
		}
		if c.unsubCRL != nil {
			c.unsubCRL()
			c.unsubCRL = nil
		}
		if c._sdk != nil {
			_ = c._sdk.Close()
		}
		c.closeErr = c.XCmd.Close()
	})
	return c.closeErr
}

// SDKServe serves the bound sdk runtime.
func (c *Cmd) SDKServe() error {
	return c._sdk.Serve()
}

// SDK returns the local SDK bound to this command runtime.
func (c *Cmd) SDK() *sdk.SDK {
	return c._sdk
}

// Network returns the configured listener network type.
func (c *Cmd) Network() string {
	return c.network
}

// Address returns the configured listener address.
func (c *Cmd) Address() string {
	return c.address
}
