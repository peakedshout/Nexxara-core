package command

import (
	"context"

	"github.com/peakedshout/Nexxara-core/pkg/misc/dcopy"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

// ContextKey is a typed context key for command package context values.
type ContextKey string

const Args ContextKey = "args"

const (
	ArgNetwork      = "network"
	ArgAddress      = "address"
	ArgUsername     = "username"
	ArgPassword     = "password"
	ArgBearerToken  = "bearertoken"
	ArgCertFile     = "certfile"
	ArgKeyFile      = "keyfile"
	ArgTlsType      = "tlstype"
	ArgDummyNetWork = "dummynetwork"

	_prefix  = model.Project
	_network = "tcp"
	_address = model.DefaultAPIListenAddr
)

var _xCmdConfig = &nxcmd.Config{
	Type:    nxcmd.TypeMuxWait,
	Prefix:  _prefix,
	Network: _network,
	Address: _address,
}

// ConfigFromContext constructs a command Config from defaults and context values.
func ConfigFromContext(ctx context.Context) *nxcmd.Config {
	cfg := dcopy.CopyT(_xCmdConfig)
	if m, ok := ctx.Value(Args).(map[string]string); ok {
		if str := m[ArgNetwork]; str != "" {
			cfg.Network = str
		}
		if str := m[ArgAddress]; str != "" {
			cfg.Address = str
		}
		if str := m[ArgUsername]; str != "" {
			cfg.Auth = &nxcmd.Auth{
				UserName: str,
				Password: m[ArgPassword],
			}
		}
		cfg.TlsType = nxcmd.TlsType(m[ArgTlsType])
		cfg.CertFile = m[ArgCertFile]
		cfg.KeyFile = m[ArgKeyFile]
		if str := m[ArgDummyNetWork]; str == "xdummy" {
			ln, dr := nxcmd.NewDummyListenDialer(ctx)
			cfg.Dr = dr
			cfg.Ln = ln
		}
	}
	return cfg
}

// cloneConfig shallow-copies Config while preserving runtime handles such as listeners and dialers.
func cloneConfig(cfg *nxcmd.Config) *nxcmd.Config {
	if cfg == nil {
		return nil
	}
	copyCfg := *cfg
	return &copyCfg
}
