package nxcmd

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd/nxhttp"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxdummy"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxnet"
	"io"
	"net"
	"net/http"
	"net/url"
)

type Type = nxhttp.Type

const (
	TypeNone      = nxhttp.TypeNone
	TypeMuxReject = nxhttp.TypeMuxReject
	TypeMuxWait   = nxhttp.TypeMuxWait
)

type Client = nxhttp.Client
type Context = nxhttp.Context

type Auth struct {
	UserName string `json:"userName" yaml:"userName"`
	Password string `json:"password" yaml:"password"`
}

type TlsType string

const (
	TlsTypeDefault  TlsType = "default"
	TlsTypeEnable   TlsType = "enable"
	TlsTypeInsecure TlsType = "insecure"
	TlsTypeDisable  TlsType = "disable"
)

type Config struct {
	Type       Type    `json:"type" yaml:"type"`
	Auth       *Auth   `json:"auth" yaml:"auth"`
	Prefix     string  `json:"prefix" yaml:"prefix"`
	TlsType    TlsType `json:"tlsType" yaml:"tlsType"`
	Cert, Key  []byte  `json:"-" yaml:"-"`
	CertFile   string  `json:"certFile" yaml:"certFile"`
	KeyFile    string  `json:"keyFile" yaml:"keyFile"`
	Network    string  `json:"network" yaml:"network"`
	Address    string  `json:"address" yaml:"address"`
	OnlyClient bool    `json:"onlyClient" yaml:"onlyClient"`

	Ln net.Listener  `json:"-" yaml:"-"`
	Dr nxcore.Dialer `json:"-" yaml:"-"`
}

type XCmd struct {
	ctx  context.Context
	cl   context.CancelFunc
	s    *nxhttp.Server
	c    *nxhttp.Client
	n, a string
	ln   net.Listener
}

func NewDummyListenDialer(ctx context.Context) (net.Listener, nxcore.Dialer) {
	return nxdummy.NewDummyListenDialer(ctx)
}

func SetArgsQuery(ctx context.Context, values url.Values) context.Context {
	return nxhttp.SetArgsQuery(ctx, values)
}

func SetArgsHeader(ctx context.Context, header map[string][]string) context.Context {
	return nxhttp.SetArgsHeader(ctx, http.Header(header))
}

func NewXCmd(ctx context.Context, cfg *Config) (*XCmd, error) {
	var tcfg *tls.Config
	if cfg.TlsType != TlsTypeDisable {
		if cfg.Cert != nil {
			tc, err := pcrypto.MakeTlsConfig(cfg.Cert, cfg.Key)
			if err != nil {
				return nil, err
			}
			tcfg = tc
		} else if cfg.CertFile != "" {
			tc, err := pcrypto.MakeTlsConfigFromFile(cfg.CertFile, cfg.KeyFile)
			if err != nil {
				return nil, err
			}
			tcfg = tc
		}
	}
	switch cfg.TlsType {
	case TlsTypeEnable, TlsTypeInsecure:
		if !cfg.OnlyClient && tcfg == nil {
			return nil, errors.New("nil tls config")
		}
		if tcfg == nil {
			tcfg = new(tls.Config)
		}
		if cfg.TlsType == TlsTypeInsecure {
			tcfg.InsecureSkipVerify = true
		}
	case TlsTypeDisable:
		tcfg = nil
	default:

	}

	var serverTLS, clientTLS *tls.Config
	if tcfg != nil {
		serverTLS = tcfg.Clone()
		clientTLS = tcfg.Clone()
		clientTLS.InsecureSkipVerify = (cfg.TlsType == TlsTypeInsecure)
	}

	xctx, xcl := context.WithCancel(ctx)
	c := &nxhttp.Config{
		Ctx:    xctx,
		Type:   0,
		TlsCfg: serverTLS,
		Auth:   nil,
		Prefix: cfg.Prefix,
	}
	var dr nxcore.Dialer
	if cfg.Dr != nil {
		dr = cfg.Dr
	} else {
		dialer, err := nxnet.GetBaseStreamDialer(nxnet.GetStdBaseNetworkToStream(cfg.Network))
		if err != nil {
			xcl()
			return nil, err
		}
		dr = dialer
	}
	cc := &nxhttp.ClientConfig{
		Dr:     dr,
		TlsCfg: clientTLS,
		Prefix: cfg.Prefix,
		Host:   cfg.Address,
	}
	if cfg.Auth != nil {
		c.Auth = func(u, p string) bool {
			if u != cfg.Auth.UserName || p != cfg.Auth.Password {
				return false
			}
			return true
		}
		cc.Auth = &struct {
			AuthUserName string
			AuthPassword string
		}{AuthUserName: cfg.Auth.UserName, AuthPassword: cfg.Auth.Password}
	}
	x := &XCmd{
		ctx: xctx,
		cl:  xcl,
		c:   nxhttp.NewClient(cc),
		n:   cfg.Network,
		a:   cfg.Address,
		ln:  cfg.Ln,
	}
	if !cfg.OnlyClient {
		x.s = nxhttp.NewServer(c)
	}
	return x, nil
}

func (x *XCmd) Call(ctx context.Context, name string, data any) (io.ReadCloser, error) {
	return x.c.Call(ctx, name, data)
}

func (x *XCmd) CallBytes(ctx context.Context, name string, data any) ([]byte, error) {
	return x.c.CallBytes(ctx, name, data)
}

func (x *XCmd) CallAny(ctx context.Context, name string, data any, out any) error {
	return x.c.CallAny(ctx, name, data, out)
}

func (x *XCmd) Client() *nxhttp.Client {
	return x.c
}

func (x *XCmd) Serve() (err error) {
	if x.s == nil {
		return errors.New("only client mode")
	}
	ln := x.ln
	if ln == nil {
		ln, err = nxnet.GetStreamListener(x.n, x.a)
		if err != nil {
			return err
		}
	}
	return x.s.AutoServe(ln)
}

func (x *XCmd) AsyncServe() (err error) {
	if x.s == nil {
		return errors.New("only client mode")
	}
	ln := x.ln
	if ln == nil {
		ln, err = nxnet.GetStreamListener(x.n, x.a)
		if err != nil {
			return err
		}
		x.ln = ln
	}
	go func() {
		_ = x.s.AutoServe(ln)
	}()
	return nil
}

// Handler returns the HTTP handler serving all registered routes (/api/v1/*, /metrics).
func (x *XCmd) Handler() http.Handler {
	if x.s == nil {
		return nil
	}
	return x.s.Handler()
}

// ListenAddr returns the actual bound listener address (useful when listening on :0).
func (x *XCmd) ListenAddr() string {
	if x.ln != nil {
		return x.ln.Addr().String()
	}
	return x.a
}

// ServePlainListener serves the command HTTP handlers over an additional caller-provided
// net.Listener (such as an already-encrypted stream listener) without wrapping TLS again.
func (x *XCmd) ServePlainListener(ln net.Listener) error {
	if x.s == nil {
		return errors.New("only client mode")
	}
	if ln == nil {
		return errors.New("nil listener")
	}
	return x.s.Serve(ln)
}

// AsyncServePlainListener starts ServePlainListener in a background goroutine.
func (x *XCmd) AsyncServePlainListener(ln net.Listener) error {
	if x.s == nil {
		return errors.New("only client mode")
	}
	if ln == nil {
		return errors.New("nil listener")
	}
	go func() {
		_ = x.s.Serve(ln)
	}()
	return nil
}

func (x *XCmd) AsyncServeCallBack(fn func(err error)) (err error) {
	if x.s == nil {
		return errors.New("only client mode")
	}
	ln := x.ln
	if ln == nil {
		ln, err = nxnet.GetStreamListener(x.n, x.a)
		if err != nil {
			return err
		}
	}
	go func() {
		fn(x.s.AutoServe(ln))
	}()
	return nil
}

func (x *XCmd) Close() error {
	x.cl()
	x.c.Close()
	if x.s != nil {
		return x.s.Close()
	}
	return nil
}

func (x *XCmd) Set(name string, handlers ...nxhttp.Handler) {
	if x.s != nil {
		x.s.Set(name, handlers...)
	}
}

// HandleRaw registers a plain HTTP handler directly on the server mux (e.g. /metrics).
func (x *XCmd) HandleRaw(pattern string, fn http.HandlerFunc) {
	if x.s != nil {
		x.s.HandleRaw(pattern, fn)
	}
}

func (x *XCmd) Context() context.Context {
	return x.ctx
}
