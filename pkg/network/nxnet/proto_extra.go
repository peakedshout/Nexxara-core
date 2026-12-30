//go:build !no_nxrpc

package nxnet

import (
	"crypto/tls"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxfakehttp"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxquic"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxws"
)

func init() {
	RegisterQuicHooks(QuicHooks{
		Listen: func(network, addr string) (net.Listener, error) {
			return nxquic.Listen(network, addr)
		},
		Dialer: func() nxcore.Dialer {
			return nxquic.NewDialer(nil, nil)
		},
		ListenConfig: func() nxcore.ListenerConfig {
			return nxquic.NewQuicListenConfig(nil, nil)
		},
	})
	RegisterUpgrader(NetworkQuic, func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
		return nxquic.XUpgrader(cfg, isClient), nil
	})
	RegisterUpgrader(NetworkWs, func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
		return nxws.XUpgrader(cfg, isClient), nil
	})
	RegisterUpgrader(NetworkWss, func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
		if cfg == nil {
			return nil, nxcore.ErrNilTlsConfig.Errorf(NetworkWss)
		}
		return nxws.XUpgrader(cfg, isClient), nil
	})
	RegisterUpgrader(NetworkHttp, func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
		return nxfakehttp.XUpgrader(cfg, isClient), nil
	})
	RegisterUpgrader(NetworkHttps, func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
		if cfg == nil {
			return nil, nxcore.ErrNilTlsConfig.Errorf(NetworkHttps)
		}
		return nxfakehttp.XUpgrader(cfg, isClient), nil
	})
}
