package nxnet

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

const (
	NetworkTcp   = "tcp"
	NetworkUdp   = "udp"
	NetworkQuic  = "quic"
	NetworkTLS   = "tls"
	NetworkWs    = "ws"
	NetworkWss   = "wss"
	NetworkHttp  = "http"
	NetworkHttps = "https"
)

type UpgraderFactory func(cfg *tls.Config, isClient bool) (nxcore.Upgrader, error)

type QuicHooks struct {
	Listen       func(network, addr string) (net.Listener, error)
	Dialer       func() nxcore.Dialer
	ListenConfig func() nxcore.ListenerConfig
}

var (
	protoMu        sync.RWMutex
	extraUpgraders = map[string]UpgraderFactory{}
	registeredQuic *QuicHooks
)

// RegisterUpgrader registers an optional network protocol upgrader (e.g. quic, ws, wss, http, https).
func RegisterUpgrader(network string, fn UpgraderFactory) {
	protoMu.Lock()
	extraUpgraders[network] = fn
	protoMu.Unlock()
}

// RegisterQuicHooks installs the QUIC stream listener/dialer hooks when compiled without -tags no_nxrpc.
func RegisterQuicHooks(h QuicHooks) {
	protoMu.Lock()
	registeredQuic = &h
	protoMu.Unlock()
}

func getQuicHooks() (*QuicHooks, error) {
	protoMu.RLock()
	h := registeredQuic
	protoMu.RUnlock()
	if h == nil {
		return nil, nxcore.ErrNetworkIsInvalid.Errorf("quic is not compiled in (remove -tags no_nxrpc)")
	}
	return h, nil
}

type MCallbackFunc func(index int, network string) (cfg *tls.Config, isClient bool, err error)

func MakeNetworkUpgrader(callback MCallbackFunc, networkList ...string) (nxcore.Upgrader, error) {
	upgraderList := make([]nxcore.Upgrader, 0, len(networkList))
	for i, network := range networkList {
		cfg, isClient, err := callback(i, network)
		if err != nil {
			return nil, err
		}
		upgrader, err := makeNetworkUpgraderOnce(network, cfg, isClient)
		if err != nil {
			return nil, err
		}
		upgraderList = append(upgraderList, upgrader)
	}
	return nxcore.NewWarpUpgrader(upgraderList...), nil
}

func makeNetworkUpgraderOnce(network string, cfg *tls.Config, isClient bool) (nxcore.Upgrader, error) {
	switch network {
	case NetworkTcp:
		return TCPUpgrader(), nil
	case NetworkUdp:
		return UDPUpgrader(), nil
	case NetworkTLS:
		if cfg == nil {
			return nil, nxcore.ErrNilTlsConfig.Errorf(network)
		}
		return TLSUpgrader(cfg, isClient), nil
	default:
		protoMu.RLock()
		fn := extraUpgraders[network]
		protoMu.RUnlock()
		if fn != nil {
			return fn(cfg, isClient)
		}
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(network)
	}
}

const (
	BaseNetworkTcp  = NetworkTcp
	BaseNetworkUdp  = NetworkUdp
	BaseNetworkQuic = NetworkQuic
)

func IsStdBaseNetwork(network string) bool {
	switch network {
	case BaseNetworkTcp, BaseNetworkUdp:
		return true
	default:
		return false
	}
}

func IsStreamBaseNetwork(network string) bool {
	switch network {
	case BaseNetworkTcp, BaseNetworkQuic:
		return true
	default:
		return false
	}
}

func MakeBaseStreamListener(network string, addr string) (net.Listener, error) {
	switch network {
	case BaseNetworkTcp:
		var lc net.ListenConfig
		return lc.Listen(context.Background(), network, addr)
	case BaseNetworkQuic:
		h, err := getQuicHooks()
		if err != nil {
			return nil, err
		}
		return h.Listen(network, addr)
	default:
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(fmt.Sprintf("%s is not stream base network", network))
	}
}

func GetStdBaseNetwork(network string) string {
	switch network {
	case BaseNetworkTcp, "tcp4", "tcp6":
		return BaseNetworkTcp
	case NetworkUdp, NetworkQuic, "udp4", "udp6":
		return BaseNetworkUdp
	default:
		return ""
	}
}

func GetStdBaseNetworkToStream(network string) string {
	switch network {
	case BaseNetworkTcp, "tcp4", "tcp6":
		return BaseNetworkTcp
	case NetworkUdp, NetworkQuic, "udp4", "udp6":
		return NetworkQuic
	default:
		return ""
	}
}

func GetBaseStreamDialer(network string) (nxcore.Dialer, error) {
	switch network {
	case BaseNetworkTcp, BaseNetworkUdp:
		return &net.Dialer{}, nil
	case BaseNetworkQuic:
		h, err := getQuicHooks()
		if err != nil {
			return nil, err
		}
		return h.Dialer(), nil
	default:
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(fmt.Sprintf("%s is not stream base network", network))
	}
}

func GetBaseStreamListener(network string, addr string) (net.Listener, error) {
	switch network {
	case BaseNetworkTcp:
		lc := net.ListenConfig{}
		return lc.Listen(context.Background(), network, addr)
	case BaseNetworkQuic:
		h, err := getQuicHooks()
		if err != nil {
			return nil, err
		}
		return h.Listen(network, addr)
	default:
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(fmt.Sprintf("%s is not stream base network", network))
	}
}

func GetStreamListener(network string, addr string) (net.Listener, error) {
	network = GetStdBaseNetwork(network)
	switch network {
	case BaseNetworkTcp:
		lc := net.ListenConfig{}
		return lc.Listen(context.Background(), network, addr)
	case BaseNetworkUdp:
		h, err := getQuicHooks()
		if err != nil {
			return nil, err
		}
		return h.Listen(network, addr)
	default:
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(fmt.Sprintf("%s is not stream base network", network))
	}
}

func GetBaseStreamListenerConfig(network string) (nxcore.ListenerConfig, error) {
	switch network {
	case BaseNetworkTcp:
		return nxcore.NewDefaultListenerConfig(nil), nil
	case BaseNetworkQuic:
		h, err := getQuicHooks()
		if err != nil {
			return nil, err
		}
		return h.ListenConfig(), nil
	case BaseNetworkUdp:
		return nxcore.NewXPacketListenCfg(0, 0), nil
	default:
		return nil, nxcore.ErrNetworkIsInvalid.Errorf(fmt.Sprintf("%s is not stream base network", network))
	}
}
