package nxquic

import (
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func XUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return QuicUpgrader()
}

func QuicUpgrader() nxcore.Upgrader {
	return &quicUpgrader{}
}

var (
	defaultQuicTLSOnce sync.Once
	defaultQuicTLSCfg  *tls.Config
	defaultQuicTLSErr  error
)

func getDefaultQuicTLSConfig() (*tls.Config, error) {
	defaultQuicTLSOnce.Do(func() {
		defaultQuicTLSCfg, defaultQuicTLSErr = pcrypto.NewDefaultTlsConfig()
	})
	return defaultQuicTLSCfg, defaultQuicTLSErr
}

func resolveQuicTLSConfig(cfg *tls.Config) (*tls.Config, error) {
	if cfg != nil {
		return cfg, nil
	}
	return getDefaultQuicTLSConfig()
}

var QuicConnTmp *QuicConn

type quicUpgrader struct{}

func (q *quicUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return q.UpgradeContext(context.Background(), conn)
}

func (q *quicUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	_, err := nxcore.TypeCheck(conn, QuicConnTmp)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
