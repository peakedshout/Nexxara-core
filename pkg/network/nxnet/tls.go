package nxnet

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func TLSUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return &tlsUpgrader{
		cfg:      cfg,
		isClient: isClient,
	}
}

var TLSConnTmp *tls.Conn

type tlsUpgrader struct {
	cfg      *tls.Config
	isClient bool
}

func (t *tlsUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return t.UpgradeContext(context.Background(), conn)
}

func (t *tlsUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if t.isClient {
		return tls.Client(conn, t.cfg), nil
	} else {
		return tls.Server(conn, t.cfg), nil
	}
}
