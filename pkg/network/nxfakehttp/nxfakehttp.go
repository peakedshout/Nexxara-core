package nxfakehttp

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func XUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return FakeHttpUpgrader(cfg, isClient)
}

func FakeHttpUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return &fakeHttpUpgrader{
		cfg:      cfg,
		isClient: isClient,
	}
}

var FakeHttpConnTmp *FakeHttpConn

type fakeHttpUpgrader struct {
	cfg      *tls.Config
	isClient bool
}

func (f *fakeHttpUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return f.UpgradeContext(context.Background(), conn)
}

func (f *fakeHttpUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if f.isClient {
		return Client(conn, f.cfg), nil
	} else {
		return Server(conn, f.cfg), nil
	}
}
