package nxws

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func XUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return WebsocketUpgrader(cfg, isClient)
}

func WebsocketUpgrader(cfg *tls.Config, isClient bool) nxcore.Upgrader {
	return &websocketUpgrader{
		cfg:      cfg,
		isClient: isClient,
	}
}

var WebsocketConnTmp *WebsocketConn

type websocketUpgrader struct {
	cfg      *tls.Config
	isClient bool
}

func (w *websocketUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return w.UpgradeContext(context.Background(), conn)
}

func (w *websocketUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if w.isClient {
		return Client(conn, w.cfg), nil
	} else {
		return Server(conn, w.cfg), nil
	}
}
