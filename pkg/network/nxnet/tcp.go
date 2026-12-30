package nxnet

import (
	"context"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func TCPUpgrader() nxcore.Upgrader {
	return &tcpUpgrader{}
}

var TCPConnTmp *net.TCPConn

type tcpUpgrader struct{}

func (t *tcpUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return t.UpgradeContext(context.Background(), conn)
}

func (t *tcpUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	_, err := nxcore.TypeCheck(conn, TCPConnTmp)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
