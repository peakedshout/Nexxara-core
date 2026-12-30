package nxnet

import (
	"context"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func UDPUpgrader() nxcore.Upgrader {
	return &udpUpgrader{}
}

type udpUpgrader struct{}

var UDPConnTmp *net.UDPConn

func (u *udpUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return u.UpgradeContext(context.Background(), conn)
}

func (u *udpUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	_, err := nxcore.TypeCheck(conn, UDPConnTmp)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
