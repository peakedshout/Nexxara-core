package nxcore

import (
	"context"
	"net"
)

func FlowUpgrader() Upgrader {
	return &flowUpgrader{}
}

var FlowConnTmp *FlowConn

type flowUpgrader struct{}

func (f *flowUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return f.UpgradeContext(context.Background(), conn)
}

func (f *flowUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	return NewFlowConn(conn), nil
}
