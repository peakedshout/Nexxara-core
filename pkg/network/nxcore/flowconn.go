package nxcore

import (
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/misc/bio"
)

type FlowConn struct {
	bio.FlowReadWriter
	net.Conn
}

func (c *FlowConn) Read(b []byte) (n int, err error) {
	return c.FlowReadWriter.Read(b)
}

func (c *FlowConn) Write(b []byte) (n int, err error) {
	return c.FlowReadWriter.Write(b)
}

func NewFlowConn(conn net.Conn) net.Conn {
	return &FlowConn{
		FlowReadWriter: bio.NewFlowReadWriter(conn),
		Conn:           conn,
	}
}
