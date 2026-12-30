package nxdummy

import (
	"context"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"net"
)

func NewDummyListenDialer(ctx context.Context) (net.Listener, nxcore.Dialer) {
	ch := make(chan net.Conn)
	dialer := NewDummyDialer(ctx, ch)
	listener := NewDummyListener(ctx, ch)
	return listener, dialer
}
