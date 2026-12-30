package nxcore

import (
	"context"
	"net"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
)

const uListenerUpgradeTimeout = 10 * time.Second

// NewUListener wraps ln so every accepted connection is transparently upgraded via wu
// and closed automatically when ctx is cancelled.
func NewUListener(ctx context.Context, ln net.Listener, wu Upgrader) net.Listener {
	tctx, tcl := context.WithCancel(ctx)
	ctxtool.GWaitFunc(tctx, func() {
		_ = ln.Close()
	})
	return &uListener{
		ctx: tctx,
		cl:  tcl,
		ln:  ln,
		wu:  wu,
	}
}

type uListener struct {
	ctx context.Context
	cl  context.CancelFunc
	ln  net.Listener
	wu  Upgrader
}

func (u *uListener) Accept() (net.Conn, error) {
	for {
		conn, err := u.ln.Accept()
		if err != nil {
			return nil, err
		}
		if u.wu == nil {
			return conn, nil
		}
		_ = conn.SetDeadline(time.Now().Add(uListenerUpgradeTimeout))
		upCtx, cancel := context.WithTimeout(u.ctx, uListenerUpgradeTimeout)
		uconn, err := u.wu.UpgradeContext(upCtx, conn)
		cancel()
		if err != nil {
			_ = conn.Close()
			continue
		}
		_ = uconn.SetDeadline(time.Time{})
		return uconn, nil
	}
}

func (u *uListener) Close() error {
	u.cl()
	return u.ln.Close()
}

func (u *uListener) Addr() net.Addr {
	return u.ln.Addr()
}
