package ctxtool

import (
	"context"
	"io"
	"time"
)

// NewRcContext returns a context that is canceled when rc is considered closed.
func NewRcContext(ctx context.Context, rc io.ReadCloser) context.Context {
	nCtx, _ := monitorConn(ctx, rc)
	return nCtx
}

// NewRcContextWithCancel returns a context and cancel function bound to rc state.
func NewRcContextWithCancel(ctx context.Context, rc io.ReadCloser) (context.Context, context.CancelFunc) {
	return monitorConn(ctx, rc)
}

func monitorConn(ctx context.Context, rc io.ReadCloser) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	nCtx, cl := context.WithCancel(ctx)
	go func() {
		defer cl()
		tk := time.NewTicker(1 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-nCtx.Done():
				if ctx.Err() != nil {
					_ = rc.Close()
				}
				return
			case <-tk.C:
				err := RcTry(rc)
				if err != nil {
					return
				}
			}
		}
	}()
	return nCtx, cl
}

// RcTry performs a lightweight closure probe on rc.
//
// It uses a zero-length read to avoid consuming stream payload.
func RcTry(rc io.ReadCloser) error {
	if rc == nil {
		return io.ErrClosedPipe
	}
	_, err := rc.Read([]byte{})
	if err != nil {
		return err
	}
	return nil
}
