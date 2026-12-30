package nxrpc

import (
	"context"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

type rpcContext struct {
	ctx  context.Context
	xMsg *nxmsg.XMsg
}

func (rc *rpcContext) Bind(out any) error {
	return rc.xMsg.Unmarshal(out)
}

func (rc *rpcContext) Context() context.Context {
	return rc.ctx
}

type RpcHandler func(ctx Rpc) (any, error)
