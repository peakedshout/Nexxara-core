package nxrpc

import "github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"

// ContextKey is a typed context key for nxrpc session/stream metadata.
type ContextKey string

const (
	SessionAuthInfo ContextKey = "sessionAuthInfo"
	StreamAuthInfo  ContextKey = "streamAuthInfo"

	RemotePubNetwork = "remotePubNetwork"
	RemotePubAddress = "remotePubAddress"
	LocalPubNetwork  = "localPubNetwork"
	LocalPubAddress  = "localPubAddress"

	RemotePriNetwork = "remotePriNetwork"
	RemotePriAddress = "remotePriAddress"
	LocalPriNetwork  = "localPriNetwork"
	LocalPriAddress  = "localPriAddress"

	SessionId = "sessionId"

	AuthUserName = "username"
	AuthPassword = "password"
)

const (
	optRpcReq    nxmsg.OptType = 11
	optRpcResp   nxmsg.OptType = 12
	optRpcFailed nxmsg.OptType = 13

	optStreamOpen      nxmsg.OptType = 21
	optStreamClose     nxmsg.OptType = 22
	optStreamSend      nxmsg.OptType = 23
	optStreamRecv      nxmsg.OptType = 24
	optStreamFailed    nxmsg.OptType = 25
	optStreamPing      nxmsg.OptType = 26
	optStreamOpenSend  nxmsg.OptType = 27
	optStreamOpenRecv  nxmsg.OptType = 28
	optStreamOpenRRpc  nxmsg.OptType = 29
	optStreamHalfClose nxmsg.OptType = 30
)

type typeStream uint8

const (
	typeStreamFullDuplex = typeStream(iota)
	typeStreamSimplexSend
	typeStreamSimplexRecv
)

func (t typeStream) String() string {
	switch t {
	case typeStreamFullDuplex:
		return "fullDuplex"
	case typeStreamSimplexSend:
		return "simplexSend"
	case typeStreamSimplexRecv:
		return "simplexRecv"
	default:
		return "unknown"
	}
}

type Method string

const (
	MethodRpc        Method = "MethodRpc"
	MethodStream     Method = "MethodStream"
	MethodSendStream Method = "MethodSendStream"
	MethodRecvStream Method = "MethodRecvStream"
	MethodReverseRpc Method = "MethodReverseRpc"
)

type Handler interface {
	RpcHandler
	StreamHandler
	SendStreamHandler
	RecvStreamHandler
}
