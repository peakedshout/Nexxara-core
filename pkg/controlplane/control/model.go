package control

import (
	"bytes"
	"errors"
	"io"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

const (
	linkIdKey = "Nexxara_session_id"
)

const (
	callMReply  = "Nexxara_manager_reply"
	callSLaunch = "Nexxara_servant_launch"
	callMLog    = "Nexxara_manager_log"
	callSClose  = "Nexxara_servant_close"

	callSLog      = "Nexxara_servant_log"
	callSLogQuery = "Nexxara_servant_log_query"

	callSMonitor            = "Nexxara_servant_monitor"
	callSSessionStatusCount = "Nexxara_servant_session_status_count"
	callSSessionView        = "Nexxara_servant_session_view"
	callSTransportStatus    = "Nexxara_servant_transport_status"
	callSLocalSessions      = "Nexxara_servant_local_sessions"
)

type linkUnitArgs struct {
	Id   string
	Key  string
	Addr string
	Dir  string
}

type linkLogLevel = logger.LogLevel
type linkLogMsg struct {
	Level linkLogLevel
	Msg   string
}

type linkStateType uint8

const (
	linkStateTypeNone linkStateType = iota
	linkStateTypeLaunch
	linkStateTypeReady
)

func (l linkStateType) String() string {
	switch l {
	case linkStateTypeNone:
		return "none"
	case linkStateTypeLaunch:
		return "launch"
	case linkStateTypeReady:
		return "ready"
	default:
		return "unknown"
	}
}

type linkType uint8

const (
	linkTypeBuiltin linkType = iota
	linkTypeProcess
)

func (l linkType) String() string {
	switch l {
	case linkTypeBuiltin:
		return "builtin"
	case linkTypeProcess:
		return "process"
	default:
		return "unknown"
	}
}

func newXStreamIO(stream rpcutil.Stream) io.ReadWriteCloser {
	return &xStreamIO{
		buf:    new(bytes.Buffer),
		Stream: stream,
	}
}

type xStreamIO struct {
	buf *bytes.Buffer
	rpcutil.Stream
}

func (x *xStreamIO) Read(p []byte) (n int, err error) {
	for {
		n, err = x.buf.Read(p)
		if err == nil || !errors.Is(err, io.EOF) {
			return n, err
		}
		var b []byte
		err = x.Stream.Recv(&b)
		if err != nil {
			return 0, err
		}
		x.buf.Write(b)
	}
}

func (x *xStreamIO) Write(p []byte) (n int, err error) {
	err = x.Stream.Send(p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
