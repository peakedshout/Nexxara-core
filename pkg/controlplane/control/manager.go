package control

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

// NewManager builds a manager from the provided runtime config.
func NewManager(ctx context.Context, cfg *model.ManagerConfig) (*Manager, error) {
	inMon, err := netutil.NewMonitor()
	if err != nil {
		return nil, err
	}
	outMon, err := netutil.NewMonitor()
	if err != nil {
		return nil, err
	}
	m := &Manager{
		localDir:     cfg.LocalDir,
		linkTimeout:  time.Duration(cfg.Timeout) * time.Millisecond,
		xKey:         cfg.Key,
		servantBin:   cfg.ServantBin,
		l:            logger.Init(model.Project + "_Manager"),
		sessionCount: map[string]uint64{},
		linkCount:    map[string]uint64{},
		inMonitor:    inMon,
		outMonitor:   outMon,
		events:       newEventBroker(),
	}
	switch linkType(cfg.LinkMode) {
	case linkTypeBuiltin:
		m.linkMode = linkTypeBuiltin
	case linkTypeProcess:
		m.linkMode = linkTypeProcess
	default:
		m.linkMode = linkTypeBuiltin
	}
	if m.linkTimeout == 0 {
		m.linkTimeout = 3000 * time.Millisecond
	}
	if cfg.Addr != "" {
		m.xAddr = netutil.NewNetAddr("tcp", cfg.Addr)
	} else {
		m.xAddr = netutil.NewNetAddr("tcp", "127.0.0.1:0")
	}
	m.ctx, m.cl = context.WithCancelCause(ctx)
	m.l.SetRingBuffer(logger.NewRingBuffer(2000))
	if cfg.Logger != nil {
		cfg.Logger.MakeLogger(m.ctx, m.l)
	}
	logger.SetGlobalDefault(m.l)
	err = m.init()
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

type managerRPCServer interface {
	Serve(ln net.Listener) error
	AddReverseRpcHandler(header string, handler rpcutil.ReverseRpcHandler) error
	AddRpcHandler(header string, handler rpcutil.RpcHandler) error
	AddStreamHandler(header string, handler rpcutil.StreamHandler) error
	Close() error
}

// Manager owns editor state, link lifecycle, and manager-side RPC services.
type Manager struct {
	ctx    context.Context
	cl     context.CancelCauseFunc
	closer sync.Once
	status atomic.Bool

	localDir string

	linkMode    linkType
	servantBin  string
	linkMux     sync.Mutex
	linkList    []*linkUnit
	linkTimeout time.Duration
	linkWg      sync.WaitGroup

	sessionCount map[string]uint64
	linkCount    map[string]uint64
	lastReload   atomic.Pointer[model.ReloadResult]

	xKey      string
	xAddrMu   sync.RWMutex
	xAddr     net.Addr
	rpcServer managerRPCServer

	l logger.Logger

	*editor.Editor

	inMonitor  netutil.Monitor
	outMonitor netutil.Monitor

	events *eventBroker
}
