package control

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

func NewServant(ctx context.Context, cfg *model.ServantConfig) (*Servant, error) {
	s := &Servant{
		id:    cfg.Id,
		xKey:  cfg.Key,
		xAddr: netutil.NewNetAddr("tcp", cfg.Addr),
		cfg:   cfg.OtherCfg,
		l:     logger.Init(model.Project + "_Servant"),
	}
	s.l.SetRingBuffer(logger.NewRingBuffer(1000))
	s.ctx, s.cl = context.WithCancelCause(model.SetBaseDirContext(ctx, cfg.Dir))
	s.ctx = logger.SetLogger(s.ctx, s.l)
	s.statusCtx, s.statusCancel = context.WithCancel(context.Background())
	err := s.init()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// newBuiltinServant constructs an in-process servant that communicates with Manager
// via direct method calls without opening loopback TCP/nxrpc connections.
func newBuiltinServant(ctx context.Context, cfg *model.ServantConfig) *Servant {
	s := &Servant{
		builtin: true,
		id:      cfg.Id,
		cfg:     cfg.OtherCfg,
		l:       logger.Init(model.Project + "_Servant"),
	}
	s.l.SetRingBuffer(logger.NewRingBuffer(1000))
	s.ctx, s.cl = context.WithCancelCause(model.SetBaseDirContext(ctx, cfg.Dir))
	s.ctx = logger.SetLogger(s.ctx, s.l)
	s.statusCtx, s.statusCancel = context.WithCancel(context.Background())
	return s
}

type Servant struct {
	builtin      bool
	ctx          context.Context
	cl           context.CancelCauseFunc
	closer       sync.Once
	status       atomic.Bool
	statusCtx    context.Context
	statusCancel context.CancelFunc

	id  string
	cfg *model.ServiceConfig

	srvMu sync.RWMutex
	srv   kernel.Engine

	xKey      string
	xAddr     net.Addr
	rpcClient servantRPCClient

	l logger.Logger
}

func (s *Servant) isBuiltin() bool {
	return s != nil && s.builtin
}

func (s *Servant) StartBuiltin() error {
	if s.cfg == nil {
		return model.ErrServantInvalid
	}
	return s.launchService(s.cfg)
}

func (s *Servant) Done() <-chan struct{} {
	return s.ctx.Done()
}

func (s *Servant) Monitor() ([2]netutil.MonitorInfo, error) {
	srv := s.getSrv()
	if srv == nil {
		return [2]netutil.MonitorInfo{}, model.ErrServantInvalid
	}
	in, out := srv.Monitor()
	return [2]netutil.MonitorInfo{in, out}, nil
}

func (s *Servant) SessionStatusCount() (map[uint64]string, error) {
	srv := s.getSrv()
	if srv == nil {
		return nil, model.ErrServantInvalid
	}
	return srv.SessionStatusCount(), nil
}

func (s *Servant) SessionView(id uint64) (*model.SessionView, error) {
	srv := s.getSrv()
	if srv == nil {
		return nil, model.ErrServantInvalid
	}
	view := srv.SessionView(id)
	if view == nil {
		return nil, model.ErrSessionNotFound
	}
	return view, nil
}

func (s *Servant) TransportStatus() ([]model.TransportStatusView, error) {
	srv := s.getSrv()
	if srv == nil {
		return nil, model.ErrServantInvalid
	}
	return srv.TransportStatus(), nil
}

func (s *Servant) QueryLogs(q model.LogQuery) model.LogSnapshot {
	snap := s.l.RingBuffer().Snapshot(q.ToLoggerQuery())
	return model.LogSnapshot{
		Source:        "instance:" + s.id,
		Entries:       snap.Entries,
		TotalBuffered: snap.TotalBuffered,
		Capacity:      snap.Capacity,
		Dropped:       snap.Dropped,
		NextSeq:       snap.NextSeq,
		Truncated:     snap.Truncated,
	}
}

func (s *Servant) SubscribeLogs(ctx context.Context, q model.LogQuery) ([]model.LogEntry, <-chan model.LogEntry, func()) {
	subCtx, cancel := context.WithCancel(s.ctx)
	var stopCaller func() bool
	if ctx != nil {
		stopCaller = context.AfterFunc(ctx, cancel)
	}
	hist, ch, unsub := s.l.RingBuffer().Subscribe(subCtx, q.ToLoggerQuery())
	cleanup := func() {
		if stopCaller != nil {
			stopCaller()
		}
		cancel()
		unsub()
	}
	return hist, ch, cleanup
}

func (s *Servant) OpenLogStream(ctx context.Context) (io.ReadCloser, error) {
	if s.ctx.Err() != nil {
		return nil, model.ErrServantClosed
	}
	ls := &builtinLogStream{
		l:    s.l,
		ch:   make(chan []byte, 64),
		done: make(chan struct{}),
	}
	s.l.AddLoggerCopy(ls)
	ls.stopServant = context.AfterFunc(s.ctx, func() { _ = ls.Close() })
	if ctx != nil {
		ls.stopCaller = context.AfterFunc(ctx, func() { _ = ls.Close() })
	}
	return ls, nil
}

type builtinLogStream struct {
	l           logger.Logger
	ch          chan []byte
	done        chan struct{}
	closeOnce   sync.Once
	stopServant func() bool
	stopCaller  func() bool
	pending     []byte
}

func (ls *builtinLogStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-ls.done:
		return 0, io.ErrClosedPipe
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case ls.ch <- cp:
	default:
		// Drop oldest when consumer falls behind so logging never blocks the servant.
	}
	return len(p), nil
}

func (ls *builtinLogStream) Read(p []byte) (int, error) {
	if len(ls.pending) > 0 {
		n := copy(p, ls.pending)
		ls.pending = ls.pending[n:]
		return n, nil
	}
	select {
	case chunk := <-ls.ch:
		n := copy(p, chunk)
		if n < len(chunk) {
			ls.pending = chunk[n:]
		}
		return n, nil
	case <-ls.done:
		select {
		case chunk := <-ls.ch:
			n := copy(p, chunk)
			if n < len(chunk) {
				ls.pending = chunk[n:]
			}
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

func (ls *builtinLogStream) Close() error {
	ls.closeOnce.Do(func() {
		ls.l.DelLoggerCopy(ls)
		if ls.stopServant != nil {
			ls.stopServant()
		}
		if ls.stopCaller != nil {
			ls.stopCaller()
		}
		close(ls.done)
	})
	return nil
}

type servantRPCClient interface {
	ReverseRpc(ctx context.Context, header string, data any, fn map[string]rpcutil.ClientReverseRpcHandler) error
	Stream(ctx context.Context, header string) (rpcutil.Stream, error)
	Rpc(ctx context.Context, header string, send, recv any) error
	Close() error
}

func (s *Servant) Serve() error {
	return s.launchLink()
}

func (s *Servant) Close() error {
	return s.close(model.ErrServantClosed)
}

func (s *Servant) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.statusCtx.Done():
		return nil
	}
}

func (s *Servant) init() error {
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, []byte(s.xKey))
	if err != nil {
		return err
	}

	rpcCli, err := rpcutil.NewClient(&rpcutil.ClientConfig{
		Ctx:             s.ctx,
		SessionAuthInfo: rpcutil.AuthInfo{linkIdKey: s.id},
		CryptoList:      []*rpcutil.CryptoConfig{{Crypto: pc}},
		ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, s.xAddr.Network(), s.xAddr.String())
		},
	})
	if err != nil {
		return err
	}
	s.rpcClient = rpcCli
	return nil
}

func (s *Servant) launchLink() error {
	return s.rpcClient.ReverseRpc(s.ctx, callMReply, s.cfg != nil, map[string]rpcutil.ClientReverseRpcHandler{
		callSLaunch: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			if s.cfg != nil {
				return nil, s.launchService(s.cfg)
			}
			var cfg model.ServiceConfig
			err := ctx.Bind(&cfg)
			if err != nil {
				return nil, err
			}
			return nil, s.launchService(&cfg)
		},
		callSClose: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			go func() {
				time.Sleep(time.Millisecond * 200)
				_ = s.close(model.ErrServantClosed)
			}()
			return nil, nil
		},
		callSLog: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			stream, err := s.rpcClient.Stream(s.ctx, callMLog)
			if err != nil {
				return nil, err
			}
			err = stream.Send(nil)
			if err != nil {
				return nil, err
			}
			rwc := newXStreamIO(stream)
			s.l.AddLoggerCopy(rwc)
			ctxtool.GWaitFunc(stream.Context(), func() {
				s.l.DelLoggerCopy(rwc)
			})
			return nil, nil
		},
		callSLogQuery: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			var q model.LogQuery
			if err := ctx.Bind(&q); err != nil {
				return nil, err
			}
			return s.QueryLogs(q), nil
		},
		callSMonitor: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			srv := s.getSrv()
			if srv == nil {
				return nil, model.ErrServantInvalid
			}
			in, out := srv.Monitor()
			return [2]netutil.MonitorInfo{in, out}, nil
		},
		callSSessionStatusCount: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			srv := s.getSrv()
			if srv == nil {
				return nil, model.ErrServantInvalid
			}
			return srv.SessionStatusCount(), nil
		},
		callSSessionView: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			var id uint64
			err := ctx.Bind(&id)
			if err != nil {
				return nil, err
			}
			srv := s.getSrv()
			if srv == nil {
				return nil, model.ErrServantInvalid
			}
			view := srv.SessionView(id)
			if view == nil {
				return nil, model.ErrSessionNotFound
			}
			return view, nil
		},
		callSTransportStatus: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			srv := s.getSrv()
			if srv == nil {
				return nil, model.ErrServantInvalid
			}
			return srv.TransportStatus(), nil
		},
		callSLocalSessions: func(ctx rpcutil.ClientReverseRpcContext) (any, error) {
			var instID string
			_ = ctx.Bind(&instID)
			return kernel.DefaultRegistry().LocalSessions(instID), nil
		},
	})
}

func (s *Servant) sendLogMsg(level linkLogLevel, a ...any) {
	if s.rpcClient == nil {
		return
	}
	_ = s.rpcClient.Rpc(s.ctx, callMLog, linkLogMsg{
		Level: level,
		Msg:   logger.Sprint(a...),
	}, nil)
}

func (s *Servant) launchService(cfg *model.ServiceConfig) error {
	if !s.status.CompareAndSwap(false, true) {
		return model.ErrServantRunning
	}
	instID := s.id
	if cfg != nil {
		if eff := cfg.EffectiveInstanceID(); eff != "" {
			instID = eff
		}
	}
	srv, err := kernel.DefaultRegistry().NewEngine(s.ctx, instID, cfg)
	if err != nil {
		s.status.Store(false)
		return err
	}
	s.setSrv(srv)
	if s.ctx.Err() != nil {
		s.status.Store(false)
		_ = srv.Close()
		return context.Cause(s.ctx)
	}
	if s.cfg == nil {
		s.cfg = cfg
	}
	if s.cfg.Logger != nil {
		cfg.Logger.MakeLogger(s.ctx, s.l)
	}
	summaryBs, err := json.Marshal(map[string]any{
		"id":         s.id,
		"instanceId": instID,
		"engine":     cfg.EffectiveEngine(),
		"enable":     cfg.Enable,
	})
	if err != nil {
		s.status.Store(false)
		_ = srv.Close()
		return err
	}
	summaryStr := string(summaryBs)
	go func() {
		s.l.Debug("launching service", "summary", summaryStr)
		s.sendLogMsg(logger.LogLevelInfo, "launching service", summaryStr)
		err := srv.Serve()
		s.l.Debug("service exited", err)
		s.sendLogMsg(logger.LogLevelInfo, "service exited", err)
		_ = srv.Close()
		_ = s.close(err)
	}()
	s.statusCancel()
	return nil
}

func (s *Servant) getSrv() kernel.Engine {
	s.srvMu.RLock()
	defer s.srvMu.RUnlock()
	return s.srv
}

func (s *Servant) setSrv(srv kernel.Engine) {
	s.srvMu.Lock()
	s.srv = srv
	s.srvMu.Unlock()
}

func (s *Servant) close(err error) error {
	e := context.Cause(s.ctx)
	s.closer.Do(func() {
		s.l.Debug("servant close triggered", err)
		s.status.Store(false)
		s.cl(err)
		if s.statusCancel != nil {
			s.statusCancel()
		}
		if srv := s.getSrv(); srv != nil {
			_ = srv.Close()
		}
		if s.rpcClient != nil {
			_ = s.rpcClient.Close()
		}
	})
	return e
}
