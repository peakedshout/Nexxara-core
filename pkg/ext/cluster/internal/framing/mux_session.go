package framing

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/quic-go/quic-go"
	"github.com/xtaci/smux"
)

const (
	MaxStreamsPerQuicMux = 32
	MaxStreamsPerSmux    = 8
)

// ClusterSmuxConfig returns the default low-overhead ("balanced") smux v2 configuration.
func ClusterSmuxConfig() *smux.Config {
	return ClusterSmuxConfigFor(model.ResolveClusterMuxConfig(nil))
}

// ClusterSmuxConfigFor returns a smux v2 configuration sized to the negotiated mux limits.
func ClusterSmuxConfigFor(lim model.ClusterMuxLimits) *smux.Config {
	eff := model.NormalizeClusterMuxLimits(&lim)
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 5 * time.Second
	cfg.KeepAliveTimeout = 15 * time.Second
	cfg.MaxFrameSize = 32768
	cfg.MaxStreamBuffer = eff.StreamBufferKB << 10
	cfg.MaxReceiveBuffer = eff.SessionBufferKB << 10
	return cfg
}

// DataMuxSession abstracts a pooled, multiplexed data-plane transport session backed by
// either native QUIC streams (UDP Direct / UDP P2P) or smux v2 over TLS 1.3 (TCP Direct /
// TCP P2P / Relay E2EE).
type DataMuxSession interface {
	OpenStream(ctx context.Context) (net.Conn, error)
	IsClosed() bool
	NumStreams() int
	MaxStreams() int
	IdleTTL() time.Duration
	LastActive() time.Time
	PathType() string
	PathTransport() string
	PeerAddr() string
	RelayPeerID() string
	Close() error
}

// PooledQuicStreamConn wraps a single QUIC stream on a pooled *quic.Conn.
// Closing this net.Conn closes ONLY the stream, keeping the underlying QUIC connection alive.
type PooledQuicStreamConn struct {
	Conn      *quic.Conn
	Stream    *quic.Stream
	OnClose   func()
	closeOnce sync.Once
}

func (q *PooledQuicStreamConn) Read(p []byte) (int, error)        { return q.Stream.Read(p) }
func (q *PooledQuicStreamConn) Write(p []byte) (int, error)       { return q.Stream.Write(p) }
func (q *PooledQuicStreamConn) LocalAddr() net.Addr               { return q.Conn.LocalAddr() }
func (q *PooledQuicStreamConn) RemoteAddr() net.Addr              { return q.Conn.RemoteAddr() }
func (q *PooledQuicStreamConn) SetDeadline(t time.Time) error     { return q.Stream.SetDeadline(t) }
func (q *PooledQuicStreamConn) SetReadDeadline(t time.Time) error { return q.Stream.SetReadDeadline(t) }
func (q *PooledQuicStreamConn) SetWriteDeadline(t time.Time) error {
	return q.Stream.SetWriteDeadline(t)
}
func (q *PooledQuicStreamConn) CloseWrite() error { return q.Stream.Close() }

func (q *PooledQuicStreamConn) Close() error {
	var err error
	q.closeOnce.Do(func() {
		q.Stream.CancelRead(0)
		err = q.Stream.Close()
		if q.OnClose != nil {
			q.OnClose()
		}
	})
	return err
}

// QuicMuxSession multiplexes logical data streams natively over a single *quic.Conn.
type QuicMuxSession struct {
	peerID      string
	pathType    string
	peerAddr    string
	relayPeerID string
	conn        *quic.Conn
	tr          *quic.Transport
	pc          net.PacketConn
	maxStreams  int
	idleTTL     time.Duration
	streams     atomic.Int32
	lastActive  atomic.Int64
	closeOnce   sync.Once
}

// NewQuicMuxSession wraps an established QUIC connection (and optional owned transport/socket)
// using the negotiated mux limits.
func NewQuicMuxSession(peerID, pathType string, qconn *quic.Conn, tr *quic.Transport, pc net.PacketConn, lim model.ClusterMuxLimits) *QuicMuxSession {
	eff := model.NormalizeClusterMuxLimits(&lim)
	peerAddr := ""
	if qconn != nil && qconn.RemoteAddr() != nil {
		peerAddr = qconn.RemoteAddr().String()
	}
	qs := &QuicMuxSession{
		peerID:     peerID,
		pathType:   pathType,
		peerAddr:   peerAddr,
		conn:       qconn,
		tr:         tr,
		pc:         pc,
		maxStreams: eff.QuicMaxStreams,
		idleTTL:    time.Duration(eff.IdleTimeoutSec) * time.Second,
	}
	qs.lastActive.Store(time.Now().UnixNano())
	return qs
}

func (q *QuicMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if q == nil || q.conn == nil || q.IsClosed() {
		return nil, net.ErrClosed
	}
	st, err := q.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	q.streams.Add(1)
	q.lastActive.Store(time.Now().UnixNano())
	return &PooledQuicStreamConn{
		Conn:   q.conn,
		Stream: st,
		OnClose: func() {
			q.streams.Add(-1)
			q.lastActive.Store(time.Now().UnixNano())
		},
	}, nil
}

// WrapAcceptedStream wraps an incoming QUIC stream and accounts for active stream count.
func (q *QuicMuxSession) WrapAcceptedStream(st *quic.Stream) net.Conn {
	q.streams.Add(1)
	q.lastActive.Store(time.Now().UnixNano())
	return &PooledQuicStreamConn{
		Conn:   q.conn,
		Stream: st,
		OnClose: func() {
			q.streams.Add(-1)
			q.lastActive.Store(time.Now().UnixNano())
		},
	}
}

func (q *QuicMuxSession) IsClosed() bool {
	return q == nil || q.conn == nil || q.conn.Context().Err() != nil
}

func (q *QuicMuxSession) NumStreams() int        { return int(q.streams.Load()) }
func (q *QuicMuxSession) MaxStreams() int        { return q.maxStreams }
func (q *QuicMuxSession) IdleTTL() time.Duration { return q.idleTTL }
func (q *QuicMuxSession) LastActive() time.Time  { return time.Unix(0, q.lastActive.Load()) }
func (q *QuicMuxSession) PathType() string       { return q.pathType }
func (q *QuicMuxSession) PathTransport() string  { return "quic" }
func (q *QuicMuxSession) PeerAddr() string       { return q.peerAddr }
func (q *QuicMuxSession) RelayPeerID() string    { return q.relayPeerID }

func (q *QuicMuxSession) Close() error {
	var err error
	q.closeOnce.Do(func() {
		if q.conn != nil {
			err = q.conn.CloseWithError(0, "data mux closed")
		}
		if q.tr != nil {
			_ = q.tr.Close()
		}
		if q.pc != nil {
			_ = q.pc.Close()
		}
	})
	return err
}

// SmuxMuxSession multiplexes logical data streams over a single TLS 1.3 TCP/Relay connection
// using smux v2 per-stream sliding window flow control.
type SmuxMuxSession struct {
	peerID        string
	pathType      string
	pathTransport string
	peerAddr      string
	relayPeerID   string
	session       *smux.Session
	maxStreams    int
	idleTTL       time.Duration
	lastActive    atomic.Int64
	closeOnce     sync.Once
}

// NewSmuxClientSession upgrades rawConn into a client-side smux v2 session with negotiated mux limits.
func NewSmuxClientSession(peerID, pathType, pathTransport, relayPeerID string, rawConn net.Conn, lim model.ClusterMuxLimits) (*SmuxMuxSession, error) {
	if rawConn == nil {
		return nil, errors.New("cluster mux: nil conn")
	}
	if pathTransport == "" {
		pathTransport = "tcp"
	}
	eff := model.NormalizeClusterMuxLimits(&lim)
	sess, err := smux.Client(rawConn, ClusterSmuxConfigFor(eff))
	if err != nil {
		return nil, err
	}
	peerAddr := ""
	if rawConn.RemoteAddr() != nil {
		peerAddr = rawConn.RemoteAddr().String()
	}
	ss := &SmuxMuxSession{
		peerID:        peerID,
		pathType:      pathType,
		pathTransport: pathTransport,
		peerAddr:      peerAddr,
		relayPeerID:   relayPeerID,
		session:       sess,
		maxStreams:    eff.SmuxMaxStreams,
		idleTTL:       time.Duration(eff.IdleTimeoutSec) * time.Second,
	}
	ss.lastActive.Store(time.Now().UnixNano())
	return ss, nil
}

// NewSmuxServerSession upgrades rawConn into a server-side smux v2 session with negotiated mux limits.
func NewSmuxServerSession(peerID, pathType, pathTransport, relayPeerID string, rawConn net.Conn, lim model.ClusterMuxLimits) (*SmuxMuxSession, error) {
	if rawConn == nil {
		return nil, errors.New("cluster mux: nil conn")
	}
	if pathTransport == "" {
		pathTransport = "tcp"
	}
	eff := model.NormalizeClusterMuxLimits(&lim)
	sess, err := smux.Server(rawConn, ClusterSmuxConfigFor(eff))
	if err != nil {
		return nil, err
	}
	peerAddr := ""
	if rawConn.RemoteAddr() != nil {
		peerAddr = rawConn.RemoteAddr().String()
	}
	ss := &SmuxMuxSession{
		peerID:        peerID,
		pathType:      pathType,
		pathTransport: pathTransport,
		peerAddr:      peerAddr,
		relayPeerID:   relayPeerID,
		session:       sess,
		maxStreams:    eff.SmuxMaxStreams,
		idleTTL:       time.Duration(eff.IdleTimeoutSec) * time.Second,
	}
	ss.lastActive.Store(time.Now().UnixNano())
	return ss, nil
}

func (s *SmuxMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if s == nil || s.session == nil || s.session.IsClosed() {
		return nil, net.ErrClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if ctx == nil || ctx.Done() == nil {
		st, err := s.session.OpenStream()
		if err == nil {
			s.lastActive.Store(time.Now().UnixNano())
		}
		return st, err
	}
	type openRes struct {
		st  *smux.Stream
		err error
	}
	ch := make(chan openRes, 1)
	go func() {
		st, err := s.session.OpenStream()
		ch <- openRes{st: st, err: err}
	}()
	select {
	case res := <-ch:
		if res.err == nil {
			s.lastActive.Store(time.Now().UnixNano())
		}
		return res.st, res.err
	case <-ctx.Done():
		// Do not immediately tear down a healthy shared smux.Session just because one caller
		// cancelled its own context. Give the in-flight OpenStream a short grace period to return
		// and close only the orphaned stream; only close the whole session if it is genuinely stuck.
		go func() {
			grace := time.NewTimer(2 * time.Second)
			defer grace.Stop()
			select {
			case res := <-ch:
				if res.st != nil {
					_ = res.st.Close()
				}
			case <-grace.C:
				_ = s.Close()
				if res := <-ch; res.st != nil {
					_ = res.st.Close()
				}
			}
		}()
		return nil, ctx.Err()
	}
}

// AcceptStream accepts the next multiplexed stream opened by the remote peer.
func (s *SmuxMuxSession) AcceptStream() (net.Conn, error) {
	if s == nil || s.session == nil {
		return nil, net.ErrClosed
	}
	return s.session.AcceptStream()
}

func (s *SmuxMuxSession) IsClosed() bool {
	return s == nil || s.session == nil || s.session.IsClosed()
}

func (s *SmuxMuxSession) LastActive() time.Time  { return time.Unix(0, s.lastActive.Load()) }
func (s *SmuxMuxSession) IdleTTL() time.Duration { return s.idleTTL }

func (s *SmuxMuxSession) NumStreams() int {
	if s == nil || s.session == nil {
		return 0
	}
	return s.session.NumStreams()
}

func (s *SmuxMuxSession) MaxStreams() int {
	if s == nil || s.maxStreams <= 0 {
		return MaxStreamsPerSmux
	}
	return s.maxStreams
}
func (s *SmuxMuxSession) PathType() string      { return s.pathType }
func (s *SmuxMuxSession) PathTransport() string { return s.pathTransport }
func (s *SmuxMuxSession) PeerAddr() string      { return s.peerAddr }
func (s *SmuxMuxSession) RelayPeerID() string   { return s.relayPeerID }

func (s *SmuxMuxSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.session != nil {
			err = s.session.Close()
		}
	})
	return err
}
