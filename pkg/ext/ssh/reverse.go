package ssh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// tcpipForwardReq follows RFC 4254 section 7.1 for "tcpip-forward" / "cancel-tcpip-forward".
type tcpipForwardReq struct {
	BindAddr string
	BindPort uint32
}

type tcpipForwardResp struct {
	BoundPort uint32
}

// forwardedTCPIPPayload follows RFC 4254 section 7.2 for "forwarded-tcpip" channels.
type forwardedTCPIPPayload struct {
	ConnectedAddr string
	ConnectedPort uint32
	OriginAddr    string
	OriginPort    uint32
}

type reverseBinding struct {
	conn     *xssh.ServerConn
	user     string
	bindAddr string
	bindPort uint32
	keys     []string
}

// reverseServerTransport implements the public ingress side of reverse SSH NAT traversal
// (RFC 4254 tcpip-forward / forwarded-tcpip). Authenticated inner NAT nodes (ssh_reverse_client
// or stock `ssh -R`) connect outbound and register a reverse binding; DialStream opens
// forwarded-tcpip channels back down that active SSH connection.
type reverseServerTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	baseDir string
	cfg     *model.SSHTransportConfig

	ln     net.Listener
	srvCfg *xssh.ServerConfig
	hostFP string

	mu       sync.RWMutex
	bindings map[string]*reverseBinding
	allConns map[*xssh.ServerConn]struct{}
	nextPort atomic.Uint32

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newReverseServerTransport(ctx context.Context, baseDir string, cfg *model.SSHTransportConfig) (*reverseServerTransport, error) {
	if err := cfg.Validate("ssh_reverse_server"); err != nil {
		return nil, err
	}
	bindAddr := strings.TrimSpace(cfg.ListenAddr)
	if bindAddr == "" {
		bindAddr = strings.TrimSpace(cfg.Addr)
	}
	srvCfg, fp, err := buildSSHServerConfig(baseDir, cfg)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var lc net.ListenConfig
	lc.SetMultipathTCP(cfg.MPTCP)
	ln, err := lc.Listen(runCtx, "tcp", bindAddr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("ext/ssh: listen reverse server %s: %w", bindAddr, err)
	}

	cp := *cfg
	rs := &reverseServerTransport{
		ctx:      runCtx,
		cancel:   cancel,
		baseDir:  baseDir,
		cfg:      &cp,
		ln:       ln,
		srvCfg:   srvCfg,
		hostFP:   fp,
		bindings: make(map[string]*reverseBinding),
		allConns: make(map[*xssh.ServerConn]struct{}),
	}
	rs.nextPort.Store(40000)
	rs.wg.Add(1)
	go rs.acceptLoop()
	return rs, nil
}

// ListenAddr returns the bound SSH reverse server address.
func (rs *reverseServerTransport) ListenAddr() string {
	if rs.ln == nil {
		return ""
	}
	return rs.ln.Addr().String()
}

// HostKeyFingerprint returns the server's SHA256 host key fingerprint.
func (rs *reverseServerTransport) HostKeyFingerprint() string {
	return rs.hostFP
}

func (rs *reverseServerTransport) acceptLoop() {
	defer rs.wg.Done()
	for {
		rawConn, err := rs.ln.Accept()
		if err != nil {
			return
		}
		rs.wg.Add(1)
		go func(rc net.Conn) {
			defer rs.wg.Done()
			rs.serveConn(rc)
		}(rawConn)
	}
}

func (rs *reverseServerTransport) serveConn(rawConn net.Conn) {
	_ = rawConn.SetDeadline(time.Now().Add(effectiveDialTimeout(rs.cfg)))
	sconn, chans, reqs, err := xssh.NewServerConn(rawConn, rs.srvCfg)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	rs.mu.Lock()
	if rs.ctx.Err() != nil {
		rs.mu.Unlock()
		_ = sconn.Close()
		return
	}
	rs.allConns[sconn] = struct{}{}
	rs.mu.Unlock()

	defer func() {
		rs.removeConnBindings(sconn)
		_ = sconn.Close()
	}()

	// Reject all client-initiated channels (shell/exec/direct-tcpip) on reverse-only server.
	go func() {
		for ch := range chans {
			_ = ch.Reject(xssh.Prohibited, "reverse-forwarding ssh server only accepts tcpip-forward requests")
		}
	}()

	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			var fReq tcpipForwardReq
			if err := xssh.Unmarshal(req.Payload, &fReq); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			assignedPort := fReq.BindPort
			if assignedPort == 0 {
				assignedPort = rs.nextPort.Add(1)
				if assignedPort > 65000 {
					rs.nextPort.Store(40000)
					assignedPort = rs.nextPort.Add(1)
				}
			}
			rs.registerBinding(sconn, sconn.User(), fReq.BindAddr, assignedPort)
			if req.WantReply {
				if fReq.BindPort == 0 {
					_ = req.Reply(true, xssh.Marshal(tcpipForwardResp{BoundPort: assignedPort}))
				} else {
					_ = req.Reply(true, nil)
				}
			}
		case "cancel-tcpip-forward":
			var fReq tcpipForwardReq
			if err := xssh.Unmarshal(req.Payload, &fReq); err == nil {
				rs.cancelBinding(sconn, fReq.BindAddr, fReq.BindPort)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "keepalive@openssh.com":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (rs *reverseServerTransport) registerBinding(sconn *xssh.ServerConn, user, bindAddr string, bindPort uint32) {
	keys := make([]string, 0, 4)
	addKey := func(k string) {
		n := strings.ToLower(strings.TrimSpace(k))
		if n == "" {
			return
		}
		for _, existing := range keys {
			if existing == n {
				return
			}
		}
		keys = append(keys, n)
	}
	if bindAddr != "" {
		addKey(net.JoinHostPort(bindAddr, strconv.Itoa(int(bindPort))))
		addKey(bindAddr)
	}
	addKey(user)
	addKey("*")

	b := &reverseBinding{
		conn:     sconn,
		user:     user,
		bindAddr: bindAddr,
		bindPort: bindPort,
		keys:     keys,
	}
	rs.mu.Lock()
	for _, k := range keys {
		rs.bindings[k] = b
	}
	rs.mu.Unlock()
}

func (rs *reverseServerTransport) cancelBinding(sconn *xssh.ServerConn, bindAddr string, bindPort uint32) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for k, b := range rs.bindings {
		if b.conn == sconn && b.bindAddr == bindAddr && (bindPort == 0 || b.bindPort == bindPort) {
			delete(rs.bindings, k)
		}
	}
}

func (rs *reverseServerTransport) removeConnBindings(sconn *xssh.ServerConn) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	delete(rs.allConns, sconn)
	for k, b := range rs.bindings {
		if b.conn == sconn {
			delete(rs.bindings, k)
		}
	}
}

func (rs *reverseServerTransport) lookupBinding(opts nxtransport.DialOptions) *reverseBinding {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	candidates := []string{opts.Target, opts.EndpointKey, rs.cfg.Target, "*"}
	for _, c := range candidates {
		k := strings.ToLower(strings.TrimSpace(c))
		if k == "" {
			continue
		}
		if b, ok := rs.bindings[k]; ok {
			return b
		}
	}
	return nil
}

// DialStream opens a forwarded-tcpip channel into an active reverse-connected inner SSH client.
func (rs *reverseServerTransport) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	b := rs.lookupBinding(opts)
	if b == nil {
		return nil, errors.New("ext/ssh: no active reverse ssh client registered for target")
	}
	payload := xssh.Marshal(forwardedTCPIPPayload{
		ConnectedAddr: b.bindAddr,
		ConnectedPort: b.bindPort,
		OriginAddr:    "127.0.0.1",
		OriginPort:    1,
	})

	type openRes struct {
		ch   xssh.Channel
		reqs <-chan *xssh.Request
		err  error
	}
	done := make(chan struct{})
	defer close(done)
	resCh := make(chan openRes)
	go func() {
		ch, reqs, err := b.conn.OpenChannel("forwarded-tcpip", payload)
		select {
		case resCh <- openRes{ch: ch, reqs: reqs, err: err}:
		case <-done:
			if ch != nil {
				_ = ch.Close()
				go xssh.DiscardRequests(reqs)
			}
		}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		if res.err != nil {
			return nil, fmt.Errorf("ext/ssh: open forwarded-tcpip channel: %w", res.err)
		}
		go xssh.DiscardRequests(res.reqs)
		localAddr := staticAddr{network: "ssh", value: rs.ListenAddr()}
		remoteAddr := b.conn.RemoteAddr()
		conn := newSSHChannelConn(res.ch, localAddr, remoteAddr)
		return nxtransport.WrapConnWithMeta(conn, nxtransport.StreamPathMeta{
			PathType:      "ssh_reverse",
			PathTransport: "ssh",
			PeerAddr:      remoteAddr.String(),
		}), nil
	}
}

func (rs *reverseServerTransport) ListenStream(_ context.Context, _ nxtransport.ListenOptions) (net.Listener, error) {
	return nil, errors.New("ext/ssh: ssh_reverse_server is the dialing ingress side; use ssh_reverse_client to listen")
}

func (rs *reverseServerTransport) Close() error {
	rs.closeOnce.Do(func() {
		rs.cancel()
		if rs.ln != nil {
			_ = rs.ln.Close()
		}
		rs.mu.Lock()
		for sc := range rs.allConns {
			_ = sc.Close()
		}
		rs.mu.Unlock()
		rs.wg.Wait()
	})
	return nil
}

// reverseClientTransport implements the inner NAT agent side of reverse SSH NAT traversal.
// It dials outbound to an SSH server (Nexxara ssh_reverse_server or stock OpenSSH sshd),
// requests tcpip-forward, and serves incoming forwarded-tcpip streams via ListenStream with
// automatic keepalive + exponential-backoff reconnect.
type reverseClientTransport struct {
	ctx       context.Context
	cancel    context.CancelFunc
	baseDir   string
	cfg       *model.SSHTransportConfig
	clientCfg *xssh.ClientConfig

	mu       sync.Mutex
	closers  []*endpointChanListener
	wg       sync.WaitGroup
	closeOne sync.Once
}

func newReverseClientTransport(ctx context.Context, baseDir string, cfg *model.SSHTransportConfig) (*reverseClientTransport, error) {
	if err := cfg.Validate("ssh_reverse_client"); err != nil {
		return nil, err
	}
	clientCfg, err := buildSSHClientConfig(baseDir, cfg)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	cp := *cfg
	return &reverseClientTransport{
		ctx:       runCtx,
		cancel:    cancel,
		baseDir:   baseDir,
		cfg:       &cp,
		clientCfg: clientCfg,
	}, nil
}

func (rc *reverseClientTransport) DialStream(_ context.Context, _ nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	return nil, errors.New("ext/ssh: ssh_reverse_client is the listening inner side; use ssh_reverse_server to dial")
}

func (rc *reverseClientTransport) resolveRemoteBind(opts nxtransport.ListenOptions) string {
	for _, cand := range []string{rc.cfg.RemoteBind, rc.cfg.Target, opts.EndpointKey} {
		s := strings.TrimSpace(cand)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err == nil {
			return s
		}
		return net.JoinHostPort(s, "0")
	}
	return "127.0.0.1:0"
}

// ListenStream establishes a resilient, auto-reconnecting tcpip-forward listener on the remote SSH server.
func (rc *reverseClientTransport) ListenStream(_ context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	if rc.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	remoteBind := rc.resolveRemoteBind(opts)
	lnCtx, lnCancel := context.WithCancel(rc.ctx)
	epLn := newEndpointChanListener(staticAddr{network: "ssh-reverse", value: remoteBind}, lnCancel)

	rc.mu.Lock()
	rc.closers = append(rc.closers, epLn)
	rc.mu.Unlock()

	rc.wg.Add(1)
	go rc.maintainReverseListener(lnCtx, epLn, remoteBind)
	return epLn, nil
}

func (rc *reverseClientTransport) maintainReverseListener(ctx context.Context, epLn *endpointChanListener, remoteBind string) {
	defer rc.wg.Done()
	backoff := 300 * time.Millisecond
	const maxBackoff = 10 * time.Second
	addr := strings.TrimSpace(rc.cfg.Addr)
	interval, maxMissed := effectiveKeepAlive(rc.cfg)

	for {
		if ctx.Err() != nil {
			return
		}
		dCtx, dCancel := context.WithTimeout(ctx, effectiveDialTimeout(rc.cfg))
		cli, err := dialSSHClient(dCtx, addr, rc.clientCfg, rc.cfg.MPTCP)
		dCancel()
		if err != nil {
			slog.Debug("ssh reverse client dial failed", "component", "ssh", "addr", addr, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		rLn, err := cli.Listen("tcp", remoteBind)
		if err != nil {
			_ = cli.Close()
			slog.Warn("ssh reverse tcpip-forward failed", "component", "ssh", "addr", addr, "remoteBind", remoteBind, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		// Reset backoff on healthy registration.
		backoff = 300 * time.Millisecond
		kaCtx, kaCancel := context.WithCancel(ctx)
		go runSSHKeepAlive(kaCtx, cli, interval, maxMissed)
		stopWatch := context.AfterFunc(ctx, func() {
			_ = rLn.Close()
			_ = cli.Close()
		})

		for {
			conn, aerr := rLn.Accept()
			if aerr != nil {
				break
			}
			wrapped := nxtransport.WrapConnWithMeta(conn, nxtransport.StreamPathMeta{
				PathType:      "ssh_reverse",
				PathTransport: "ssh",
				PeerAddr:      addr,
			})
			if !epLn.enqueue(wrapped) {
				_ = wrapped.Close()
				break
			}
		}

		stopWatch()
		kaCancel()
		_ = rLn.Close()
		_ = cli.Close()
		if !sleepCtx(ctx, 200*time.Millisecond) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (rc *reverseClientTransport) Close() error {
	rc.closeOne.Do(func() {
		rc.cancel()
		rc.mu.Lock()
		lns := append([]*endpointChanListener(nil), rc.closers...)
		rc.mu.Unlock()
		for _, ln := range lns {
			_ = ln.Close()
		}
		rc.wg.Wait()
	})
	return nil
}
