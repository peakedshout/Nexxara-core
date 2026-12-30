package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// directTCPIPPayload follows RFC 4254 section 7.2 for "direct-tcpip" channels.
type directTCPIPPayload struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

// forwardTransport implements bidirectional SSH direct-tcpip transport:
//   - DialStream: dials a remote SSH server (stock sshd or Nexxara ssh_forward) and opens
//     multiplexed direct-tcpip channels over a keepalive-monitored, auto-reconnecting SSH session.
//   - ListenStream: runs an embedded forwarding-only SSH server (rejecting all shell/exec channels)
//     accepting direct-tcpip channels from stock ssh -L/-D clients or Nexxara ssh_forward clients.
type forwardTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	baseDir string
	cfg     *model.SSHTransportConfig

	// Client state (lazy dial + auto-reconnect on drop).
	clientMu     sync.Mutex
	clientCfg    *xssh.ClientConfig
	client       *xssh.Client
	clientCancel context.CancelFunc

	// Server state (lazy listen shared across all endpoint listeners).
	srvMu     sync.RWMutex
	srvLn     net.Listener
	srvCfg    *xssh.ServerConfig
	srvHostFP string
	listeners map[string]*endpointChanListener
	srvConns  map[*xssh.ServerConn]struct{}

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newForwardTransport(ctx context.Context, baseDir string, cfg *model.SSHTransportConfig) (*forwardTransport, error) {
	if err := cfg.Validate("ssh_forward"); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	cp := *cfg
	return &forwardTransport{
		ctx:       runCtx,
		cancel:    cancel,
		baseDir:   baseDir,
		cfg:       &cp,
		listeners: make(map[string]*endpointChanListener),
		srvConns:  make(map[*xssh.ServerConn]struct{}),
	}, nil
}

// ListenAddr returns the bound local SSH server address when ListenStream is active.
func (t *forwardTransport) ListenAddr() string {
	t.srvMu.RLock()
	defer t.srvMu.RUnlock()
	if t.srvLn == nil {
		return ""
	}
	return t.srvLn.Addr().String()
}

// HostKeyFingerprint returns the active embedded SSH server's SHA256 host key fingerprint.
func (t *forwardTransport) HostKeyFingerprint() string {
	t.srvMu.RLock()
	defer t.srvMu.RUnlock()
	return t.srvHostFP
}

func (t *forwardTransport) resolveDialTarget(opts nxtransport.DialOptions) string {
	for _, cand := range []string{opts.Target, t.cfg.Target, opts.EndpointKey} {
		if strings.TrimSpace(cand) != "" {
			return normalizeDirectTCPIPAddr(cand)
		}
	}
	return normalizeDirectTCPIPAddr("")
}

func (t *forwardTransport) getOrDialClient(ctx context.Context, replaceIf *xssh.Client) (*xssh.Client, error) {
	t.clientMu.Lock()
	defer t.clientMu.Unlock()

	if t.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	addr := strings.TrimSpace(t.cfg.Addr)
	if addr == "" {
		return nil, errors.New("ext/ssh: ssh_forward client requires ssh.addr")
	}
	if t.clientCfg == nil {
		cc, err := buildSSHClientConfig(t.baseDir, t.cfg)
		if err != nil {
			return nil, err
		}
		t.clientCfg = cc
	}
	// Only tear down the cached session if it is still the exact broken client observed by the
	// caller; this prevents concurrent dial failures from killing a freshly-reconnected session.
	if replaceIf != nil && t.client == replaceIf {
		if t.clientCancel != nil {
			t.clientCancel()
			t.clientCancel = nil
		}
		_ = t.client.Close()
		t.client = nil
	}
	if t.client != nil {
		return t.client, nil
	}

	cli, err := dialSSHClient(ctx, addr, t.clientCfg, t.cfg.MPTCP)
	if err != nil {
		return nil, fmt.Errorf("ext/ssh: dial %s: %w", addr, err)
	}
	kaCtx, kaCancel := context.WithCancel(t.ctx)
	t.client = cli
	t.clientCancel = kaCancel

	interval, maxMissed := effectiveKeepAlive(t.cfg)
	t.wg.Add(1)
	go func(c *xssh.Client, cCtx context.Context) {
		defer t.wg.Done()
		runSSHKeepAlive(cCtx, c, interval, maxMissed)
	}(cli, kaCtx)
	t.wg.Add(1)
	go func(c *xssh.Client, cancelFn context.CancelFunc) {
		defer t.wg.Done()
		_ = c.Wait()
		cancelFn()
		t.clientMu.Lock()
		if t.client == c {
			t.client = nil
			t.clientCancel = nil
		}
		t.clientMu.Unlock()
	}(cli, kaCancel)
	return cli, nil
}

// DialStream opens a multiplexed SSH direct-tcpip channel to the target, retrying once with a
// fresh SSH TCP session only when the underlying SSH transport itself failed (never on channel-level
// refusals such as *xssh.OpenChannelError or caller cancellation).
func (t *forwardTransport) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	target := t.resolveDialTarget(opts)
	cli, err := t.getOrDialClient(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn, err := cli.DialContext(ctx, "tcp", target)
	if err != nil {
		var openErr *xssh.OpenChannelError
		if errors.As(err, &openErr) || ctx.Err() != nil {
			return nil, fmt.Errorf("ext/ssh: open direct-tcpip %s: %w", target, err)
		}
		// Retry once on a fresh SSH connection in case the cached TCP link dropped.
		cli2, err2 := t.getOrDialClient(ctx, cli)
		if err2 != nil {
			return nil, fmt.Errorf("ext/ssh: open direct-tcpip %s: %w (reconnect failed: %v)", target, err, err2)
		}
		conn, err = cli2.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: open direct-tcpip %s: %w", target, err)
		}
	}
	return nxtransport.WrapConnWithMeta(conn, nxtransport.StreamPathMeta{
		PathType:      "ssh_forward",
		PathTransport: "ssh",
		PeerAddr:      strings.TrimSpace(t.cfg.Addr),
	}), nil
}

func (t *forwardTransport) ensureServerLocked() error {
	if t.srvLn != nil {
		return nil
	}
	bindAddr := strings.TrimSpace(t.cfg.ListenAddr)
	if bindAddr == "" {
		bindAddr = strings.TrimSpace(t.cfg.Addr)
	}
	if bindAddr == "" {
		return errors.New("ext/ssh: ssh_forward server requires ssh.listenAddr (or ssh.addr)")
	}
	srvCfg, fp, err := buildSSHServerConfig(t.baseDir, t.cfg)
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	lc.SetMultipathTCP(t.cfg.MPTCP)
	ln, err := lc.Listen(t.ctx, "tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("ext/ssh: listen %s: %w", bindAddr, err)
	}
	t.srvCfg = srvCfg
	t.srvHostFP = fp
	t.srvLn = ln
	t.wg.Add(1)
	go t.acceptServerLoop(ln, srvCfg)
	return nil
}

// ListenStream registers an inbound listener for incoming SSH direct-tcpip channels matching
// opts.EndpointKey (or wildcard ""/"*").
func (t *forwardTransport) ListenStream(_ context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	t.srvMu.Lock()
	defer t.srvMu.Unlock()
	if t.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := t.ensureServerLocked(); err != nil {
		return nil, err
	}
	key := normalizeListenerKey(opts.EndpointKey)
	if _, exists := t.listeners[key]; exists {
		return nil, fmt.Errorf("ext/ssh: listener already registered for endpoint %q", key)
	}
	lnAddr := t.srvLn.Addr()
	var epLn *endpointChanListener
	epLn = newEndpointChanListener(lnAddr, func() {
		t.srvMu.Lock()
		if cur, ok := t.listeners[key]; ok && cur == epLn {
			delete(t.listeners, key)
		}
		t.srvMu.Unlock()
	})
	t.listeners[key] = epLn
	return epLn, nil
}

func normalizeListenerKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "*" {
		return ""
	}
	return s
}

func (t *forwardTransport) acceptServerLoop(ln net.Listener, srvCfg *xssh.ServerConfig) {
	defer t.wg.Done()
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			return
		}
		t.wg.Add(1)
		go func(rc net.Conn) {
			defer t.wg.Done()
			t.serveForwardConn(rc, srvCfg)
		}(rawConn)
	}
}

func (t *forwardTransport) serveForwardConn(rawConn net.Conn, srvCfg *xssh.ServerConfig) {
	_ = rawConn.SetDeadline(time.Now().Add(effectiveDialTimeout(t.cfg)))
	sconn, chans, reqs, err := xssh.NewServerConn(rawConn, srvCfg)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	t.srvMu.Lock()
	if t.ctx.Err() != nil {
		t.srvMu.Unlock()
		_ = sconn.Close()
		return
	}
	t.srvConns[sconn] = struct{}{}
	t.srvMu.Unlock()

	defer func() {
		t.srvMu.Lock()
		delete(t.srvConns, sconn)
		t.srvMu.Unlock()
		_ = sconn.Close()
	}()

	go handleForwardingOnlyGlobalReqs(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			// Strictly forbid shell/exec/x11/agent channels to keep attack surface minimal.
			_ = newChan.Reject(xssh.Prohibited, "forwarding-only ssh transport")
			continue
		}
		var payload directTCPIPPayload
		if err := xssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
			_ = newChan.Reject(xssh.ConnectionFailed, "invalid direct-tcpip payload")
			continue
		}
		targetLn := t.matchForwardListener(payload.DestAddr, payload.DestPort)
		if targetLn == nil {
			_ = newChan.Reject(xssh.Prohibited, "no listener registered for target")
			continue
		}
		ch, chanReqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		go xssh.DiscardRequests(chanReqs)
		origAddr := staticAddr{network: "ssh", value: net.JoinHostPort(payload.OriginAddr, strconv.Itoa(int(payload.OriginPort)))}
		if payload.OriginAddr == "" {
			origAddr = staticAddr{network: "ssh", value: sconn.RemoteAddr().String()}
		}
		dstAddr := staticAddr{network: "ssh", value: net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))}
		conn := newSSHChannelConn(ch, dstAddr, origAddr)
		if !targetLn.enqueue(conn) {
			_ = conn.Close()
		}
	}
}

func (t *forwardTransport) matchForwardListener(destAddr string, destPort uint32) *endpointChanListener {
	hostPort := strings.ToLower(net.JoinHostPort(strings.TrimSpace(destAddr), strconv.Itoa(int(destPort))))
	hostOnly := strings.ToLower(strings.TrimSpace(destAddr))

	t.srvMu.RLock()
	defer t.srvMu.RUnlock()
	if ln, ok := t.listeners[hostPort]; ok {
		return ln
	}
	if ln, ok := t.listeners[hostOnly]; ok {
		return ln
	}
	if ln, ok := t.listeners[""]; ok {
		return ln
	}
	if len(t.listeners) == 1 {
		for _, ln := range t.listeners {
			return ln
		}
	}
	return nil
}

func handleForwardingOnlyGlobalReqs(reqs <-chan *xssh.Request) {
	for req := range reqs {
		switch req.Type {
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

func (t *forwardTransport) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		t.clientMu.Lock()
		if t.clientCancel != nil {
			t.clientCancel()
			t.clientCancel = nil
		}
		if t.client != nil {
			_ = t.client.Close()
			t.client = nil
		}
		t.clientMu.Unlock()

		t.srvMu.Lock()
		if t.srvLn != nil {
			_ = t.srvLn.Close()
			t.srvLn = nil
		}
		for sc := range t.srvConns {
			_ = sc.Close()
		}
		lns := make([]*endpointChanListener, 0, len(t.listeners))
		for _, ln := range t.listeners {
			lns = append(lns, ln)
		}
		t.srvMu.Unlock()
		for _, ln := range lns {
			_ = ln.Close()
		}
		t.wg.Wait()
	})
	return nil
}
