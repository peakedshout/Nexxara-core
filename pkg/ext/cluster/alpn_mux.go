package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const (
	alpnCluster = clusterALPN       // "nexxara-cluster/1"
	alpnProbe   = "nexxara-probe/1" // Independent NAT address reflection probe
	alpnRelay   = "nexxara-relay/1" // Independent E2EE relay bridge connection
	alpnData    = "nexxara-data/1"  // Independent direct/P2P data-plane connection
)

// DataConnHandler receives authenticated independent ALPN nexxara-data/1 connections.
type DataConnHandler func(conn net.Conn, peerID string)

type chanListener struct {
	addr     net.Addr
	acceptCh chan net.Conn
	done     chan struct{}
	mu       sync.RWMutex
	closed   bool
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:     addr,
		acceptCh: make(chan net.Conn, 64),
		done:     make(chan struct{}),
	}
}

func (l *chanListener) enqueue(conn net.Conn) {
	l.mu.RLock()
	if l.closed {
		l.mu.RUnlock()
		_ = conn.Close()
		return
	}
	select {
	case l.acceptCh <- conn:
		l.mu.RUnlock()
	case <-l.done:
		l.mu.RUnlock()
		_ = conn.Close()
	default:
		l.mu.RUnlock()
		_ = conn.Close()
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()
	for {
		select {
		case c := <-l.acceptCh:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *chanListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

// quicStreamNetConn wraps a single bidirectional QUIC stream as a standard net.Conn.
type quicStreamNetConn struct {
	conn      *quic.Conn
	stream    *quic.Stream
	closeOnce sync.Once
}

func (q *quicStreamNetConn) Read(p []byte) (int, error)         { return q.stream.Read(p) }
func (q *quicStreamNetConn) Write(p []byte) (int, error)        { return q.stream.Write(p) }
func (q *quicStreamNetConn) LocalAddr() net.Addr                { return q.conn.LocalAddr() }
func (q *quicStreamNetConn) RemoteAddr() net.Addr               { return q.conn.RemoteAddr() }
func (q *quicStreamNetConn) SetDeadline(t time.Time) error      { return q.stream.SetDeadline(t) }
func (q *quicStreamNetConn) SetReadDeadline(t time.Time) error  { return q.stream.SetReadDeadline(t) }
func (q *quicStreamNetConn) SetWriteDeadline(t time.Time) error { return q.stream.SetWriteDeadline(t) }
func (q *quicStreamNetConn) CloseWrite() error                  { return q.stream.Close() }

func (q *quicStreamNetConn) Close() error {
	var err error
	q.closeOnce.Do(func() {
		_ = q.stream.Close()
		err = q.conn.CloseWithError(0, "closed")
	})
	return err
}

func clusterQuicConfig() *quic.Config {
	return clusterQuicConfigFor(model.ResolveClusterMuxConfig(nil))
}

func clusterQuicConfigFor(lim model.ClusterMuxLimits) *quic.Config {
	eff := model.NormalizeClusterMuxLimits(&lim)
	maxStreams := int64(eff.QuicMaxStreams)
	if maxStreams < 1 {
		maxStreams = 1
	}
	maxUni := maxStreams / 2
	if maxUni < 16 {
		maxUni = 16
	}
	return &quic.Config{
		KeepAlivePeriod:            5 * time.Second,
		MaxIdleTimeout:             25 * time.Second,
		MaxIncomingStreams:         maxStreams,
		MaxIncomingUniStreams:      maxUni,
		MaxStreamReceiveWindow:     uint64(eff.StreamBufferKB) << 10,
		MaxConnectionReceiveWindow: uint64(eff.SessionBufferKB) << 10,
	}
}

func (f *FederationDriver) enabledServerALPNs() []string {
	alpns := []string{alpnCluster}
	if !f.localMuxLimits().Disabled {
		alpns = append(alpns, alpnDataMux)
	}
	alpns = append(alpns, alpnData)
	if f.hasSignalCapability() {
		alpns = append(alpns, alpnProbe)
	}
	if f.hasRelayCapability() {
		alpns = append(alpns, alpnRelay)
	}
	return alpns
}

func (f *FederationDriver) buildClusterServerTLS(nextProtos []string) (*tls.Config, error) {
	serverTLS, err := f.id.ServerTLSConfig(nil, nextProtos)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: server tls config: %w", err)
	}
	origVerify := serverTLS.VerifyPeerCertificate
	serverTLS.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if origVerify != nil {
			if err := origVerify(rawCerts, verifiedChains); err != nil {
				return err
			}
		}
		claims, cerr := identity.VerifyRawCertClaims(rawCerts, f.caCert, f.routes.CRL())
		if cerr != nil {
			return cerr
		}
		if f.routes.IsRevoked(claims.PeerID) {
			return ErrNodeRevoked
		}
		f.setVerifiedClaims(claims)
		f.recordVerifiedSeedCert(claims, rawCerts)
		return nil
	}
	if f.hasEnrollmentSigner() && hasStrFold(nextProtos, alpnCluster) {
		enrollTLS, eerr := f.buildEnrollServerTLS()
		if eerr == nil {
			serverTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if hello != nil && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == alpnEnroll {
					return enrollTLS, nil
				}
				return nil, nil
			}
		}
	}
	return serverTLS, nil
}

func (f *FederationDriver) buildClusterClientTLS(alpn string, capturedPeerID *string) (*tls.Config, error) {
	clientTLS, err := f.id.ClientTLSConfig("", []string{alpn})
	if err != nil {
		return nil, err
	}
	origVerify := clientTLS.VerifyPeerCertificate
	clientTLS.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if origVerify != nil {
			if err := origVerify(rawCerts, verifiedChains); err != nil {
				return err
			}
		}
		claims, perr := identity.VerifyRawCertClaims(rawCerts, f.caCert, f.routes.CRL())
		if perr != nil {
			return perr
		}
		if f.routes.IsRevoked(claims.PeerID) {
			return ErrNodeRevoked
		}
		if capturedPeerID != nil {
			*capturedPeerID = claims.PeerID
		}
		f.setVerifiedClaims(claims)
		f.recordVerifiedSeedCert(claims, rawCerts)
		return nil
	}
	return clientTLS, nil
}

func (f *FederationDriver) recordVerifiedSeedCert(claims *identity.NodeCertClaims, rawCerts [][]byte) {
	if f.caCert == nil || claims == nil || !claims.HasTier(identity.TierSeed) || len(rawCerts) == 0 {
		return
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return
	}
	if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && len(pub) == ed25519.PublicKeySize {
		f.setVerifiedSeedKey(claims.PeerID, pub)
	}
}

func peerIDFromTLSState(state tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	claims, err := identity.ParseNodeCertClaims(state.PeerCertificates[0])
	if err != nil || claims == nil {
		return ""
	}
	return claims.PeerID
}

func (f *FederationDriver) startALPNListeners(clusterChanLn *chanListener) error {
	primaryItems, lastHost, err := f.cfg.ResolvedListenEndpoints()
	if err != nil {
		return fmt.Errorf("ext/cluster: resolve listen endpoints: %w", err)
	}
	if len(primaryItems) == 0 {
		return nil
	}

	var (
		closers      []io.Closer
		controlAddrs []string
		primaryAddr  string
		primaryProto string
	)
	closeAll := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}

	primaryALPNs := f.enabledServerALPNs()
	for _, item := range primaryItems {
		c, advURL, berr := f.bindALPNEndpoint(item, primaryALPNs, clusterChanLn)
		if berr != nil {
			closeAll()
			return berr
		}
		closers = append(closers, c)
		controlAddrs = append(controlAddrs, advURL)
		if primaryAddr == "" {
			primaryProto = item.Listen.Scheme
			primaryAddr = advURL
		}
	}

	var auxProbeURLs []string
	if f.hasSignalCapability() && f.cfg.Capabilities != nil && f.cfg.Capabilities.Signal != nil && len(f.cfg.Capabilities.Signal.AuxProbe) > 0 {
		auxItems, _, aerr := model.ResolveListenEndpoints(f.cfg.Capabilities.Signal.AuxProbe, lastHost)
		if aerr != nil {
			closeAll()
			return fmt.Errorf("ext/cluster: resolve auxProbe endpoints: %w", aerr)
		}
		for _, item := range auxItems {
			c, advURL, berr := f.bindALPNEndpoint(item, []string{alpnProbe}, nil)
			if berr != nil {
				closeAll()
				return berr
			}
			closers = append(closers, c)
			auxProbeURLs = append(auxProbeURLs, advURL)
		}
	}

	var relayURLs []string
	if f.hasRelayCapability() {
		if f.cfg.Capabilities != nil && f.cfg.Capabilities.Relay != nil && len(f.cfg.Capabilities.Relay.Listen) > 0 {
			relItems, _, rerr := model.ResolveListenEndpoints(f.cfg.Capabilities.Relay.Listen, lastHost)
			if rerr != nil {
				closeAll()
				return fmt.Errorf("ext/cluster: resolve relay listen endpoints: %w", rerr)
			}
			for _, item := range relItems {
				c, advURL, berr := f.bindALPNEndpoint(item, []string{alpnRelay}, nil)
				if berr != nil {
					closeAll()
					return berr
				}
				closers = append(closers, c)
				relayURLs = append(relayURLs, advURL)
			}
		} else {
			// Default: reuse primary cluster ports via independent ALPN nexxara-relay/1 connections.
			relayURLs = append([]string(nil), controlAddrs...)
		}
	}

	_ = primaryProto
	f.lnMu.Lock()
	f.extraClosers = append(f.extraClosers, closers...)
	f.controlAddr = primaryAddr
	f.controlAddrs = controlAddrs
	f.auxProbeURLs = auxProbeURLs
	f.relayURLs = relayURLs
	f.lnMu.Unlock()
	return nil
}

func resolveAdvertisedURL(item model.ResolvedListenEndpoint, actualAddr net.Addr) string {
	boundHostPort := actualAddr.String()
	_, boundPortStr, _ := net.SplitHostPort(boundHostPort)
	boundPortNum, _ := strconv.Atoi(boundPortStr)
	port := item.Advertise.Port
	if port == 0 && boundPortNum > 0 {
		port = uint16(boundPortNum)
	}
	host := item.Advertise.Host
	if item.WildcardNoAdvertise {
		if h, _, err := net.SplitHostPort(boundHostPort); err == nil && h != "" {
			host = h
		}
	}
	return model.FormatEndpointURL(item.Advertise.Scheme, host, port, item.Advertise.Path)
}

func (f *FederationDriver) bindALPNEndpoint(item model.ResolvedListenEndpoint, alpns []string, clusterChanLn *chanListener) (io.Closer, string, error) {
	serverTLS, err := f.buildClusterServerTLS(alpns)
	if err != nil {
		return nil, "", err
	}

	switch item.Listen.Scheme {
	case "tcp":
		var lc net.ListenConfig
		lc.SetMultipathTCP(f.mptcpEnabled())
		rawLn, lerr := lc.Listen(f.ctx, "tcp", item.Listen.HostPort())
		if lerr != nil {
			return nil, "", fmt.Errorf("ext/cluster: listen tcp %s: %w", item.Listen.HostPort(), lerr)
		}
		advURL := resolveAdvertisedURL(item, rawLn.Addr())
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.serveTCPALPNLoop(rawLn, serverTLS, clusterChanLn)
		}()
		return rawLn, advURL, nil

	case "udp":
		qLn, lerr := quic.ListenAddr(item.Listen.HostPort(), serverTLS, clusterQuicConfigFor(f.localMuxLimits()))
		if lerr != nil {
			return nil, "", fmt.Errorf("ext/cluster: listen quic %s: %w", item.Listen.HostPort(), lerr)
		}
		advURL := resolveAdvertisedURL(item, qLn.Addr())
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.serveQUICALPNLoop(qLn, clusterChanLn)
		}()
		return qLn, advURL, nil

	default:
		return nil, "", fmt.Errorf("ext/cluster: unsupported cluster listen scheme %q", item.Listen.Scheme)
	}
}

func (f *FederationDriver) serveTCPALPNLoop(rawLn net.Listener, serverTLS *tls.Config, clusterChanLn *chanListener) {
	for {
		rawConn, err := rawLn.Accept()
		if err != nil {
			return
		}
		go func(rc net.Conn) {
			tlsConn := tls.Server(rc, serverTLS)
			hCtx, cancel := context.WithTimeout(f.ctx, defaultControlDialTimeout)
			err := tlsConn.HandshakeContext(hCtx)
			cancel()
			if err != nil {
				_ = tlsConn.Close()
				return
			}
			state := tlsConn.ConnectionState()
			peerID := peerIDFromTLSState(state)
			f.dispatchALPNConn(state.NegotiatedProtocol, "tcp", tlsConn, peerID, clusterChanLn)
		}(rawConn)
	}
}

func (f *FederationDriver) serveQUICALPNLoop(qLn *quic.Listener, clusterChanLn *chanListener) {
	for {
		qconn, err := qLn.Accept(f.ctx)
		if err != nil {
			return
		}
		go func(qc *quic.Conn) {
			state := qc.ConnectionState().TLS
			proto := state.NegotiatedProtocol
			peerID := peerIDFromTLSState(state)
			if proto == alpnData && f.dataBus != nil {
				if peerID != "" && f.routes.IsRevoked(peerID) {
					_ = qc.CloseWithError(1, "peer revoked")
					return
				}
				f.dataBus.serveIncomingQuicDataConn(qc, nil, nil, peerID, "direct", f.negotiateDirectMux(peerID, nil), nil)
				return
			}
			sCtx, cancel := context.WithTimeout(f.ctx, defaultControlDialTimeout)
			stream, serr := qc.AcceptStream(sCtx)
			cancel()
			if serr != nil {
				_ = qc.CloseWithError(1, "accept stream failed")
				return
			}
			nc := &quicStreamNetConn{conn: qc, stream: stream}
			f.dispatchALPNConn(proto, "udp", nc, peerID, clusterChanLn)
		}(qconn)
	}
}

func (f *FederationDriver) dispatchALPNConn(alpn, transportProto string, conn net.Conn, peerID string, clusterChanLn *chanListener) {
	if alpn == alpnEnroll {
		f.handleEnrollConn(conn)
		return
	}
	if peerID != "" && f.routes.IsRevoked(peerID) {
		_ = conn.Close()
		return
	}
	switch alpn {
	case alpnCluster:
		if clusterChanLn == nil {
			_ = conn.Close()
			return
		}
		if peerID != "" {
			conn = &verifiedPeerConn{Conn: conn, peerID: peerID}
		}
		clusterChanLn.enqueue(conn)
	case alpnProbe:
		if !f.hasSignalCapability() {
			_ = conn.Close()
			return
		}
		if peerID != "" {
			if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
				Scope:      "signal",
				PeerID:     peerID,
				RemoteAddr: conn.RemoteAddr().String(),
			}); !dec.Allowed {
				_ = conn.Close()
				return
			}
		}
		f.handleProbeConn(conn, peerID, transportProto)
	case alpnRelay:
		if !f.hasRelayCapability() {
			_ = conn.Close()
			return
		}
		if peerID != "" {
			if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
				Scope:      "relay",
				PeerID:     peerID,
				RemoteAddr: conn.RemoteAddr().String(),
			}); !dec.Allowed {
				_ = conn.Close()
				return
			}
		}
		f.handleRelayConn(conn, peerID, transportProto)
	case alpnDataMux:
		if f.dataBus == nil {
			_ = conn.Close()
			return
		}
		f.dataBus.serveIncomingSmuxConn(conn, peerID, "direct", "tcp", "", f.negotiateDirectMux(peerID, nil), nil)
	case alpnData:
		f.dataHandlerMu.RLock()
		h := f.dataConnHandler
		f.dataHandlerMu.RUnlock()
		if h == nil {
			_ = conn.Close()
			return
		}
		h(conn, peerID)
	default:
		_ = conn.Close()
	}
}

type verifiedPeerConn struct {
	net.Conn
	peerID string
}

func (c *verifiedPeerConn) VerifiedPeerID() string {
	return c.peerID
}
