package cluster

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func (f *FederationDriver) mptcpEnabled() bool {
	return f != nil && f.cfg != nil && f.cfg.MPTCP
}

func (f *FederationDriver) newTCPDialer(timeout time.Duration, enableMPTCP bool) *net.Dialer {
	nd := &net.Dialer{Timeout: timeout}
	nd.SetMultipathTCP(enableMPTCP)
	return nd
}

// dialEndpointConn establishes an authenticated TLS 1.3 (TCP) or QUIC (UDP) connection
// negotiating the requested ALPN protocol. Optional localAddr + reusePort support dual-port
// NAT mapping probes from a shared local source port.
func (f *FederationDriver) dialEndpointConn(ctx context.Context, rawAddr, alpn, localAddr string, reusePort bool) (net.Conn, string, error) {
	if err := f.checkDialFilter(rawAddr); err != nil {
		return nil, "", err
	}
	u, err := model.NormalizeEndpointURL(rawAddr, "tcp")
	if err != nil {
		return nil, "", err
	}
	// Also test host:port against dialFilter so legacy bare-address filters match URL targets.
	if u.HostPort() != rawAddr {
		if err := f.checkDialFilter(u.HostPort()); err != nil {
			return nil, "", err
		}
	}

	var verifiedPeerID string
	clientTLS, err := f.buildClusterClientTLS(alpn, &verifiedPeerID)
	if err != nil {
		return nil, "", err
	}

	switch u.Scheme {
	case "tcp":
		// Keep NAT probes and SO_REUSEPORT dials on plain TCP so port-mapping reflection stays deterministic.
		nd := f.newTCPDialer(defaultControlDialTimeout, f.mptcpEnabled() && !reusePort && alpn != alpnProbe)
		if localAddr != "" {
			la, lerr := net.ResolveTCPAddr("tcp", localAddr)
			if lerr != nil {
				return nil, "", lerr
			}
			nd.LocalAddr = la
		}
		if reusePort {
			nd.Control = reusePortSocketControl
		}
		d := &tls.Dialer{NetDialer: nd, Config: clientTLS}
		conn, derr := d.DialContext(ctx, "tcp", u.HostPort())
		if derr != nil {
			return nil, "", derr
		}
		if verifiedPeerID == "" {
			if tc, ok := conn.(*tls.Conn); ok {
				verifiedPeerID = peerIDFromTLSState(tc.ConnectionState())
			}
		}
		return conn, verifiedPeerID, nil

	case "udp":
		var (
			qconn *quic.Conn
			derr  error
		)
		if localAddr != "" {
			la, lerr := net.ResolveUDPAddr("udp", localAddr)
			if lerr != nil {
				return nil, "", lerr
			}
			pc, perr := net.ListenUDP("udp", la)
			if perr != nil {
				return nil, "", perr
			}
			ra, rerr := net.ResolveUDPAddr("udp", u.HostPort())
			if rerr != nil {
				_ = pc.Close()
				return nil, "", rerr
			}
			tr := &quic.Transport{Conn: pc}
			qconn, derr = tr.Dial(ctx, ra, clientTLS, clusterQuicConfig())
			if derr != nil {
				_ = tr.Close()
				_ = pc.Close()
				return nil, "", derr
			}
			stream, serr := qconn.OpenStreamSync(ctx)
			if serr != nil {
				_ = qconn.CloseWithError(1, "open stream failed")
				_ = tr.Close()
				_ = pc.Close()
				return nil, "", serr
			}
			if verifiedPeerID == "" {
				verifiedPeerID = peerIDFromTLSState(qconn.ConnectionState().TLS)
			}
			return &ownedUDPQuicConn{
				quicStreamNetConn: quicStreamNetConn{conn: qconn, stream: stream},
				tr:                tr,
				pc:                pc,
			}, verifiedPeerID, nil
		}

		qconn, derr = quic.DialAddr(ctx, u.HostPort(), clientTLS, clusterQuicConfig())
		if derr != nil {
			return nil, "", derr
		}
		stream, serr := qconn.OpenStreamSync(ctx)
		if serr != nil {
			_ = qconn.CloseWithError(1, "open stream failed")
			return nil, "", serr
		}
		if verifiedPeerID == "" {
			verifiedPeerID = peerIDFromTLSState(qconn.ConnectionState().TLS)
		}
		return &quicStreamNetConn{conn: qconn, stream: stream}, verifiedPeerID, nil

	default:
		return nil, "", fmt.Errorf("ext/cluster: unsupported dial scheme %q in %q", u.Scheme, rawAddr)
	}
}

type ownedUDPQuicConn struct {
	quicStreamNetConn
	tr   *quic.Transport
	pc   net.PacketConn
	once sync.Once
}

func (o *ownedUDPQuicConn) Close() error {
	var err error
	o.once.Do(func() {
		err = o.quicStreamNetConn.Close()
		if o.tr != nil {
			_ = o.tr.Close()
		}
		if o.pc != nil {
			_ = o.pc.Close()
		}
	})
	return err
}

// dialDirectMuxSession opens a direct data-plane session to rawAddr honoring negotiated mux limits:
//   - udp:// dials QUIC (ALPN nexxara-data/1); returns a pooled QuicMuxSession when mux is enabled,
//     or a single-stream non-pooled quicStreamNetConn when lim.Disabled is true.
//   - tcp:// dials TLS 1.3 offering [nexxara-data-mux/1, nexxara-data/1] when mux is enabled (or
//     strictly [nexxara-data/1] when lim.Disabled is true).
func (f *FederationDriver) dialDirectMuxSession(ctx context.Context, rawAddr, targetPeerID string, lim model.ClusterMuxLimits) (dataMuxSession, net.Conn, string, error) {
	if err := f.checkDialFilter(rawAddr); err != nil {
		return nil, nil, "", err
	}
	u, err := model.NormalizeEndpointURL(rawAddr, "tcp")
	if err != nil {
		return nil, nil, "", err
	}
	if u.HostPort() != rawAddr {
		if err := f.checkDialFilter(u.HostPort()); err != nil {
			return nil, nil, "", err
		}
	}

	eff := model.NormalizeClusterMuxLimits(&lim)
	var verifiedPeerID string
	switch u.Scheme {
	case "udp":
		clientTLS, err := f.buildClusterClientTLS(alpnData, &verifiedPeerID)
		if err != nil {
			return nil, nil, "", err
		}
		qconn, err := quic.DialAddr(ctx, u.HostPort(), clientTLS, clusterQuicConfigFor(eff))
		if err != nil {
			return nil, nil, "", err
		}
		if verifiedPeerID == "" {
			verifiedPeerID = peerIDFromTLSState(qconn.ConnectionState().TLS)
		}
		if targetPeerID != "" && verifiedPeerID != "" && verifiedPeerID != targetPeerID {
			_ = qconn.CloseWithError(1, "peer mismatch")
			return nil, nil, "", fmt.Errorf("cluster data: direct peer mismatch got %s want %s", verifiedPeerID, targetPeerID)
		}
		pid := targetPeerID
		if pid == "" {
			pid = verifiedPeerID
		}
		if eff.Disabled {
			st, serr := qconn.OpenStreamSync(ctx)
			if serr != nil {
				_ = qconn.CloseWithError(1, "open stream failed")
				return nil, nil, "", serr
			}
			return nil, &quicStreamNetConn{conn: qconn, stream: st}, "quic", nil
		}
		return newQuicMuxSession(pid, "direct", qconn, nil, nil, eff), nil, "quic", nil

	case "tcp":
		alpns := []string{alpnDataMux, alpnData}
		if eff.Disabled {
			alpns = []string{alpnData}
		}
		clientTLS, err := f.buildClusterClientTLSProtos(alpns, &verifiedPeerID)
		if err != nil {
			return nil, nil, "", err
		}
		nd := f.newTCPDialer(defaultControlDialTimeout, f.mptcpEnabled())
		d := &tls.Dialer{NetDialer: nd, Config: clientTLS}
		conn, err := d.DialContext(ctx, "tcp", u.HostPort())
		if err != nil {
			return nil, nil, "", err
		}
		tc, _ := conn.(*tls.Conn)
		var negProto string
		if tc != nil {
			st := tc.ConnectionState()
			negProto = st.NegotiatedProtocol
			if verifiedPeerID == "" {
				verifiedPeerID = peerIDFromTLSState(st)
			}
		}
		if targetPeerID != "" && verifiedPeerID != "" && verifiedPeerID != targetPeerID {
			_ = conn.Close()
			return nil, nil, "", fmt.Errorf("cluster data: direct peer mismatch got %s want %s", verifiedPeerID, targetPeerID)
		}
		pid := targetPeerID
		if pid == "" {
			pid = verifiedPeerID
		}
		if !eff.Disabled && negProto == alpnDataMux {
			sess, serr := newSmuxClientSession(pid, "direct", "tcp", "", conn, eff)
			if serr != nil {
				_ = conn.Close()
				return nil, nil, "", serr
			}
			return sess, nil, "tcp", nil
		}
		return nil, conn, "tcp", nil

	default:
		return nil, nil, "", fmt.Errorf("ext/cluster: unsupported dial scheme %q in %q", u.Scheme, rawAddr)
	}
}

// normalizeSupportedProtocols extracts the supported cluster dial schemes in deterministic preference order.
func normalizeSupportedProtocols(addrs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range addrs {
		u, err := model.NormalizeEndpointURL(a, "tcp")
		if err != nil {
			continue
		}
		if !seen[u.Scheme] {
			seen[u.Scheme] = true
			out = append(out, u.Scheme)
		}
	}
	// Deterministic preference order: udp before tcp when dual-stack.
	if seen["udp"] && seen["tcp"] {
		return []string{"udp", "tcp"}
	}
	return out
}
