package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster/internal/enroll"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const (
	// alpnEnroll is the dedicated ALPN protocol for zero-trust Join Token onboarding
	// over the unified cluster listen port (TCP TLS 1.3 or UDP QUIC).
	alpnEnroll = "nexxara-enroll/1"

	enrollHandshakeTimeout = 10 * time.Second
)

func (f *FederationDriver) hasEnrollmentSigner() bool {
	return f != nil && f.cfg.Tier == model.ClusterTierSeed && f.caSigner != nil && f.caCert != nil
}

func loadSeedCASigner(cfg *model.ClusterConfig, host kernel.HostContext, resolveOpt func(string) (string, error)) (*identity.ClusterCA, error) {
	if cfg == nil {
		return nil, nil
	}
	var caKey, caCert string
	if cfg.Identity != nil {
		caKey = strings.TrimSpace(cfg.Identity.CAKeyPath)
		caCert = strings.TrimSpace(cfg.Identity.CACertPath)
	}
	if host != nil && host.ManagerConfig() != nil {
		if eff := host.ManagerConfig().EffectiveIdentity(); eff != nil {
			if caKey == "" {
				caKey = strings.TrimSpace(eff.CAKeyPath)
			}
			if caCert == "" {
				caCert = strings.TrimSpace(eff.CACertPath)
			}
		}
	}
	if caKey == "" || caCert == "" {
		return nil, nil
	}
	caKeyP, err := resolveOpt(caKey)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: caKeyPath: %w", err)
	}
	caCertP, err := resolveOpt(caCert)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: caCertPath: %w", err)
	}
	ca, err := identity.LoadCA(caCertP, caKeyP)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: load seed CA signer: %w", err)
	}
	return ca, nil
}

// CreateInvite mints a short-lived, CA-fingerprint-pinned Join Token on a Seed peer.
func (f *FederationDriver) CreateInvite(req model.ClusterInviteRequest) (*model.ClusterInviteView, error) {
	if !f.hasEnrollmentSigner() {
		return nil, ErrEnrollDisabled
	}
	seedAddrs := f.ControlAddrs()
	if len(seedAddrs) == 0 {
		if ca := f.ControlAddr(); ca != "" {
			seedAddrs = []string{canonicalPeerAddr(ca)}
		}
	}
	if len(seedAddrs) == 0 {
		return nil, errors.New("ext/cluster: seed has no advertised control address for join token")
	}
	return f.enroll.Create(f.cfg.ClusterName, certSHA256Hex(f.caCert), seedAddrs, req)
}

// ListInvites returns all currently active (non-expired, non-exhausted) join invitations.
func (f *FederationDriver) ListInvites() ([]model.ClusterInviteView, error) {
	if !f.hasEnrollmentSigner() {
		return nil, ErrEnrollDisabled
	}
	return f.enroll.List(), nil
}

// RevokeInvite immediately invalidates a pending join token by ID.
func (f *FederationDriver) RevokeInvite(tokenID string) (bool, error) {
	if !f.hasEnrollmentSigner() {
		return false, ErrEnrollDisabled
	}
	return f.enroll.Revoke(tokenID), nil
}

// buildEnrollServerTLS returns a TLS 1.3 server config strictly scoped to ALPN nexxara-enroll/1.
// It appends the Cluster CA certificate to the server chain so joining nodes can cryptographically
// pin the CA fingerprint before transmitting the join token secret.
func (f *FederationDriver) buildEnrollServerTLS() (*tls.Config, error) {
	baseTLS, err := f.id.ServerTLSConfig(nil, []string{alpnEnroll})
	if err != nil {
		return nil, err
	}
	enrollTLS := baseTLS.Clone()
	enrollTLS.ClientAuth = tls.NoClientCert
	enrollTLS.ClientCAs = nil
	enrollTLS.VerifyPeerCertificate = nil
	enrollTLS.NextProtos = []string{alpnEnroll}
	if len(enrollTLS.Certificates) > 0 && f.caCert != nil {
		cert := enrollTLS.Certificates[0]
		chain := make([][]byte, 0, len(cert.Certificate)+1)
		chain = append(chain, cert.Certificate...)
		chain = append(chain, f.caCert.Raw)
		cert.Certificate = chain
		enrollTLS.Certificates[0] = cert
	}
	return enrollTLS, nil
}

func (f *FederationDriver) handleEnrollConn(conn net.Conn) {
	if !f.hasEnrollmentSigner() {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Now().Add(enrollHandshakeTimeout))
	var req enroll.Request
	if err := readFramedJSON(conn, &req); err != nil {
		_ = conn.Close()
		return
	}
	if len(req.PublicKey) != ed25519.PublicKeySize {
		_ = writeFramedJSON(conn, &enroll.Response{Error: "INVALID_PUBLIC_KEY"})
		closeAfterResponse(conn)
		return
	}

	consumed, ok := f.enroll.Consume(req.TokenID, req.Secret, req.NodeName, time.Now().UTC())
	if !ok {
		_ = writeFramedJSON(conn, &enroll.Response{Error: "INVALID_OR_EXPIRED_INVITE"})
		closeAfterResponse(conn)
		return
	}

	pub := ed25519.PublicKey(req.PublicKey)
	peerID := identity.PeerIDFromPublicKey(pub)
	nodeName := consumed.NodeName
	if nodeName == "" {
		nodeName = string(consumed.Tier) + "-" + peerID[:min(8, len(peerID))]
	}

	certPEM, _, err := f.caSigner.SignNodeCertWithTags(pub, nodeName, string(consumed.Tier), consumed.Infra, consumed.Tags, time.Duration(consumed.CertTTLDays)*24*time.Hour)
	if err != nil {
		_ = writeFramedJSON(conn, &enroll.Response{Error: "SIGN_CERT_FAILED: " + err.Error()})
		closeAfterResponse(conn)
		return
	}

	var crlJSON []byte
	if crl := f.routes.CRL(); crl != nil {
		crlJSON, _ = json.MarshalIndent(crl, "", "  ")
	}

	_ = writeFramedJSON(conn, &enroll.Response{
		ClusterName: f.cfg.ClusterName,
		PeerID:      peerID,
		Tier:        consumed.Tier,
		NodeName:    nodeName,
		Infra:       consumed.Infra,
		Tags:        consumed.Tags,
		SeedAddrs:   consumed.SeedAddrs,
		NodeCertPEM: certPEM,
		CACertPEM:   f.caSigner.CertPEM,
		CRLJSON:     crlJSON,
	})
	closeAfterResponse(conn)
}

// EnrollWithJoinToken exchanges a Seed-issued nxj1 Join Token for a CA-signed node certificate
// over ALPN nexxara-enroll/1 with strict CA SHA-256 fingerprint pinning (zero-MITM).
func EnrollWithJoinToken(ctx context.Context, tokenStr string, id *identity.Identity, nodeNameOverride string) (*EnrollResult, error) {
	if id == nil {
		return nil, errors.New("ext/cluster: identity is required for enrollment")
	}
	payload, err := DecodeJoinToken(tokenStr)
	if err != nil {
		return nil, err
	}
	wantFP := strings.ToLower(strings.TrimSpace(payload.CAFingerprint))

	verifyPinnedSeed := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) < 2 {
			return errors.New("seed did not present CA certificate chain for fingerprint pinning")
		}
		leafCert, perr := x509.ParseCertificate(rawCerts[0])
		if perr != nil {
			return fmt.Errorf("parse seed certificate: %w", perr)
		}
		caCert, perr := x509.ParseCertificate(rawCerts[len(rawCerts)-1])
		if perr != nil {
			return fmt.Errorf("parse CA certificate: %w", perr)
		}
		if certSHA256Hex(caCert) != wantFP {
			return errors.New("cluster CA fingerprint mismatch (possible MITM or wrong seed)")
		}
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		if _, verr := leafCert.Verify(x509.VerifyOptions{
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); verr != nil {
			return fmt.Errorf("verify seed certificate against pinned CA: %w", verr)
		}
		claims, cerr := identity.ParseNodeCertClaims(leafCert)
		if cerr != nil || claims == nil || !claims.HasTier(identity.TierSeed) {
			return errors.New("remote peer certificate is not a verified cluster seed")
		}
		return nil
	}

	clientTLS := &tls.Config{
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{alpnEnroll},
		InsecureSkipVerify:    true, // Verified strictly by verifyPinnedSeed against token.CAFingerprint
		VerifyPeerCertificate: verifyPinnedSeed,
	}

	var lastErr error
	for _, rawAddr := range payload.SeedAddrs {
		conn, derr := dialEnrollAddr(ctx, rawAddr, clientTLS)
		if derr != nil {
			lastErr = derr
			continue
		}
		res, eerr := exchangeEnroll(ctx, conn, payload, id, nodeNameOverride, wantFP)
		_ = conn.Close()
		if eerr == nil {
			return res, nil
		}
		lastErr = eerr
	}
	if lastErr == nil {
		lastErr = errors.New("no seed addresses available in join token")
	}
	return nil, lastErr
}

func dialEnrollAddr(ctx context.Context, rawAddr string, clientTLS *tls.Config) (net.Conn, error) {
	u, err := model.ParseEndpointURL(canonicalPeerAddr(rawAddr))
	if err != nil {
		return nil, err
	}
	dCtx, cancel := context.WithTimeout(ctx, enrollHandshakeTimeout)
	defer cancel()

	switch u.Scheme {
	case "tcp":
		var d net.Dialer
		rawConn, derr := d.DialContext(dCtx, "tcp", u.HostPort())
		if derr != nil {
			return nil, derr
		}
		tlsConn := tls.Client(rawConn, clientTLS.Clone())
		if herr := tlsConn.HandshakeContext(dCtx); herr != nil {
			_ = tlsConn.Close()
			return nil, herr
		}
		return tlsConn, nil
	case "udp":
		qconn, qerr := quic.DialAddr(dCtx, u.HostPort(), clientTLS.Clone(), clusterQuicConfig())
		if qerr != nil {
			return nil, qerr
		}
		stream, serr := qconn.OpenStreamSync(dCtx)
		if serr != nil {
			_ = qconn.CloseWithError(1, "open enroll stream failed")
			return nil, serr
		}
		return &quicStreamNetConn{conn: qconn, stream: stream}, nil
	default:
		return nil, fmt.Errorf("unsupported enroll scheme %q", u.Scheme)
	}
}

func exchangeEnroll(ctx context.Context, conn net.Conn, payload *JoinTokenPayload, id *identity.Identity, nodeNameOverride, wantFP string) (*EnrollResult, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(enrollHandshakeTimeout))
	}
	req := &enroll.Request{
		TokenID:   payload.TokenID,
		Secret:    payload.Secret,
		NodeName:  strings.TrimSpace(nodeNameOverride),
		PublicKey: append([]byte(nil), id.PublicKey...),
	}
	if err := writeFramedJSON(conn, req); err != nil {
		return nil, fmt.Errorf("send enroll request: %w", err)
	}
	var resp enroll.Response
	if err := readFramedJSON(conn, &resp); err != nil {
		return nil, fmt.Errorf("read enroll response: %w", err)
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("seed rejected enrollment: %s", resp.Error)
	}
	if len(resp.NodeCertPEM) == 0 || len(resp.CACertPEM) == 0 {
		return nil, errors.New("seed returned empty certificate bundle")
	}

	caCert, err := identity.ParseCertPEM(resp.CACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse returned CA cert: %w", err)
	}
	if certSHA256Hex(caCert) != wantFP {
		return nil, errors.New("returned CA cert does not match join token fingerprint")
	}
	nodeCert, err := identity.ParseCertPEM(resp.NodeCertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse returned node cert: %w", err)
	}
	claims, err := identity.VerifyRawCertClaims([][]byte{nodeCert.Raw}, caCert, nil)
	if err != nil {
		return nil, fmt.Errorf("verify returned node cert: %w", err)
	}
	if claims.PeerID != id.PeerID {
		return nil, fmt.Errorf("returned certificate peerId %s does not match local identity %s", claims.PeerID, id.PeerID)
	}

	seedAddrs := resp.SeedAddrs
	if len(seedAddrs) == 0 {
		seedAddrs = append([]string(nil), payload.SeedAddrs...)
	}
	return &EnrollResult{
		ClusterName: resp.ClusterName,
		PeerID:      claims.PeerID,
		Tier:        model.ClusterTier(claims.Tier),
		NodeName:    resp.NodeName,
		Infra:       append([]string(nil), claims.Infra...),
		Tags:        append([]string(nil), resp.Tags...),
		SeedAddrs:   seedAddrs,
		NodeCertPEM: resp.NodeCertPEM,
		CACertPEM:   resp.CACertPEM,
		CRLJSON:     resp.CRLJSON,
	}, nil
}
