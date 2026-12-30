package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

type memTransport struct {
	mu        sync.RWMutex
	listeners map[string]*memListener
}

type memListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func newMemTransport() *memTransport {
	return &memTransport{listeners: make(map[string]*memListener)}
}

func (m *memTransport) Name() string { return "mem-proxy-test" }

func (m *memTransport) DialStream(_ context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	key := opts.EndpointKey
	if key == "" {
		key = opts.Target
	}
	m.mu.RLock()
	ln := m.listeners[key]
	m.mu.RUnlock()
	if ln == nil {
		return nil, fmt.Errorf("no listener for %q", key)
	}
	c1, c2 := net.Pipe()
	select {
	case ln.ch <- nxtransport.WrapConnWithMeta(c2, nxtransport.StreamPathMeta{
		PathType:      "p2p",
		PathTransport: "quic",
		PeerAddr:      "10.99.0.1:40001",
		RemotePeerID:  "peer-client-test",
	}):
		return nxtransport.WrapConnWithMeta(c1, nxtransport.StreamPathMeta{
			PathType:      "p2p",
			PathTransport: "quic",
			PeerAddr:      "10.99.0.2:40002",
			RemotePeerID:  "peer-egress-test",
		}), nil
	case <-ln.done:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

func (m *memTransport) ListenStream(_ context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	ln := &memListener{ch: make(chan net.Conn, 64), done: make(chan struct{})}
	m.mu.Lock()
	m.listeners[opts.EndpointKey] = ln
	m.mu.Unlock()
	return ln, nil
}

func (m *memTransport) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ln := range m.listeners {
		_ = ln.Close()
	}
	return nil
}

func mustProxyServiceConfig(t *testing.T, pc *model.ProxyConfig) *model.ServiceConfig {
	t.Helper()
	sc := &model.ServiceConfig{Enable: true}
	if err := sc.SetProxyConfig(pc); err != nil {
		t.Fatalf("SetProxyConfig: %v", err)
	}
	return sc
}

func TestProxyConfigValidationAndInference(t *testing.T) {
	sc := mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "mixed-in", Protocol: "mixed", Listen: "127.0.0.1:10808", Sniffing: &model.ProxySniffingConfig{Enable: true}},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "hk", Protocol: "cluster", Target: "egress:hk", Mode: "auto"},
			{Tag: "direct", Protocol: "direct"},
			{Tag: "block", Protocol: "block"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "hk",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"suffix:cn", "exact:localhost"}, Outbound: "direct"},
				{CIDRs: []string{"192.168.0.0/16", "127.0.0.1"}, Outbound: "direct"},
				{Ports: []string{"80", "8000-8080"}, Protocols: []string{"http"}, Outbound: "block"},
			},
		},
	})
	if sc.EffectiveEngine() != model.EngineProxy {
		t.Fatalf("expected engine=%q, got %q", model.EngineProxy, sc.EffectiveEngine())
	}
	if _, err := sc.DecodeProxyConfig(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	// Missing outbounds or undeclared implicit "direct" must fail.
	noOut := &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{{Tag: "in1", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
	}
	if err := noOut.Validate(); err == nil {
		t.Fatal("expected error when outbounds is empty")
	}
	implicitDirect := &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "in1", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "hk", Protocol: "cluster", Target: "egress:hk"}},
		Routing: &model.ProxyRoutingConfig{
			Rules: []model.ProxyRouteRule{{Domains: []string{"example.com"}, Outbound: "direct"}},
		},
	}
	if err := implicitDirect.Validate(); err == nil {
		t.Fatal("expected error for undeclared outbound 'direct'")
	}

	// Unknown outbound in routing rule must fail.
	bad := &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "in1", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "direct", Protocol: "direct"}},
		Routing: &model.ProxyRoutingConfig{
			Rules: []model.ProxyRouteRule{{Domains: []string{"example.com"}, Outbound: "nonexistent"}},
		},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for unknown routing outbound")
	}

	// Unknown inbound in routing rule must fail.
	badIn := &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "in1", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "direct", Protocol: "direct"}},
		Routing: &model.ProxyRoutingConfig{
			Rules: []model.ProxyRouteRule{{Inbounds: []string{"typo-in"}, Outbound: "direct"}},
		},
	}
	if err := badIn.Validate(); err == nil || !strings.Contains(err.Error(), "unknown inbound") {
		t.Fatalf("expected unknown inbound error, got %v", err)
	}

	// Bad CIDR must fail.
	badCIDR := &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "in1", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "direct", Protocol: "direct"}},
		Routing: &model.ProxyRoutingConfig{
			Rules: []model.ProxyRouteRule{{CIDRs: []string{"not-a-cidr/99"}, Outbound: "direct"}},
		},
	}
	if err := badCIDR.Validate(); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	// Legacy protocol aliases and omitted protocol must be rejected.
	for _, badInProto := range []string{"", "socks", "nexxara", "raw"} {
		if _, err := model.NormalizeProxyInboundProtocol(badInProto); err == nil {
			t.Fatalf("expected proxy inbound protocol %q to be rejected", badInProto)
		}
	}
	for _, badOutProto := range []string{"", "freedom", "reject", "nexxara", "raw"} {
		if _, err := model.NormalizeProxyOutboundProtocol(badOutProto); err == nil {
			t.Fatalf("expected proxy outbound protocol %q to be rejected", badOutProto)
		}
	}

	// linkMode: 1 cluster guard check.
	if err := checkProxyLinkMode1Guard(1, sc); err == nil {
		t.Fatal("expected linkMode: 1 guard to reject cluster outbound")
	}
	if err := checkProxyLinkMode1Guard(0, sc); err != nil {
		t.Fatalf("linkMode: 0 should pass guard: %v", err)
	}
}

func TestSniffPayloadAndServerFirstSafety(t *testing.T) {
	// 1. Real TLS ClientHello generated by stdlib crypto/tls.
	c1, c2 := net.Pipe()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	wrapped, res := sniffConn(c2)
	if res.Protocol != "tls" || res.Domain != "api.example.com" {
		t.Fatalf("expected tls/api.example.com, got %+v", res)
	}
	// Verify peeked bytes are replayed verbatim (first byte must still be 0x16 Handshake).
	var first [1]byte
	if _, err := io.ReadFull(wrapped, first[:]); err != nil || first[0] != 0x16 {
		t.Fatalf("expected replayed TLS byte 0x16, got 0x%02x err=%v", first[0], err)
	}
	_ = wrapped.Close()

	// 2. Plain HTTP Host sniffing.
	httpReq := []byte("GET /hello HTTP/1.1\r\nHost: Web.Example.ORG:8080\r\nUser-Agent: test\r\n\r\n")
	hRes := sniffPayload(httpReq)
	if hRes.Protocol != "http" || hRes.Domain != "web.example.org" {
		t.Fatalf("expected http/web.example.org, got %+v", hRes)
	}

	// 3. Server-first protocol (like SSH) where client sends nothing until server banner arrives:
	// sniffConn must time out quickly without error or hang.
	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	start := time.Now()
	_, emptyRes := sniffConn(s2)
	elapsed := time.Since(start)
	if emptyRes.Protocol != "" || emptyRes.Domain != "" {
		t.Fatalf("expected empty sniff result for silent client, got %+v", emptyRes)
	}
	if elapsed > time.Second {
		t.Fatalf("sniffConn stalled too long on silent client: %v", elapsed)
	}
}

func TestRouterAndPrivateIPGuard(t *testing.T) {
	cfg := &model.ProxyConfig{
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "hk", Protocol: "cluster", Target: "egress:hk"},
			{Tag: "us", Protocol: "cluster", Target: "egress:us"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "hk",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"keyword:ads"}, Outbound: "block"},
				{Domains: []string{"suffix:openai.com"}, Protocols: []string{"tls"}, Outbound: "us"},
				{CIDRs: []string{"192.168.0.0/16", "10.0.0.0/8"}, Outbound: "direct"},
				{Networks: []string{"udp"}, Ports: []string{"53"}, Outbound: "direct"},
			},
		},
	}
	rt := compileProxyRouter(cfg)

	if got := rt.selectOutbound(routeContext{Network: "tcp", Host: "track.ads.example.com", Port: 443}, ""); got != "block" {
		t.Fatalf("want block, got %s", got)
	}
	if got := rt.selectOutbound(routeContext{Network: "tcp", Protocol: "tls", Host: "api.openai.com", Port: 443}, ""); got != "us" {
		t.Fatalf("want us, got %s", got)
	}
	if got := rt.selectOutbound(routeContext{Network: "tcp", Protocol: "http", Host: "api.openai.com", Port: 80}, ""); got != "hk" {
		t.Fatalf("want default hk when protocol=http, got %s", got)
	}
	if got := rt.selectOutbound(routeContext{Network: "tcp", Protocol: "http", Host: "api.openai.com", Port: 80}, "us"); got != "us" {
		t.Fatalf("want inboundDefault us when no rule matches, got %s", got)
	}
	if got := rt.selectOutbound(routeContext{Network: "tcp", Host: "192.168.1.50", Port: 22}, ""); got != "direct" {
		t.Fatalf("want direct for private CIDR, got %s", got)
	}
	if got := rt.selectOutbound(routeContext{Network: "udp", Host: "8.8.8.8", Port: 53}, ""); got != "direct" {
		t.Fatalf("want direct for UDP/53, got %s", got)
	}

	for _, priv := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.5", "::1"} {
		if !isPrivateOrReservedIP(netip.MustParseAddr(priv)) {
			t.Fatalf("expected %s to be private/reserved", priv)
		}
	}
	if isPrivateOrReservedIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("1.1.1.1 should not be private")
	}
}

func TestNativeProxyMixedSocks5HTTPUDPSniffingAndRouting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const backendKey = "mem-proxy-bus-test"
	mt := newMemTransport()
	if err := nxtransport.DefaultRegistry().Replace(backendKey, mt); err != nil {
		t.Fatalf("register mem transport: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(backendKey)

	// 1. Start local TCP echo, HTTP, TLS echo, and UDP echo target servers.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, aerr := tcpEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	httpTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpTargetLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "ok-host=%s-path=%s", r.Host, r.URL.Path)
		}),
	}
	go func() { _ = httpSrv.Serve(httpTargetLn) }()
	defer httpSrv.Close()

	tlsCert := generateTestSelfSignedCert(t, "egress.test")
	tlsTargetLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsTargetLn.Close()
	go func() {
		for {
			c, aerr := tlsTargetLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEchoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEchoPC.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, ra, rerr := udpEchoPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEchoPC.WriteTo(buf[:n], ra)
		}
	}()

	// 2. Start Proxy Exit engine (remote egress side with explicit cluster inbound -> direct outbound).
	exportEng, err := newProxyEngine(ctx, "proxy-exit-unit", mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{
				Tag:      "egress-in",
				Protocol: "cluster",
				Endpoint: "egress:default",
				Backend:  backendKey,
				Networks: []string{"tcp", "udp"},
			},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{
				Tag:            "egress-direct",
				Protocol:       "direct",
				BlockedDomains: []string{"forbidden.export.test"},
			},
		},
	}))
	if err != nil {
		t.Fatalf("start export engine: %v", err)
	}
	defer exportEng.Close()

	// 3. Start Proxy Inbound engine (mixed + sniffing routeOnly + auth + split routing).
	mixedAddr := freeAddr(t)
	authAddr := freeAddr(t)
	entryEng, err := newProxyEngine(ctx, "proxy-entry-unit", mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{
				Tag:      "mixed-in",
				Protocol: "mixed",
				Listen:   mixedAddr,
				Sniffing: &model.ProxySniffingConfig{Enable: true, RouteOnly: true},
			},
			{
				Tag:      "auth-in",
				Protocol: "mixed",
				Listen:   authAddr,
				Auth:     &model.ProxyAuthConfig{Username: "alice", Password: "secret"},
			},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "egress", Protocol: "cluster", Target: "egress:default", Endpoint: "egress:default", Backend: backendKey},
			{Tag: "direct", Protocol: "direct"},
			{Tag: "block", Protocol: "block"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "egress",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"blocked.test"}, Outbound: "block"},
				{Domains: []string{"direct.test"}, Outbound: "direct"},
			},
		},
	}))
	if err != nil {
		t.Fatalf("start entry engine: %v", err)
	}
	defer entryEng.Close()

	// Test A: Plain HTTP GET through mixed inbound -> egress -> httpSrv.
	proxyURL, _ := url.Parse("http://" + mixedAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := httpClient.Get("http://" + httpTargetLn.Addr().String() + "/ping")
	if err != nil {
		t.Fatalf("plain HTTP via mixed proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "ok-host=") || !strings.Contains(string(body), "/ping") {
		t.Fatalf("unexpected plain HTTP body: %q", string(body))
	}

	// Test B: HTTP CONNECT through mixed inbound -> egress -> tcpEchoLn.
	conn, err := dialHTTPConnect(mixedAddr, tcpEchoLn.Addr().String(), "")
	if err != nil {
		t.Fatalf("HTTP CONNECT via mixed proxy failed: %v", err)
	}
	msg := "hello-http-connect"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read HTTP CONNECT echo: %v", err)
	}
	_ = conn.Close()
	if string(got) != msg {
		t.Fatalf("HTTP CONNECT mismatch: got %q want %q", got, msg)
	}

	// Test C: SOCKS5 TCP CONNECT + TLS SNI sniffing (`blocked.test` blocked, `egress.test` forwarded).
	blockedConn, err := dialSocks5TCP(mixedAddr, tlsTargetLn.Addr().String(), "", "")
	if err != nil {
		t.Fatalf("socks5 dial for blocked SNI failed: %v", err)
	}
	blockedTLS := tls.Client(blockedConn, &tls.Config{ServerName: "blocked.test", InsecureSkipVerify: true})
	_ = blockedTLS.SetDeadline(time.Now().Add(2 * time.Second))
	if err := blockedTLS.Handshake(); err == nil {
		t.Fatal("expected TLS handshake with sniffed SNI=blocked.test to be rejected by block rule")
	}
	_ = blockedTLS.Close()

	okConn, err := dialSocks5TCP(mixedAddr, tlsTargetLn.Addr().String(), "", "")
	if err != nil {
		t.Fatalf("socks5 dial for allowed SNI failed: %v", err)
	}
	okTLS := tls.Client(okConn, &tls.Config{ServerName: "egress.test", InsecureSkipVerify: true})
	_ = okTLS.SetDeadline(time.Now().Add(3 * time.Second))
	if err := okTLS.Handshake(); err != nil {
		t.Fatalf("TLS handshake via mixed SOCKS5+SNI failed: %v", err)
	}
	if _, err := okTLS.Write([]byte("tls-sni-ok")); err != nil {
		t.Fatal(err)
	}
	tlsGot := make([]byte, len("tls-sni-ok"))
	if _, err := io.ReadFull(okTLS, tlsGot); err != nil {
		t.Fatalf("read TLS echo: %v", err)
	}
	_ = okTLS.Close()
	if string(tlsGot) != "tls-sni-ok" {
		t.Fatalf("TLS echo mismatch: got %q", tlsGot)
	}

	// Test D: SOCKS5 UDP ASSOCIATE through mixed inbound -> egress -> udpEchoPC.
	udpGot, err := roundTripSocks5UDP(mixedAddr, udpEchoPC.LocalAddr().String(), []byte("udp-assoc-payload"))
	if err != nil {
		t.Fatalf("SOCKS5 UDP ASSOCIATE failed: %v", err)
	}
	if string(udpGot) != "udp-assoc-payload" {
		t.Fatalf("SOCKS5 UDP mismatch: got %q", udpGot)
	}

	// Test E: Auth enforcement on both HTTP CONNECT and SOCKS5.
	if _, err := dialHTTPConnect(authAddr, tcpEchoLn.Addr().String(), ""); err == nil {
		t.Fatal("expected unauthenticated HTTP CONNECT to fail with 407")
	}
	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	ac, err := dialHTTPConnect(authAddr, tcpEchoLn.Addr().String(), authHdr)
	if err != nil {
		t.Fatalf("authenticated HTTP CONNECT failed: %v", err)
	}
	_ = ac.Close()

	if _, err := dialSocks5TCP(authAddr, tcpEchoLn.Addr().String(), "alice", "wrong"); err == nil {
		t.Fatal("expected wrong SOCKS5 password to fail")
	}
	sc, err := dialSocks5TCP(authAddr, tcpEchoLn.Addr().String(), "alice", "secret")
	if err != nil {
		t.Fatalf("authenticated SOCKS5 CONNECT failed: %v", err)
	}
	_ = sc.Close()

	// Verify session tracking captured both TCP and UDP records with path metadata.
	snaps := globalProxySessions.snapshot("proxy-entry-unit")
	var hasTCP, hasUDP, hasSniffed bool
	for _, s := range snaps {
		if s.Network == "tcp" && s.PathType == "p2p" {
			hasTCP = true
		}
		if s.Network == "udp" && s.PathType == "p2p" {
			hasUDP = true
		}
		if strings.HasPrefix(s.DstAddr, "egress.test:") {
			hasSniffed = true
		}
	}
	if !hasTCP || !hasUDP || !hasSniffed {
		t.Fatalf("expected TCP+UDP+sniffed sessions in snapshot, got hasTCP=%v hasUDP=%v hasSniffed=%v total=%d", hasTCP, hasUDP, hasSniffed, len(snaps))
	}

	// Verify Prometheus metrics provider output includes routing, sniffing, and export counters.
	metricsText := renderProxyMetrics(nil)
	for _, want := range []string{
		"nexxara_proxy_sessions_active",
		"nexxara_proxy_requests_total{action=\"cluster\"}",
		"nexxara_proxy_requests_total{action=\"block\"}",
		"nexxara_proxy_sniff_total{protocol=\"tls\"}",
		"nexxara_proxy_export_requests_total{network=\"tcp\",result=\"ok\"}",
		"nexxara_proxy_export_requests_total{network=\"udp\",result=\"ok\"}",
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("missing metric %q in:\n%s", want, metricsText)
		}
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func dialHTTPConnect(proxyAddr, targetAddr, proxyAuth string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if proxyAuth != "" {
		fmt.Fprintf(&req, "Proxy-Authorization: %s\r\n", proxyAuth)
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !strings.Contains(line, "200") {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT rejected: %s", strings.TrimSpace(line))
	}
	for {
		hl, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if hl == "\r\n" || hl == "\n" {
			break
		}
	}
	return drainBufioConn(conn, br), nil
}

func dialSocks5TCP(proxyAddr, target, user, pass string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	if user != "" || pass != "" {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if sel[0] != 0x05 || sel[1] == 0xFF {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 method rejected: %x", sel)
	}
	if sel[1] == 0x02 {
		buf := []byte{0x01, byte(len(user))}
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		_, _ = conn.Write(buf)
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil || ar[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 auth failed: %v %x", err, ar)
		}
	}
	dst, err := parseTargetAddr(target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ab, err := encodeSocksAddr(dst)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	req := append([]byte{0x05, 0x01, 0x00}, ab...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [3]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := readSocksAddr(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: rep=%d", rep[1])
	}
	return conn, nil
}

func roundTripSocks5UDP(proxyAddr, dstAddr string, payload []byte) ([]byte, error) {
	ctrl, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var sel [2]byte
	if _, err := io.ReadFull(ctrl, sel[:]); err != nil || sel[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp greeting failed: %v %x", err, sel)
	}
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [3]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp associate failed: %v %x", err, rep)
	}
	relayBind, err := readSocksAddr(ctrl)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.DialTimeout("udp", relayBind.String(), 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer udpConn.Close()

	dst, err := parseTargetAddr(dstAddr)
	if err != nil {
		return nil, err
	}
	dgram, err := buildSocks5UDPDatagram(dst, payload)
	if err != nil {
		return nil, err
	}
	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := udpConn.Write(dgram); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := udpConn.Read(buf)
	if err != nil {
		return nil, err
	}
	_, body, ok := parseSocks5UDPDatagram(buf[:n])
	if !ok {
		return nil, fmt.Errorf("invalid socks5 udp reply (%d bytes)", n)
	}
	return bytes.Clone(body), nil
}

func generateTestSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = binary.BigEndian
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestProxyDirectSpliceMidStreamMonitorAccuracy verifies that direct TCP-to-TCP splice(2)
// updates all four inbound/outbound byte counters live while the connection is still open
// (not deferred until EOF), preventing 0 B/s live readouts followed by EOF spikes.
func TestProxyDirectSpliceMidStreamMonitorAccuracy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Echo server that keeps the TCP connection open until the client closes it.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	proxyAddr := freeAddr(t)
	eng, err := newProxyEngine(ctx, "proxy-splice-live-test", mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "socks", Protocol: "socks5", Listen: proxyAddr},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "direct", Protocol: "direct"},
		},
		Routing: &model.ProxyRoutingConfig{DefaultOutbound: "direct"},
	}))
	if err != nil {
		t.Fatalf("newProxyEngine: %v", err)
	}
	defer eng.Close()

	conn, err := dialSocks5TCP(proxyAddr, echoLn.Addr().String(), "", "")
	if err != nil {
		t.Fatalf("dialSocks5TCP: %v", err)
	}
	defer conn.Close()

	// Send 256 KiB (> 64 KiB splice chunk) and read echo WITHOUT closing the TCP connection.
	const payloadSize = 256 << 10
	payload := bytes.Repeat([]byte("A"), payloadSize)
	doneRead := make(chan error, 1)
	go func() {
		rx := make([]byte, payloadSize)
		_, rerr := io.ReadFull(conn, rx)
		doneRead <- rerr
	}()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := <-doneRead; err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}

	// Connection is STILL OPEN! Counters must already reflect >= payloadSize on all 4 directions.
	deadline := time.Now().Add(2 * time.Second)
	for {
		inInfo, outInfo := eng.Monitor()
		if inInfo.RCount >= payloadSize && inInfo.WCount >= payloadSize &&
			outInfo.RCount >= payloadSize && outInfo.WCount >= payloadSize {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected live mid-stream monitor counts >= %d before EOF, got in=%+v out=%+v", payloadSize, inInfo, outInfo)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyAuditSecurityAndShutdownRegressions(t *testing.T) {
	// 1. Oversized UDP frame (>65507) must return an error rather than causing a slice-bounds panic.
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], 65535)
	if _, err := readUDPFrameInto(bytes.NewReader(hdr[:]), make([]byte, maxUDPDatagramBytes)); err == nil {
		t.Fatal("expected readUDPFrameInto to reject frame > maxUDPDatagramBytes")
	}

	// 2. Expanded SSRF reserved IP filter blocks NAT64, IPv4-compat IPv6, 0.0.0.0/8, 240.0.0.0/4, fec0::/10.
	for _, addr := range []string{"0.0.0.1", "240.0.0.1", "255.255.255.255", "64:ff9b::127.0.0.1", "::127.0.0.1", "fec0::1", "100.64.0.1"} {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", addr, err)
		}
		if !isPrivateOrReservedIP(ip) {
			t.Fatalf("expected %s to be blocked by isPrivateOrReservedIP", addr)
		}
	}

	// 3. routeOnly domain rule cannot be bypassed by spoofing SNI/Host against a blocked rawHost.
	r := compileProxyRouter(&model.ProxyConfig{
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"blocked.internal"}, Outbound: "block"},
			},
		},
	})
	if got := r.selectOutbound(routeContext{
		Network: "tcp",
		Host:    "allowed.example.com",
		RawHost: "blocked.internal",
		Port:    443,
	}, ""); got != "block" {
		t.Fatalf("expected rawHost blocked.internal to match block rule despite spoofed SNI, got %q", got)
	}

	// 4. proxyEngine.Close() must NOT deadlock when an active SOCKS5 UDP ASSOCIATE session is open.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr := freeAddr(t)
	eng, err := newProxyEngine(ctx, "proxy-udp-close-test", mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "socks", Protocol: "socks5", Listen: proxyAddr},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "direct", Protocol: "direct"},
		},
		Routing: &model.ProxyRoutingConfig{DefaultOutbound: "direct"},
	}))
	if err != nil {
		t.Fatalf("newProxyEngine: %v", err)
	}
	tcpCtrl, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer tcpCtrl.Close()
	_, _ = tcpCtrl.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	if _, err := io.ReadFull(tcpCtrl, m[:]); err != nil {
		t.Fatal(err)
	}
	// Send UDP ASSOCIATE (0x03) and keep tcpCtrl open while closing engine.
	_, _ = tcpCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(tcpCtrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: rep=%v err=%v", rep, err)
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- eng.Close() }()
	select {
	case cerr := <-closeDone:
		if cerr != nil {
			t.Fatalf("eng.Close error: %v", cerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxyEngine.Close deadlocked with active SOCKS5 UDP ASSOCIATE")
	}

	// 5. Plain HTTP/1.1 proxy must preserve Transfer-Encoding: chunked for streaming uploads.
	echoHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			http.Error(w, rerr.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("CHUNKED:" + string(body)))
	}))
	defer echoHTTP.Close()

	httpProxyAddr := freeAddr(t)
	eng2, err := newProxyEngine(ctx, "proxy-chunked-http-test", mustProxyServiceConfig(t, &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "http", Protocol: "http", Listen: httpProxyAddr},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "direct", Protocol: "direct"},
		},
		Routing: &model.ProxyRoutingConfig{DefaultOutbound: "direct"},
	}))
	if err != nil {
		t.Fatalf("newProxyEngine chunked: %v", err)
	}
	defer eng2.Close()

	pURL, _ := url.Parse("http://" + httpProxyAddr)
	cli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		Timeout:   5 * time.Second,
	}
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("part-one-"))
		_, _ = pw.Write([]byte("part-two"))
		_ = pw.Close()
	}()
	req, err := http.NewRequest(http.MethodPost, echoHTTP.URL+"/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1 // Force Transfer-Encoding: chunked.
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("chunked POST via plain HTTP proxy failed: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(gotBody) != "CHUNKED:part-one-part-two" {
		t.Fatalf("chunked POST body mismatch: got %q", string(gotBody))
	}
}

func TestProxyAuditSpliceUnwrapRingBufferAndActiveGauge(t *testing.T) {
	// 1. Nested *bufferedConn (e.g. mixed + sniffing) must flatten so unwrapTCPConn recovers *net.TCPConn.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	nested := newBufferedConn(newBufferedConn(raw, []byte("world")), []byte("hello-"))
	tc, prefix, ok := unwrapTCPConn(nested)
	if !ok || tc == nil || string(prefix) != "hello-world" {
		t.Fatalf("expected nested bufferedConn to unwrap cleanly, ok=%v prefix=%q", ok, string(prefix))
	}

	// 2. O(1) circular ring buffer retains newest 256 records in reverse-chronological order
	// and activeCount tracks >256 concurrent sessions accurately without capping at 256.
	tracker := &proxySessionTracker{active: make(map[uint64]*activeProxySession)}
	active := make([]*activeProxySession, 0, 300)
	for i := 0; i < 300; i++ {
		active = append(active, tracker.start(model.LocalSessionRecord{InstanceID: "inst-ring"}))
	}
	if got := tracker.activeCount.Load(); got != 300 {
		t.Fatalf("expected activeCount == 300 (uncapped), got %d", got)
	}
	for _, s := range active {
		tracker.finish(s)
	}
	if got := tracker.activeCount.Load(); got != 0 {
		t.Fatalf("expected activeCount == 0 after finish, got %d", got)
	}
	snaps := tracker.snapshot("inst-ring")
	if len(snaps) != maxRecentProxySessions {
		t.Fatalf("expected %d recent records, got %d", maxRecentProxySessions, len(snaps))
	}
	wantNewest := active[len(active)-1].rec.ID
	wantOldest := active[len(active)-maxRecentProxySessions].rec.ID
	if snaps[0].ID != wantNewest || snaps[len(snaps)-1].ID != wantOldest {
		t.Fatalf("ring buffer order mismatch: newest=%d (want %d) oldest=%d (want %d)", snaps[0].ID, wantNewest, snaps[len(snaps)-1].ID, wantOldest)
	}
}

func TestProxyRouter_IPv6HexPrefixedCIDR(t *testing.T) {
	router := compileProxyRouter(&model.ProxyConfig{
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
			Rules: []model.ProxyRouteRule{
				{CIDRs: []string{"fc00::/7"}, Outbound: "block"},
				{CIDRs: []string{"fe80::/10"}, Outbound: "block"},
				{CIDRs: []string{"ff00::/8"}, Outbound: "block"},
				{CIDRs: []string{"a::/16"}, Outbound: "egress-v6"},
				{CIDRs: []string{"2001:db8::/32"}, Outbound: "egress-doc"},
			},
		},
	})

	cases := []struct {
		host     string
		outbound string
	}{
		{"fc00::1", "block"},
		{"fd12:3456:789a::1", "block"},
		{"fe80::1", "block"},
		{"ff02::1", "block"},
		{"a::1", "egress-v6"},
		{"A::DEAD:BEEF", "egress-v6"},
		{"2001:db8::42", "egress-doc"},
		{"2606:4700:4700::1111", "direct"},
		{"fc00.example.com", "direct"},
	}
	for _, tc := range cases {
		got := router.selectOutbound(routeContext{
			Network: "tcp",
			Host:    tc.host,
			RawHost: tc.host,
			Port:    443,
		}, "")
		if got != tc.outbound {
			t.Fatalf("host %q: got outbound=%q, want %q", tc.host, got, tc.outbound)
		}
	}

	// Zoned IPv6 addresses (e.g. %eth0, %lo) must NEVER bypass IPv6 CIDR routing rules
	// OR SSRF blockPrivate protection.
	for _, zonedHost := range []string{"fc00::1%eth0", "fe80::1%lo"} {
		if got := router.selectOutbound(routeContext{Network: "tcp", Host: zonedHost, RawHost: zonedHost, Port: 80}, ""); got != "block" {
			t.Fatalf("zoned IPv6 host %q bypassed CIDR block rule: got %q", zonedHost, got)
		}
	}
	for _, ssrfIP := range []string{
		"64:ff9b::169.254.169.254%eth0",
		"fec0::1%eth0",
		"2001:4860:4860::8888%eth0",
		"2002:a9fe:a9fe::1",
		"2001::1",
		"192.88.99.1",
	} {
		addr, err := netip.ParseAddr(ssrfIP)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", ssrfIP, err)
		}
		if !isPrivateOrReservedIP(addr) {
			t.Fatalf("expected SSRF/zoned IP %q to be blocked by isPrivateOrReservedIP", ssrfIP)
		}
	}
}
