package proxy

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func captureBenchClientHello(b *testing.B, sni string) []byte {
	b.Helper()
	c1, c2 := net.Pipe()
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		n, _ := c2.Read(buf)
		_ = c2.Close()
		done <- append([]byte(nil), buf[:n]...)
	}()
	tc := tls.Client(c1, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	_ = tc.Handshake()
	_ = tc.Close()
	return <-done
}

func BenchmarkSniffTLSSNI(b *testing.B) {
	hello := captureBenchClientHello(b, "api.prod.example.com")
	if host, ok := extractTLSSNI(hello); !ok || host != "api.prod.example.com" {
		b.Fatalf("sanity failed: ok=%v host=%q", ok, host)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := extractTLSSNI(hello); !ok {
			b.Fatal("unexpected miss")
		}
	}
}

func BenchmarkSniffHTTPHost(b *testing.B) {
	req := []byte("GET /v1/items?limit=50 HTTP/1.1\r\nHost: gateway.example.org:8080\r\nUser-Agent: bench/1.0\r\nAccept: */*\r\n\r\n")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := extractHTTPHost(req); !ok {
			b.Fatal("unexpected miss")
		}
	}
}

func BenchmarkRouterSelectOutbound(b *testing.B) {
	cfg := &model.ProxyConfig{
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "hk", Protocol: "cluster", Target: "egress:hk"},
			{Tag: "us", Protocol: "cluster", Target: "egress:us"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "hk",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"keyword:ads", "keyword:tracker", "keyword:telemetry"}, Outbound: "block"},
				{CIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}, Outbound: "direct"},
				{Domains: []string{"suffix:cn", "exact:localhost", "suffix:lan"}, Outbound: "direct"},
				{Domains: []string{"suffix:openai.com", "suffix:anthropic.com", "suffix:github.com"}, Protocols: []string{"tls"}, Outbound: "us"},
				{Networks: []string{"udp"}, Ports: []string{"53", "123"}, Outbound: "direct"},
			},
		},
	}
	rt := compileProxyRouter(cfg)
	rc := routeContext{
		Inbound:  "mixed-in",
		Network:  "tcp",
		Protocol: "tls",
		Host:     "api.github.com",
		RawHost:  "140.82.121.6",
		Port:     443,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := rt.selectOutbound(rc, ""); got != "us" {
			b.Fatalf("unexpected outbound %q", got)
		}
	}
}

func BenchmarkWireHeaderEncodeDecode(b *testing.B) {
	dst := targetAddr{Host: "api.prod.example.com", Port: 443}
	var buf bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		if err := writeProxyWireRequest(&buf, proxyCmdTCP, dst); err != nil {
			b.Fatal(err)
		}
		if _, _, err := readProxyWireRequest(&buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPFrameZeroAlloc(b *testing.B) {
	payload := bytes.Repeat([]byte("U"), 1200)
	scratch := make([]byte, 2+len(payload))
	readBuf := make([]byte, len(payload))
	var wire bytes.Buffer
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire.Reset()
		if err := writeUDPFrameBuf(&wire, scratch, payload); err != nil {
			b.Fatal(err)
		}
		got, err := readUDPFrameInto(&wire, readBuf)
		if err != nil || len(got) != len(payload) {
			b.Fatalf("readUDPFrameInto: len=%d err=%v", len(got), err)
		}
	}
}
