package proxy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestProxyRouterGeoSiteAndGeoIP(t *testing.T) {
	ws := t.TempDir()
	defer geodata.InvalidateWorkspace(ws)

	geoDir := filepath.Join(ws, geodata.SubdirName)
	if err := os.MkdirAll(geoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), geodata.EncodeGeoIPList([]geodata.GeoIPEntry{
		{Code: "CN", Prefixes: []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24"), netip.MustParsePrefix("2408:8000::/20")}},
		{Code: "PRIVATE", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geosite.dat"), geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{
			Code: "CN",
			Domains: []geodata.DomainEntry{
				{Type: geodata.DomainRoot, Value: "baidu.com", Attrs: []string{"cn"}},
				{Type: geodata.DomainRoot, Value: "ads.baidu.com", Attrs: []string{"ads"}},
			},
		},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "corp.dat"), geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{
			Code: "INTERNAL",
			Domains: []geodata.DomainEntry{
				{Type: geodata.DomainFull, Value: "git.internal.corp"},
				{Type: geodata.DomainRegex, Value: `^ci-[0-9]+\.internal\.corp$`},
			},
		},
	}), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "mixed-in", Protocol: "mixed", Listen: "127.0.0.1:10808"},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "proxy", Protocol: "cluster", Target: "egress:default"},
			{Tag: "direct", Protocol: "direct"},
			{Tag: "block", Protocol: "block"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "proxy",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"geosite:cn@ads"}, Outbound: "block"},
				{Domains: []string{"geosite:cn@!ads", "ext:corp.dat:internal"}, Outbound: "direct"},
				{CIDRs: []string{"geoip:cn", "geoip:private"}, Outbound: "direct"},
				{CIDRs: []string{"!geoip:cn"}, Outbound: "proxy"},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	router, err := compileProxyRouterWithBaseDir(cfg, ws)
	if err != nil {
		t.Fatalf("compileProxyRouterWithBaseDir: %v", err)
	}

	cases := []struct {
		host string
		want string
	}{
		{"ads.baidu.com", "block"},
		{"www.baidu.com", "direct"},
		{"git.internal.corp", "direct"},
		{"ci-7.internal.corp", "direct"},
		{"example.com", "proxy"},
		{"1.0.1.55", "direct"},
		{"2408:8001::1", "direct"},
		{"10.1.2.3", "direct"},
		{"8.8.8.8", "proxy"},
	}
	for _, tc := range cases {
		got := router.selectOutbound(routeContext{Inbound: "mixed-in", Network: "tcp", Host: tc.host, RawHost: tc.host, Port: 443}, "")
		if got != tc.want {
			t.Fatalf("host %q: got outbound %q, want %q", tc.host, got, tc.want)
		}
	}

	// Missing .dat must fail with GEO_ASSET_MISSING.
	missingCfg := &model.ProxyConfig{
		Inbounds:  cfg.Inbounds,
		Outbounds: cfg.Outbounds,
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "proxy",
			Rules:           []model.ProxyRouteRule{{Domains: []string{"ext:missing.dat:cn"}, Outbound: "direct"}},
		},
	}
	if _, err := compileProxyRouterWithBaseDir(missingCfg, ws); err == nil || !strings.Contains(err.Error(), "GEO_ASSET_MISSING") {
		t.Fatalf("expected GEO_ASSET_MISSING error, got %v", err)
	}

	// Multiple negated !geoip rules in one rule must AND (!cn && !private), never tautological OR.
	negCfg := &model.ProxyConfig{
		Inbounds:  cfg.Inbounds,
		Outbounds: cfg.Outbounds,
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
			Rules:           []model.ProxyRouteRule{{CIDRs: []string{"!geoip:cn", "!geoip:private"}, Outbound: "proxy"}},
		},
	}
	negRouter, err := compileProxyRouterWithBaseDir(negCfg, ws)
	if err != nil {
		t.Fatalf("compile negCfg: %v", err)
	}
	if got := negRouter.selectOutbound(routeContext{Inbound: "mixed-in", Network: "tcp", Host: "1.0.1.55", RawHost: "1.0.1.55", Port: 443}, ""); got != "direct" {
		t.Fatalf("CN IP should not match [!geoip:cn, !geoip:private], got %q", got)
	}
	if got := negRouter.selectOutbound(routeContext{Inbound: "mixed-in", Network: "tcp", Host: "10.1.2.3", RawHost: "10.1.2.3", Port: 443}, ""); got != "direct" {
		t.Fatalf("private IP should not match [!geoip:cn, !geoip:private], got %q", got)
	}
	if got := negRouter.selectOutbound(routeContext{Inbound: "mixed-in", Network: "tcp", Host: "8.8.8.8", RawHost: "8.8.8.8", Port: 443}, ""); got != "proxy" {
		t.Fatalf("non-CN public IP should match [!geoip:cn, !geoip:private], got %q", got)
	}

	// Invalid inline regexp must fail compile instead of silently becoming a dead rule.
	badReCfg := &model.ProxyConfig{
		Inbounds:  cfg.Inbounds,
		Outbounds: cfg.Outbounds,
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
			Rules:           []model.ProxyRouteRule{{Domains: []string{"regexp:[unclosed"}, Outbound: "block"}},
		},
	}
	if _, err := compileProxyRouterWithBaseDir(badReCfg, ws); err == nil {
		t.Fatal("expected error for invalid inline regexp")
	}
}

func BenchmarkRouterSelectOutboundWithGeo30K(b *testing.B) {
	ws := b.TempDir()
	defer geodata.InvalidateWorkspace(ws)

	geoDir := filepath.Join(ws, geodata.SubdirName)
	if err := os.MkdirAll(geoDir, 0o750); err != nil {
		b.Fatal(err)
	}
	pfxs := make([]netip.Prefix, 0, 8192)
	for i := 0; i < 8192; i++ {
		a := byte(1 + (i>>9)&0x7f)
		c := byte((i >> 1) & 0xff)
		d := byte((i & 1) * 128)
		pfxs = append(pfxs, netip.PrefixFrom(netip.AddrFrom4([4]byte{a, byte(i & 0xfe), c, d}), 25))
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), geodata.EncodeGeoIPList([]geodata.GeoIPEntry{{Code: "CN", Prefixes: pfxs}}), 0o644); err != nil {
		b.Fatal(err)
	}
	doms := make([]geodata.DomainEntry, 0, 30000)
	for i := 0; i < 30000; i++ {
		doms = append(doms, geodata.DomainEntry{Type: geodata.DomainRoot, Value: fmt.Sprintf("svc-%d.example%d.com", i%100, i/100)})
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geosite.dat"), geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{{Code: "CN", Domains: doms}}), 0o644); err != nil {
		b.Fatal(err)
	}

	cfg := &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "in", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "proxy", Protocol: "direct"}, {Tag: "direct", Protocol: "direct"}},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "proxy",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"geosite:cn"}, Outbound: "direct"},
				{CIDRs: []string{"geoip:cn"}, Outbound: "direct"},
			},
		},
	}
	router, err := compileProxyRouterWithBaseDir(cfg, ws)
	if err != nil {
		b.Fatal(err)
	}
	rcDom := routeContext{Inbound: "in", Network: "tcp", Protocol: "tls", Host: "api.svc-42.example123.com", RawHost: "api.svc-42.example123.com", Port: 443}
	rcIP := routeContext{Inbound: "in", Network: "tcp", Host: "10.20.30.40", RawHost: "10.20.30.40", Port: 443}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = router.selectOutbound(rcDom, "")
		_ = router.selectOutbound(rcIP, "")
	}
}

func TestProxyDomainStrategyCanonicalValues(t *testing.T) {
	mkCfg := func(ds string) *model.ProxyConfig {
		return &model.ProxyConfig{
			Inbounds:  []model.ProxyInboundConfig{{Tag: "in", Protocol: "mixed", Listen: "127.0.0.1:0"}},
			Outbounds: []model.ProxyOutboundConfig{{Tag: "direct", Protocol: "direct"}},
			Routing: &model.ProxyRoutingConfig{
				DefaultOutbound: "direct",
				DomainStrategy:  ds,
			},
		}
	}
	for _, okDS := range []string{"", "AsIs", "IPOnDemand"} {
		if err := mkCfg(okDS).Validate(); err != nil {
			t.Fatalf("expected domainStrategy %q to be valid, got %v", okDS, err)
		}
	}
	for _, badDS := range []string{"as_is", "ip_on_demand", "IPIfNonMatch", "invalid"} {
		if err := mkCfg(badDS).Validate(); err == nil {
			t.Fatalf("expected domainStrategy %q to be rejected", badDS)
		}
	}
}
