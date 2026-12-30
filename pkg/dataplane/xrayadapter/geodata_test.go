package xrayadapter

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
)

func TestXrayWorkspaceGeoAssetsIsolationAndReload(t *testing.T) {
	ws := t.TempDir()
	defer geodata.InvalidateWorkspace(ws)

	nativeGeoCfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     0,
				"protocol": "socks",
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{
					"type":        "field",
					"domain":      []any{"geosite:cn"},
					"outboundTag": "direct",
				},
				map[string]any{
					"type":        "field",
					"ip":          []any{"geoip:cn"},
					"outboundTag": "block",
				},
			},
		},
	}

	// 1. Missing workspace geodata/ must fail explicitly with GEO_ASSET_MISSING.
	if err := ValidateNativeConfigWithBaseDir("xray-geo", ws, nativeGeoCfg, nil); err == nil || !strings.Contains(err.Error(), "GEO_ASSET_MISSING") {
		t.Fatalf("expected GEO_ASSET_MISSING when geodata/ is absent, got %v", err)
	}

	// 2. Native Xray "geodata" auto-downloader block must be rejected.
	withDownloader := map[string]any{
		"geodata": map[string]any{
			"cron": "0 0 * * *",
			"assets": []any{
				map[string]any{"url": "https://example.com/geoip.dat", "file": "geoip.dat"},
			},
		},
		"inbounds":  nativeGeoCfg["inbounds"],
		"outbounds": nativeGeoCfg["outbounds"],
	}
	if err := ValidateNativeConfigWithBaseDir("xray-geo-dl", ws, withDownloader, nil); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected rejection of native xray geodata downloader block, got %v", err)
	}

	// 3. Populate workspace geodata/ -> compile, instantiate, and reload must succeed.
	geoDir := filepath.Join(ws, geodata.SubdirName)
	if err := os.MkdirAll(geoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), geodata.EncodeGeoIPList([]geodata.GeoIPEntry{
		{Code: "CN", Prefixes: []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24")}},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "geosite.dat"), geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{
			Code: "CN",
			Domains: []geodata.DomainEntry{
				{Type: geodata.DomainRoot, Value: "baidu.com", Attrs: []string{"cn"}},
			},
		},
	}), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify ext:geosite.dat:cn@cn works (no ParseGeoIPRef mis-parsing of @attr) and
	// unrelated fields like outbound tag starting with "ext:" do not trigger false positives.
	nativeGeoCfg["outbounds"] = []any{
		map[string]any{"tag": "ext:direct-tag", "protocol": "freedom"},
		map[string]any{"tag": "geoip:block-tag", "protocol": "blackhole"},
	}
	nativeGeoCfg["routing"] = map[string]any{
		"rules": []any{
			map[string]any{
				"type":        "field",
				"domain":      []any{"geosite:cn", "ext:geosite.dat:cn@cn"},
				"outboundTag": "ext:direct-tag",
			},
			map[string]any{
				"type":        "field",
				"ip":          []any{"geoip:cn"},
				"outboundTag": "geoip:block-tag",
			},
		},
	}

	rt, err := NewRuntimeFromNativeWithBaseDir("xray-geo", ws, nativeGeoCfg, nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNativeWithBaseDir with workspace geodata failed: %v", err)
	}
	defer rt.Close()

	// Update geoip.dat and invoke ReloadGeoAssets.
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), geodata.EncodeGeoIPList([]geodata.GeoIPEntry{
		{Code: "CN", Prefixes: []netip.Prefix{netip.MustParsePrefix("2.2.2.0/24")}},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	geodata.InvalidateFile(ws, "geoip.dat")
	if err := ReloadGeoAssets(ws); err != nil {
		t.Fatalf("ReloadGeoAssets: %v", err)
	}

	// Case-insensitive "Env" and "Geodata" blocks must also be rejected (no JSON case-folding bypass).
	for _, key := range []string{"Env", "ENV", "Geodata", "GEODATA"} {
		badDoc := map[string]any{
			key:         map[string]any{"foo": "bar"},
			"inbounds":  nativeGeoCfg["inbounds"],
			"outbounds": nativeGeoCfg["outbounds"],
		}
		if err := ValidateNativeConfigWithBaseDir("xray-case-bypass", ws, badDoc, nil); err == nil || !strings.Contains(err.Error(), "disallowed") {
			t.Fatalf("expected rejection of case-variant %q block, got %v", key, err)
		}
	}

	// Uppercase "Routing" referencing a missing .dat must still trigger GEO_ASSET_MISSING.
	capRouting := map[string]any{
		"inbounds":  nativeGeoCfg["inbounds"],
		"outbounds": nativeGeoCfg["outbounds"],
		"Routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "ip": []any{"ext:absent.dat:cn"}, "outboundTag": "ext:direct-tag"},
			},
		},
	}
	if err := ValidateNativeConfigWithBaseDir("xray-cap-routing", ws, capRouting, nil); err == nil || !strings.Contains(err.Error(), "GEO_ASSET_MISSING") {
		t.Fatalf("expected GEO_ASSET_MISSING for capitalized Routing block, got %v", err)
	}
}
