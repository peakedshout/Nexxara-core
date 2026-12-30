package e2e_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func TestE2E_GeoAssets_ClusterProxyChunkedPushAndDualEngine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("geo-e2e-mesh", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	makeNode := func(name string, tier model.ClusterTier, idTier string, infra []string, seedAddrs []string) (*sdk.Node, string, string, string) {
		ws := t.TempDir()
		t.Cleanup(func() { geodata.InvalidateWorkspace(ws) })
		_ = os.MkdirAll(filepath.Join(ws, "service"), 0o750)

		id, keyFile, certFile, caFile := savePKIMaterial(t, ws, ca, name, idTier, infra)
		clusterPort := freePort(t)
		listenAddr := fmt.Sprintf("tcp://127.0.0.1:%d", clusterPort)
		var seedSpecs []model.ClusterSeedSpec
		for _, a := range seedAddrs {
			seedSpecs = append(seedSpecs, model.ClusterSeedSpec{Addrs: []string{a}})
		}
		mc := &model.ManagerConfig{
			LocalDir: ws,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			Identity: &model.IdentityConfig{
				KeyPath:    keyFile,
				CertPath:   certFile,
				CACertPath: caFile,
			},
			API: &model.APIConfig{
				BearerToken: "tok-" + name,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "geo-e2e-mesh",
				NodeName:    name,
				Tier:        tier,
				Listen:      []model.ListenEndpointConfig{{Addr: listenAddr}},
				Runtime: &model.ClusterRuntimeConfig{
					Reachability:    "public",
					Visibility:      "summary",
					SyncIntervalSec: 1,
					Seeds:           seedSpecs,
				},
			},
		}
		node, err := sdk.NewNode(sdk.NodeOptions{
			Config:       mc,
			ListenAddr:   "127.0.0.1:0",
			ForceBuiltin: true,
		})
		if err != nil {
			t.Fatalf("NewNode %s: %v", name, err)
		}
		if err := node.Start(ctx); err != nil {
			t.Fatalf("Start %s: %v", name, err)
		}
		t.Cleanup(func() { _ = node.Stop() })
		return node, id.PeerID, "http://" + node.Addr(), listenAddr
	}

	_, _, seedBase, seedClusterAddr := makeNode("seed", model.ClusterTierSeed, identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay}, nil)
	_, memberPeerID, memberBase, _ := makeNode("member", model.ClusterTierMember, identity.TierMember, nil, []string{seedClusterAddr})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, seedBase+"/api/v1/cluster/nodes", nil)
		req.Header.Set("Authorization", "Bearer tok-seed")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			bs, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(bs), memberPeerID) {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}

	geoipRaw := geodata.EncodeGeoIPList([]geodata.GeoIPEntry{
		{Code: "CN", Prefixes: []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24")}},
	})
	geoipSum := sha256.Sum256(geoipRaw)
	geoipSHA := hex.EncodeToString(geoipSum[:])

	geositeRaw := geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{Code: "CN", Domains: []geodata.DomainEntry{{Type: geodata.DomainRoot, Value: "baidu.com"}}},
	})
	geositeSum := sha256.Sum256(geositeRaw)
	geositeSHA := hex.EncodeToString(geositeSum[:])

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(geositeRaw)
	_ = gzw.Close()
	geositeGZ := gzBuf.Bytes()

	proxyReq := func(method, sub string, body io.Reader, hdrs map[string]string) (int, []byte) {
		u := fmt.Sprintf("%s/api/v1/cluster/nodes/%s/proxy%s", seedBase, memberPeerID, sub)
		req, err := http.NewRequest(method, u, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer tok-seed")
		req.Header.Set("X-Target-Authorization", "Bearer tok-member")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		bs, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, bs
	}

	// 1a. Proxied single-shot upload with mismatched X-Expected-SHA256 must fail with 400 GEO_CHECKSUM_MISMATCH
	// (proving executeLocalProxy forwards X-Expected-SHA256 to the target node).
	var ipGZ bytes.Buffer
	ipGZW := gzip.NewWriter(&ipGZ)
	_, _ = ipGZW.Write(geoipRaw)
	_ = ipGZW.Close()

	st, bs := proxyReq(http.MethodPut, "/assets/geo/geoip.dat", bytes.NewReader(ipGZ.Bytes()), map[string]string{
		"Content-Encoding":  "gzip",
		"X-Expected-SHA256": strings.Repeat("0", 64),
	})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), "GEO_CHECKSUM_MISMATCH") {
		t.Fatalf("expected 400 GEO_CHECKSUM_MISMATCH through cluster proxy, got %d %s", st, string(bs))
	}

	// 1b. Proxied single-shot gzipped upload of geoip.dat with matching X-Expected-SHA256 + X-Geo-Source/Tags must succeed
	// (proving executeLocalProxy forwards Content-Encoding, X-Expected-SHA256, X-Geo-Source, and X-Geo-Tags).
	st, bs = proxyReq(http.MethodPut, "/assets/geo/geoip.dat", bytes.NewReader(ipGZ.Bytes()), map[string]string{
		"Content-Encoding":  "gzip",
		"X-Expected-SHA256": geoipSHA,
		"X-Geo-Source":      "loyalsoldier@20261230",
		"X-Geo-Tags":        "cn,edge",
	})
	if st != http.StatusOK {
		t.Fatalf("proxied single-shot gzipped geoip upload failed: %d %s", st, string(bs))
	}
	var ipMeta model.GeoAssetMeta
	if err := json.Unmarshal(bs, &ipMeta); err != nil {
		t.Fatal(err)
	}
	if ipMeta.Source != "loyalsoldier@20261230" || len(ipMeta.Tags) != 2 || ipMeta.Tags[0] != "cn" || ipMeta.Tags[1] != "edge" {
		t.Fatalf("proxied single-shot source/tags not preserved: %+v", ipMeta)
	}

	// 2. Chunked gzipped upload of geosite.dat through cluster/nodes/{peerId}/proxy with source/tags.
	initBody, _ := json.Marshal(model.GeoUploadInitRequest{
		TotalBytes: int64(len(geositeGZ)),
		SHA256:     geositeSHA,
		Gzip:       true,
		Source:     "hub-cache@v2",
		Tags:       []string{"cn-site"},
	})
	st, bs = proxyReq(http.MethodPost, "/assets/geo/geosite.dat/uploads", bytes.NewReader(initBody), map[string]string{
		"Content-Type": "application/json",
	})
	if st != http.StatusOK {
		t.Fatalf("proxied upload init failed: %d %s", st, string(bs))
	}
	var initResp model.GeoUploadInitResponse
	if err := json.Unmarshal(bs, &initResp); err != nil {
		t.Fatal(err)
	}
	mid := len(geositeGZ) / 2
	st, bs = proxyReq(http.MethodPut, fmt.Sprintf("/assets/geo/geosite.dat/uploads/%s?part=0", initResp.UploadID), bytes.NewReader(geositeGZ[:mid]), nil)
	if st != http.StatusOK {
		t.Fatalf("proxied part 0 failed: %d %s", st, string(bs))
	}
	st, bs = proxyReq(http.MethodPut, fmt.Sprintf("/assets/geo/geosite.dat/uploads/%s?part=1", initResp.UploadID), bytes.NewReader(geositeGZ[mid:]), nil)
	if st != http.StatusOK {
		t.Fatalf("proxied part 1 failed: %d %s", st, string(bs))
	}
	st, bs = proxyReq(http.MethodPost, fmt.Sprintf("/assets/geo/geosite.dat/uploads/%s/commit?reload=true", initResp.UploadID), nil, nil)
	if st != http.StatusOK {
		t.Fatalf("proxied commit failed: %d %s", st, string(bs))
	}
	var siteMeta model.GeoAssetMeta
	if err := json.Unmarshal(bs, &siteMeta); err != nil {
		t.Fatal(err)
	}
	if siteMeta.Source != "hub-cache@v2" || len(siteMeta.Tags) != 1 || siteMeta.Tags[0] != "cn-site" {
		t.Fatalf("proxied chunked source/tags not preserved: %+v", siteMeta)
	}

	// 2b. Proxied PATCH /assets/geo/geosite.dat updates tags in place.
	st, bs = proxyReq(http.MethodPatch, "/assets/geo/geosite.dat", strings.NewReader(`{"tags":["cn-site","prod"]}`), map[string]string{
		"Content-Type": "application/json",
	})
	if st != http.StatusOK || !strings.Contains(string(bs), `"prod"`) || !strings.Contains(string(bs), `"hub-cache@v2"`) {
		t.Fatalf("proxied PATCH geo metadata failed: %d %s", st, string(bs))
	}

	// 3. Oversized (> 4 MiB) proxied body must return 413 PAYLOAD_TOO_LARGE instead of silently truncating.
	big := make([]byte, (4<<20)+16)
	st, bs = proxyReq(http.MethodPut, "/assets/geo/huge.dat", bytes.NewReader(big), nil)
	if st != http.StatusRequestEntityTooLarge || !strings.Contains(string(bs), "PAYLOAD_TOO_LARGE") {
		t.Fatalf("expected 413 PAYLOAD_TOO_LARGE on >4MiB cluster proxy body, got %d %s", st, string(bs))
	}

	// 4. Verify both engine: proxy and engine: xray configs referencing geoip:cn + geosite:cn validate cleanly on member.
	saveSvc := func(path, yamlText string) {
		req, _ := http.NewRequest(http.MethodPut, memberBase+"/api/v1/configs/item?path="+path, strings.NewReader(yamlText))
		req.Header.Set("Authorization", "Bearer tok-member")
		req.Header.Set("Content-Type", "application/yaml")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("save %s failed: %d %s", path, resp.StatusCode, string(body))
		}
	}

	saveSvc("service/proxy-geo.yaml", `_nexxara: service
enable: true
instanceId: proxy-geo
engine: proxy
inbounds:
  - tag: mixed-in
    protocol: mixed
    listen: 127.0.0.1:0
outbounds:
  - tag: direct
    protocol: direct
  - tag: block
    protocol: block
routing:
  defaultOutbound: direct
  rules:
    - domains: ["geosite:cn"]
      outbound: direct
    - cidrs: ["geoip:cn"]
      outbound: block
`)

	saveSvc("service/xray-geo.yaml", `_nexxara: service
enable: true
instanceId: xray-geo
engine: xray
inbounds:
  - tag: socks-in
    listen: 127.0.0.1
    port: 0
    protocol: socks
outbounds:
  - tag: direct
    protocol: freedom
  - tag: block
    protocol: blackhole
routing:
  rules:
    - type: field
      domain: ["geosite:cn"]
      outboundTag: direct
    - type: field
      ip: ["geoip:cn"]
      outboundTag: block
`)
}
