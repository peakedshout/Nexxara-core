package proxy_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func sampleGeoIP(t *testing.T) ([]byte, string) {
	t.Helper()
	raw := geodata.EncodeGeoIPList([]geodata.GeoIPEntry{
		{Code: "CN", Prefixes: []netip.Prefix{netip.MustParsePrefix("1.0.1.0/24"), netip.MustParsePrefix("2408:8000::/20")}},
		{Code: "US", Prefixes: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}},
		{Code: "PRIVATE", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	})
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func sampleGeoSite(t *testing.T) ([]byte, string) {
	t.Helper()
	raw := geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{
			Code: "CN",
			Domains: []geodata.DomainEntry{
				{Type: geodata.DomainRoot, Value: "baidu.com", Attrs: []string{"cn"}},
				{Type: geodata.DomainFull, Value: "www.qq.com", Attrs: []string{"cn"}},
			},
		},
		{
			Code: "CATEGORY-ADS-ALL",
			Domains: []geodata.DomainEntry{
				{Type: geodata.DomainSubstr, Value: "doubleclick"},
			},
		},
	})
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func gzipPayload(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLayer3MountedGeoAssetsAPI_SingleChunkedCodesAndInUseDelete(t *testing.T) {
	dir := t.TempDir()
	defer geodata.InvalidateWorkspace(dir)
	defer geodata.CloseWorkspaceUploads(dir)
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}

	c, err := command.InitWithManagerConfig(t.Context(), &model.ManagerConfig{
		LocalDir: dir,
		Addr:     "127.0.0.1:0",
		Key:      "0123456789abcdef0123456789abcdef",
		LinkMode: 0,
		API:      &model.APIConfig{BearerToken: "geo-tok"},
	}, nil)
	if err != nil {
		t.Fatalf("InitWithManagerConfig: %v", err)
	}
	defer c.Close()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	doReq := func(method, path string, body io.Reader, headers map[string]string) (int, []byte) {
		req, err := http.NewRequest(method, srv.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer geo-tok")
		for k, v := range headers {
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

	// 1. Empty list initially.
	st, bs := doReq(http.MethodGet, "/api/v1/assets/geo", nil, nil)
	if st != http.StatusOK || strings.TrimSpace(string(bs)) != "[]" {
		t.Fatalf("expected empty list, got %d %s", st, string(bs))
	}

	// 2. Reject invalid name, corrupt payload, malformed sha256, and checksum mismatch.
	st, _ = doReq(http.MethodPut, "/api/v1/assets/geo/bad.txt", strings.NewReader("abc"), nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid name, got %d", st)
	}
	st, _ = doReq(http.MethodPut, "/api/v1/assets/geo/geoip.dat", strings.NewReader("not-protobuf"), nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for corrupt protobuf, got %d", st)
	}

	geoipRaw, geoipSHA := sampleGeoIP(t)
	st, bs = doReq(http.MethodPut, "/api/v1/assets/geo/geoip.dat", bytes.NewReader(geoipRaw), map[string]string{
		"X-Expected-SHA256": "not-a-64-hex-digest",
	})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), `"code":"INVALID_SHA256"`) {
		t.Fatalf("expected 400 INVALID_SHA256 on malformed hex, got %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodPut, "/api/v1/assets/geo/geoip.dat", bytes.NewReader(geoipRaw), map[string]string{
		"X-Expected-SHA256": strings.Repeat("0", 64),
	})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), `"code":"GEO_CHECKSUM_MISMATCH"`) {
		t.Fatalf("expected 400 GEO_CHECKSUM_MISMATCH on sha256 mismatch, got %d %s", st, string(bs))
	}

	// 2b. Saving an enabled proxy service before uploading geoip.dat must surface top-level code GEO_ASSET_MISSING with recovery hint.
	missingSvcYAML := `_nexxara: service
enable: true
instanceId: geo-missing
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
    - cidrs: ["geoip:cn"]
      outbound: block
`
	st, bs = doReq(http.MethodPut, "/api/v1/configs/item?path=service/geo-missing.yaml", strings.NewReader(missingSvcYAML), map[string]string{
		"Content-Type": "application/yaml",
	})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), `"code":"GEO_ASSET_MISSING"`) || !strings.Contains(string(bs), "PUT /api/v1/assets/geo/geoip.dat") {
		t.Fatalf("expected 400 top-level GEO_ASSET_MISSING with upload hint, got %d %s", st, string(bs))
	}

	// 3. Single-shot gzipped upload with X-Expected-SHA256 + X-Geo-Source + X-Geo-Tags.
	geoipGZ := gzipPayload(t, geoipRaw)
	st, bs = doReq(http.MethodPut, "/api/v1/assets/geo/geoip.dat", bytes.NewReader(geoipGZ), map[string]string{
		"Content-Encoding":  "gzip",
		"X-Expected-SHA256": geoipSHA,
		"X-Geo-Source":      "Loyalsoldier/v2ray-rules-dat@20261230",
		"X-Geo-Tags":        "cn, prod, cn",
	})
	if st != http.StatusOK {
		t.Fatalf("single-shot gzipped upload failed: %d %s", st, string(bs))
	}
	var ipMeta model.GeoAssetMeta
	if err := json.Unmarshal(bs, &ipMeta); err != nil {
		t.Fatal(err)
	}
	if ipMeta.Name != "geoip.dat" || ipMeta.Kind != "geoip" || ipMeta.SHA256 != geoipSHA || ipMeta.CodeCount != 3 {
		t.Fatalf("unexpected geoip meta: %+v", ipMeta)
	}
	if ipMeta.Source != "Loyalsoldier/v2ray-rules-dat@20261230" || len(ipMeta.Tags) != 2 || ipMeta.Tags[0] != "cn" || ipMeta.Tags[1] != "prod" {
		t.Fatalf("unexpected geoip source/tags: %+v", ipMeta)
	}

	// 3b. PATCH metadata in place (update tags only -> source preserved; reject empty patch & control chars).
	st, bs = doReq(http.MethodPatch, "/api/v1/assets/geo/geoip.dat", strings.NewReader(`{}`), map[string]string{"Content-Type": "application/json"})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), "INVALID_GEO_META") {
		t.Fatalf("expected 400 INVALID_GEO_META on empty patch, got %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodPatch, "/api/v1/assets/geo/geoip.dat", strings.NewReader(`{"source":"bad\nline"}`), map[string]string{"Content-Type": "application/json"})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), "INVALID_GEO_META") {
		t.Fatalf("expected 400 INVALID_GEO_META on control char source, got %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodPatch, "/api/v1/assets/geo/geoip.dat", strings.NewReader(`{"tags":["cn","edge"]}`), map[string]string{"Content-Type": "application/json"})
	if st != http.StatusOK {
		t.Fatalf("PATCH tags failed: %d %s", st, string(bs))
	}
	var patchedMeta model.GeoAssetMeta
	if err := json.Unmarshal(bs, &patchedMeta); err != nil {
		t.Fatal(err)
	}
	if patchedMeta.Source != "Loyalsoldier/v2ray-rules-dat@20261230" || len(patchedMeta.Tags) != 2 || patchedMeta.Tags[1] != "edge" {
		t.Fatalf("unexpected patched meta: %+v", patchedMeta)
	}

	// 4. Chunked gzipped upload for geosite.dat (2 chunks) with source + tags.
	geositeRaw, geositeSHA := sampleGeoSite(t)
	geositeGZ := gzipPayload(t, geositeRaw)
	initBody, _ := json.Marshal(model.GeoUploadInitRequest{
		TotalBytes: int64(len(geositeGZ)),
		SHA256:     geositeSHA,
		Gzip:       true,
		Source:     "custom-build@v1",
		Tags:       []string{"ads", "cn-site"},
	})
	st, bs = doReq(http.MethodPost, "/api/v1/assets/geo/geosite.dat/uploads", bytes.NewReader(initBody), map[string]string{
		"Content-Type": "application/json",
	})
	if st != http.StatusOK {
		t.Fatalf("upload init failed: %d %s", st, string(bs))
	}
	var initResp model.GeoUploadInitResponse
	if err := json.Unmarshal(bs, &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp.UploadID == "" || initResp.ChunkBytes != geodata.DefaultChunkBytes {
		t.Fatalf("unexpected init resp: %+v", initResp)
	}

	mid := len(geositeGZ) / 2
	st, bs = doReq(http.MethodPut, fmt.Sprintf("/api/v1/assets/geo/geosite.dat/uploads/%s?part=0", initResp.UploadID), bytes.NewReader(geositeGZ[:mid]), nil)
	if st != http.StatusOK {
		t.Fatalf("part 0 upload failed: %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodPut, fmt.Sprintf("/api/v1/assets/geo/geosite.dat/uploads/%s?part=1", initResp.UploadID), bytes.NewReader(geositeGZ[mid:]), nil)
	if st != http.StatusOK {
		t.Fatalf("part 1 upload failed: %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodPost, fmt.Sprintf("/api/v1/assets/geo/geosite.dat/uploads/%s/commit?reload=true", initResp.UploadID), nil, nil)
	if st != http.StatusOK {
		t.Fatalf("commit failed: %d %s", st, string(bs))
	}
	var siteMeta model.GeoAssetMeta
	if err := json.Unmarshal(bs, &siteMeta); err != nil {
		t.Fatal(err)
	}
	if siteMeta.Name != "geosite.dat" || siteMeta.Kind != "geosite" || siteMeta.SHA256 != geositeSHA || siteMeta.CodeCount != 2 {
		t.Fatalf("unexpected geosite meta: %+v", siteMeta)
	}
	if siteMeta.Source != "custom-build@v1" || len(siteMeta.Tags) != 2 || siteMeta.Tags[0] != "ads" || siteMeta.Tags[1] != "cn-site" {
		t.Fatalf("unexpected geosite source/tags: %+v", siteMeta)
	}

	// 4b. GET /api/v1/assets/geo must return persisted source/tags for both files.
	st, bs = doReq(http.MethodGet, "/api/v1/assets/geo", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list geo assets failed: %d %s", st, string(bs))
	}
	var listed []model.GeoAssetMeta
	if err := json.Unmarshal(bs, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Source != "Loyalsoldier/v2ray-rules-dat@20261230" || listed[1].Source != "custom-build@v1" {
		t.Fatalf("expected persisted source/tags in list, got %+v", listed)
	}

	// 4c. Out-of-band file content change (different SHA-256) must invalidate stale sidecar provenance.
	altSiteRaw := geodata.EncodeGeoSiteList([]geodata.GeoSiteEntry{
		{Code: "CN", Domains: []geodata.DomainEntry{{Type: geodata.DomainRoot, Value: "alt.cn"}}},
	})
	if err := os.WriteFile(filepath.Join(dir, geodata.SubdirName, "geosite.dat"), altSiteRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	geodata.InvalidateFile(dir, "geosite.dat")
	st, bs = doReq(http.MethodGet, "/api/v1/assets/geo", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("list after out-of-band edit failed: %d %s", st, string(bs))
	}
	listed = nil
	if err := json.Unmarshal(bs, &listed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bs), "custom-build@v1") || listed[1].Source != "" || len(listed[1].Tags) != 0 {
		t.Fatalf("stale source/tags should not appear after SHA-256 changed, got %+v (raw=%s)", listed[1], string(bs))
	}
	// Restore original geosite.dat so subsequent /codes check matches CATEGORY-ADS-ALL.
	st, bs = doReq(http.MethodPut, "/api/v1/assets/geo/geosite.dat", bytes.NewReader(geositeRaw), nil)
	if st != http.StatusOK {
		t.Fatalf("restore geosite.dat failed: %d %s", st, string(bs))
	}

	// 5. Query /codes with filter q=.
	st, bs = doReq(http.MethodGet, "/api/v1/assets/geo/geosite.dat/codes?q=ads&limit=10", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("codes query failed: %d %s", st, string(bs))
	}
	var codesResp model.GeoCodesResponse
	if err := json.Unmarshal(bs, &codesResp); err != nil {
		t.Fatal(err)
	}
	if codesResp.Total != 1 || len(codesResp.Codes) != 1 || codesResp.Codes[0] != "CATEGORY-ADS-ALL" {
		t.Fatalf("unexpected codes resp: %+v", codesResp)
	}

	// 6. Save enabled proxy service referencing geoip:cn -> DELETE without force must return 409 GEO_ASSET_IN_USE.
	svcYAML := `_nexxara: service
enable: true
instanceId: geo-proxy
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
    - cidrs: ["geoip:cn"]
      outbound: block
`
	st, bs = doReq(http.MethodPut, "/api/v1/configs/item?path=service/geo-proxy.yaml", strings.NewReader(svcYAML), map[string]string{
		"Content-Type": "application/yaml",
	})
	if st != http.StatusOK {
		t.Fatalf("save geo-proxy.yaml failed: %d %s", st, string(bs))
	}
	// Unknown code inside existing geoip.dat must surface top-level GEO_CODE_NOT_FOUND with /codes hint.
	badCodeYAML := strings.Replace(svcYAML, "geoip:cn", "geoip:zz-unknown", 1)
	st, bs = doReq(http.MethodPut, "/api/v1/configs/item?path=service/geo-badcode.yaml", strings.NewReader(badCodeYAML), map[string]string{
		"Content-Type": "application/yaml",
	})
	if st != http.StatusBadRequest || !strings.Contains(string(bs), `"code":"GEO_CODE_NOT_FOUND"`) || !strings.Contains(string(bs), "GET /api/v1/assets/geo/geoip.dat/codes") {
		t.Fatalf("expected 400 top-level GEO_CODE_NOT_FOUND with codes hint, got %d %s", st, string(bs))
	}
	st, bs = doReq(http.MethodDelete, "/api/v1/assets/geo/geoip.dat", nil, nil)
	if st != http.StatusConflict || !strings.Contains(string(bs), "GEO_ASSET_IN_USE") || !strings.Contains(string(bs), "?force=true") {
		t.Fatalf("expected 409 GEO_ASSET_IN_USE with ?force=true hint, got %d %s", st, string(bs))
	}

	// Force delete must succeed.
	st, bs = doReq(http.MethodDelete, "/api/v1/assets/geo/geoip.dat?force=true", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("force delete failed: %d %s", st, string(bs))
	}

	// 7. Concurrent upload session limit (4 allowed, 5th returns 429).
	for i := 0; i < geodata.MaxConcurrentUploads; i++ {
		st, bs = doReq(http.MethodPost, "/api/v1/assets/geo/custom.dat/uploads", bytes.NewReader(initBody), map[string]string{
			"Content-Type": "application/json",
		})
		if st != http.StatusOK {
			t.Fatalf("session %d init failed: %d %s", i, st, string(bs))
		}
	}
	st, bs = doReq(http.MethodPost, "/api/v1/assets/geo/custom.dat/uploads", bytes.NewReader(initBody), map[string]string{
		"Content-Type": "application/json",
	})
	if st != http.StatusTooManyRequests || !strings.Contains(string(bs), "GEO_UPLOAD_LIMIT_EXCEEDED") {
		t.Fatalf("expected 429 GEO_UPLOAD_LIMIT_EXCEEDED, got %d %s", st, string(bs))
	}
}
