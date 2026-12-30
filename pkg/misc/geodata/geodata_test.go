package geodata

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestValidateAssetName(t *testing.T) {
	good := []string{"geoip.dat", "geosite.dat", "custom_v2-1.dat", "A.dat", "01.dat"}
	for _, g := range good {
		if err := ValidateAssetName(g); err != nil {
			t.Fatalf("expected valid name %q, got %v", g, err)
		}
	}
	bad := []string{
		"", ".dat", ".hidden.dat", "../geoip.dat", "a/b.dat", "a\\b.dat",
		"geoip.txt", "geoip..dat", "-lead.dat", "_lead.dat", "bad name.dat",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.dat",
	}
	for _, b := range bad {
		if err := ValidateAssetName(b); !errors.Is(err, ErrInvalidGeoName) {
			t.Fatalf("expected ErrInvalidGeoName for %q, got %v", b, err)
		}
	}
}

func TestParseGeoRefs(t *testing.T) {
	ref, ok, err := ParseGeoIPRef("geoip:cn")
	if err != nil || !ok || ref.File != "geoip.dat" || ref.Code != "CN" || ref.Reverse {
		t.Fatalf("unexpected geoip:cn parse: %+v ok=%v err=%v", ref, ok, err)
	}
	ref, ok, err = ParseGeoIPRef("!geoip:cn")
	if err != nil || !ok || !ref.Reverse || ref.Code != "CN" {
		t.Fatalf("unexpected !geoip:cn parse: %+v ok=%v err=%v", ref, ok, err)
	}
	ref, ok, err = ParseGeoIPRef("geoip:!private")
	if err != nil || !ok || !ref.Reverse || ref.Code != "PRIVATE" {
		t.Fatalf("unexpected geoip:!private parse: %+v ok=%v err=%v", ref, ok, err)
	}
	ref, ok, err = ParseGeoIPRef("ext:custom.dat:us")
	if err != nil || !ok || ref.File != "custom.dat" || ref.Code != "US" || ref.Reverse {
		t.Fatalf("unexpected ext geoip parse: %+v ok=%v err=%v", ref, ok, err)
	}
	if _, ok, err := ParseGeoIPRef("10.0.0.0/8"); err != nil || ok {
		t.Fatalf("plain CIDR should not be geoip ref: ok=%v err=%v", ok, err)
	}
	if _, _, err := ParseGeoIPRef("ext:../evil.dat:cn"); err == nil {
		t.Fatal("expected traversal rejection for ext:../evil.dat:cn")
	}

	sref, ok, err := ParseGeoSiteRef("geosite:geolocation-!cn@cn@!ads")
	if err != nil || !ok || sref.File != "geosite.dat" || sref.Code != "GEOLOCATION-!CN" || sref.Attrs != "cn@!ads" {
		t.Fatalf("unexpected geosite parse: %+v ok=%v err=%v", sref, ok, err)
	}
	sref, ok, err = ParseGeoSiteRef("ext:corp.dat:internal")
	if err != nil || !ok || sref.File != "corp.dat" || sref.Code != "INTERNAL" {
		t.Fatalf("unexpected ext geosite parse: %+v ok=%v err=%v", sref, ok, err)
	}
	if _, _, err := ParseGeoSiteRef("geosite:cn@"); err == nil {
		t.Fatal("expected error on trailing @ attr")
	}
}

func TestGeoIPWireInspectAndMatcher(t *testing.T) {
	raw := EncodeGeoIPList([]GeoIPEntry{
		{
			Code: "cn",
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("1.0.1.0/24"),
				netip.MustParsePrefix("1.0.2.0/24"),
				netip.MustParsePrefix("1.0.3.0/24"),
				netip.MustParsePrefix("2408:8000::/20"),
			},
		},
		{
			Code: "private",
			Prefixes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("fc00::/7"),
			},
		},
	})

	insp, err := InspectBytes(raw, "geoip.dat")
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	if insp.Kind != "geoip" || insp.CodeCount != 2 || insp.Codes[0] != "CN" || insp.Codes[1] != "PRIVATE" {
		t.Fatalf("unexpected inspect: %+v", insp)
	}

	pfxs, rev, err := DecodeGeoIPCode(raw, "CN")
	if err != nil || rev || len(pfxs) != 4 {
		t.Fatalf("DecodeGeoIPCode: len=%d rev=%v err=%v", len(pfxs), rev, err)
	}
	ipset := NewIPSet(pfxs)
	// Adjacent 1.0.1.0/24 + 1.0.2.0/24 + 1.0.3.0/24 should merge into 1 contiguous range.
	if len(ipset.v4) != 1 {
		t.Fatalf("expected merged IPv4 range count 1, got %d", len(ipset.v4))
	}
	if !ipset.Match(netip.MustParseAddr("1.0.2.42")) {
		t.Fatal("expected 1.0.2.42 match")
	}
	if !ipset.Match(netip.MustParseAddr("::ffff:1.0.1.5")) {
		t.Fatal("expected IPv4-mapped IPv6 match")
	}
	if ipset.Match(netip.MustParseAddr("1.0.4.1")) {
		t.Fatal("unexpected 1.0.4.1 match")
	}
	if !ipset.Match(netip.MustParseAddr("2408:8001::1")) {
		t.Fatal("expected IPv6 match")
	}
	if ipset.Match(netip.MustParseAddr("2001:4860:4860::8888")) {
		t.Fatal("unexpected IPv6 match")
	}
}

func TestGeoSiteWireInspectAndMatcher(t *testing.T) {
	raw := EncodeGeoSiteList([]GeoSiteEntry{
		{
			Code: "test-cat",
			Domains: []DomainEntry{
				{Type: DomainFull, Value: "exact.example.com", Attrs: []string{"cn"}},
				{Type: DomainRoot, Value: "corp.example.org", Attrs: []string{"cn", "internal"}},
				{Type: DomainSubstr, Value: "tracker-kw", Attrs: []string{"ads"}},
				{Type: DomainRegex, Value: `^cdn-[0-9]+\.assets\.net$`},
			},
		},
	})

	insp, err := InspectBytes(raw, "geosite.dat")
	if err != nil {
		t.Fatalf("InspectBytes: %v", err)
	}
	if insp.Kind != "geosite" || insp.CodeCount != 1 || insp.Codes[0] != "TEST-CAT" {
		t.Fatalf("unexpected inspect: %+v", insp)
	}

	allDomains, err := DecodeGeoSiteCode(raw, "test-cat", "")
	if err != nil || len(allDomains) != 4 {
		t.Fatalf("DecodeGeoSiteCode all: len=%d err=%v", len(allDomains), err)
	}
	ds := NewDomainSet(allDomains)
	if !ds.Match("exact.example.com") || ds.Match("sub.exact.example.com") {
		t.Fatal("full domain match mismatch")
	}
	if !ds.Match("corp.example.org") || !ds.Match("a.b.corp.example.org") || ds.Match("notcorp.example.org") {
		t.Fatal("root domain suffix trie match mismatch")
	}
	if !ds.Match("foo-tracker-kw-bar.net") {
		t.Fatal("substr match mismatch")
	}
	if !ds.Match("cdn-42.assets.net") || ds.Match("cdn-abc.assets.net") {
		t.Fatal("regex match mismatch")
	}

	cnOnly, err := DecodeGeoSiteCode(raw, "test-cat", "cn@!internal")
	if err != nil || len(cnOnly) != 1 || cnOnly[0].Value != "exact.example.com" {
		t.Fatalf("attr filter mismatch: %+v err=%v", cnOnly, err)
	}
}

func TestInspectBytesRejectsCorruptData(t *testing.T) {
	badInputs := [][]byte{
		{},
		[]byte("not a protobuf file at all"),
		{0x0a, 0xff, 0xff},                 // truncated varint length
		{0x0a, 0x05, 0x0a, 0x02, 'C', 'N'}, // truncated entry
	}
	for i, b := range badInputs {
		if _, err := InspectBytes(b, "geoip.dat"); !errors.Is(err, ErrGeoInvalidFormat) {
			t.Fatalf("case %d: expected ErrGeoInvalidFormat, got %v", i, err)
		}
	}
}

func TestWorkspaceCacheAndInvalidation(t *testing.T) {
	ws := t.TempDir()
	defer InvalidateWorkspace(ws)

	if err := HasCode(ws, "geoip.dat", "CN"); !errors.Is(err, ErrGeoAssetMissing) {
		t.Fatalf("expected ErrGeoAssetMissing, got %v", err)
	}

	geoDir := filepath.Join(ws, SubdirName)
	if err := os.MkdirAll(geoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	v1 := EncodeGeoIPList([]GeoIPEntry{{
		Code:     "CN",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")},
	}})
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), v1, 0o644); err != nil {
		t.Fatal(err)
	}

	set1, _, err := LoadIPSet(ws, "geoip.dat", "cn")
	if err != nil {
		t.Fatalf("LoadIPSet v1: %v", err)
	}
	if !set1.Match(netip.MustParseAddr("1.1.1.9")) || set1.Match(netip.MustParseAddr("2.2.2.9")) {
		t.Fatal("v1 IPSet mismatch")
	}

	// Replace file and invalidate cache -> must load v2.
	v2 := EncodeGeoIPList([]GeoIPEntry{{
		Code:     "CN",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("2.2.2.0/24")},
	}})
	if err := os.WriteFile(filepath.Join(geoDir, "geoip.dat"), v2, 0o644); err != nil {
		t.Fatal(err)
	}
	InvalidateFile(ws, "geoip.dat")

	set2, _, err := LoadIPSet(ws, "geoip.dat", "CN")
	if err != nil {
		t.Fatalf("LoadIPSet v2: %v", err)
	}
	if set2.Match(netip.MustParseAddr("1.1.1.9")) || !set2.Match(netip.MustParseAddr("2.2.2.9")) {
		t.Fatal("v2 IPSet mismatch after invalidation")
	}
}

func TestRegression_SuffixTrieDotOnly_IPv4MappedPrefix_CrossKindAndEmptyNegAttr(t *testing.T) {
	// 1. Dot-only domain must never wipe suffix trie root.
	ds := NewDomainSet([]DomainEntry{
		{Type: DomainRoot, Value: "google.com"},
		{Type: DomainRoot, Value: "..."},
		{Type: DomainRoot, Value: "a..b.com"},
	})
	if !ds.Match("mail.google.com") || !ds.Match("google.com") {
		t.Fatal("suffix trie root was wiped by malformed dot-only domain")
	}

	// 2. IPv4-mapped IPv6 prefix < /96 must be masked before Is4In6 check (never silently dropped).
	p64 := netip.MustParsePrefix("::ffff:192.0.2.1/64")
	ipset := NewIPSet([]netip.Prefix{p64})
	if !ipset.Match(netip.MustParseAddr("0:0:0:0:1::1")) {
		t.Fatal("expected masked /64 IPv6 prefix match")
	}
	// EncodeGeoIPList on ::ffff:1.2.3.0/120 must emit valid IPv4 /24.
	encoded := EncodeGeoIPList([]GeoIPEntry{{
		Code:     "V4IN6",
		Prefixes: []netip.Prefix{netip.MustParsePrefix("::ffff:1.2.3.0/120")},
	}})
	if _, err := InspectBytes(encoded, "geoip.dat"); err != nil {
		t.Fatalf("InspectBytes on encoded 4-in-6 prefix failed: %v", err)
	}

	// 3. Reject empty negated attribute @!.
	if _, _, err := ParseGeoSiteRef("geosite:cn@!"); err == nil {
		t.Fatal("expected error for geosite:cn@!")
	}

	// 4. Cross-kind .dat check & TOML []map[string]any ref scanning.
	ws := t.TempDir()
	defer InvalidateWorkspace(ws)
	geoDir := filepath.Join(ws, SubdirName)
	_ = os.MkdirAll(geoDir, 0o750)
	_ = os.WriteFile(filepath.Join(geoDir, "geoip.dat"), encoded, 0o644)
	if err := HasTypedCode(ws, "geoip.dat", "geosite", "V4IN6"); !errors.Is(err, ErrGeoInvalidFormat) {
		t.Fatalf("expected ErrGeoInvalidFormat on cross-kind geoip->geosite check, got %v", err)
	}
	if _, err := LoadDomainSet(ws, "geoip.dat", "V4IN6", ""); !errors.Is(err, ErrGeoInvalidFormat) {
		t.Fatalf("expected ErrGeoInvalidFormat loading geoip.dat as DomainSet, got %v", err)
	}

	// 5. TOML []map[string]any + Xray dns outbound settings.rules[].domain.
	refs := CollectConfigGeoAssetRefs(
		nil, nil,
		[]map[string]any{
			{
				"protocol": "dns",
				"settings": map[string]any{
					"rules": []map[string]any{
						{"action": "drop", "domain": []string{"ext:custom.dat:ads"}},
					},
				},
			},
		},
		nil,
	)
	if len(refs) != 1 || refs[0] != "custom.dat" {
		t.Fatalf("expected [custom.dat] from TOML dns outbound rules, got %v", refs)
	}
}

func TestPatchMetaSidecarConcurrentNoLostUpdate(t *testing.T) {
	ws := t.TempDir()
	defer InvalidateWorkspace(ws)

	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := SetMetaSidecar(ws, "geoip.dat", sha, "init-src", []string{"init"}); err != nil {
		t.Fatalf("SetMetaSidecar: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	srcVal := "loyalsoldier@v3"
	tagsVal := []string{"cn", "prod"}

	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, err := PatchMetaSidecar(ws, "geoip.dat", sha, &srcVal, nil)
		errCh <- err
	}()
	go func() {
		defer wg.Done()
		_, _, err := PatchMetaSidecar(ws, "geoip.dat", sha, nil, &tagsVal)
		errCh <- err
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent PatchMetaSidecar failed: %v", err)
		}
	}

	got := LoadMetaSidecar(ws)["geoip.dat"]
	if got.Source != srcVal || len(got.Tags) != 2 || got.Tags[0] != "cn" || got.Tags[1] != "prod" {
		t.Fatalf("lost update detected after concurrent partial PATCHes: %+v", got)
	}
}

func BenchmarkIPSetMatch8K(b *testing.B) {
	pfxs := make([]netip.Prefix, 0, 8192)
	for i := 0; i < 8192; i++ {
		a := byte(1 + (i>>9)&0x7f)
		c := byte((i >> 1) & 0xff)
		d := byte((i & 1) * 128)
		pfxs = append(pfxs, netip.PrefixFrom(netip.AddrFrom4([4]byte{a, byte(i & 0xfe), c, d}), 25))
	}
	set := NewIPSet(pfxs)
	ipHit := netip.MustParseAddr("10.20.30.40")
	ipMiss := netip.MustParseAddr("203.0.113.5")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = set.Match(ipHit)
		_ = set.Match(ipMiss)
	}
}

func BenchmarkDomainSetMatch30K(b *testing.B) {
	entries := make([]DomainEntry, 0, 30000)
	for i := 0; i < 30000; i++ {
		entries = append(entries, DomainEntry{
			Type:  DomainRoot,
			Value: fmt.Sprintf("svc-%d.example%d.com", i%100, i/100),
		})
	}
	ds := NewDomainSet(entries)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ds.Match("api.v2.svc-42.example123.com")
		_ = ds.Match("unmatched.domain.org")
	}
}
