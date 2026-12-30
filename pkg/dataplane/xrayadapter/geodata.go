package xrayadapter

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	commongeodata "github.com/xtls/xray-core/common/geodata"

	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	xrayAssetLocationEnv      = "XRAY_LOCATION_ASSET"
	xrayAssetLocationLowerEnv = "xray.location.asset"
)

var (
	xrayGeoMu     sync.Mutex
	lastGeoDir    string
	lastGeoDigest string
)

type geoRefCheck struct {
	raw      string
	wantKind string // "geoip" | "geosite"
	ref      geodata.GeoRef
}

type geoRefCollector struct {
	seen   map[string]struct{}
	checks []geoRefCheck
}

func newGeoRefCollector() *geoRefCollector {
	return &geoRefCollector{seen: make(map[string]struct{})}
}

func (c *geoRefCollector) addSite(s string) error {
	ref, ok, err := geodata.ParseXrayGeoSiteRef(s)
	if !ok {
		return nil
	}
	if err != nil {
		return fmt.Errorf("xrayadapter: INVALID_GEO_NAME (%s): %w", s, err)
	}
	key := "site|" + ref.File + "|" + ref.Code
	if _, dup := c.seen[key]; !dup {
		c.seen[key] = struct{}{}
		c.checks = append(c.checks, geoRefCheck{raw: s, wantKind: "geosite", ref: ref})
	}
	return nil
}

func (c *geoRefCollector) addIP(s string) error {
	ref, ok, err := geodata.ParseXrayGeoIPRef(s)
	if !ok {
		return nil
	}
	if err != nil {
		return fmt.Errorf("xrayadapter: INVALID_GEO_NAME (%s): %w", s, err)
	}
	key := "ip|" + ref.File + "|" + ref.Code
	if _, dup := c.seen[key]; !dup {
		c.seen[key] = struct{}{}
		c.checks = append(c.checks, geoRefCheck{raw: s, wantKind: "geoip", ref: ref})
	}
	return nil
}

func (c *geoRefCollector) addSiteList(v any) error {
	switch x := v.(type) {
	case string:
		return c.addSite(x)
	case []any:
		for _, item := range x {
			if s, ok := item.(string); ok {
				if err := c.addSite(s); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *geoRefCollector) addIPList(v any) error {
	switch x := v.(type) {
	case string:
		return c.addIP(x)
	case []any:
		for _, item := range x {
			if s, ok := item.(string); ok {
				if err := c.addIP(s); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// collectFoldValues returns ALL non-nil map values whose key matches any name case-insensitively,
// preventing duplicate-case or capitalized JSON keys from bypassing validation.
func collectFoldValues(m map[string]any, names ...string) []any {
	var out []any
	for k, v := range m {
		if v == nil {
			continue
		}
		for _, want := range names {
			if strings.EqualFold(k, want) {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

func hasFoldKeyNonNil(m map[string]any, name string) bool {
	for k, v := range m {
		if v != nil && strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// validateWorkspaceGeoRefs verifies that native Xray configs do not use Xray's built-in
// external geodata auto-downloader (case-insensitively) or process-global env block, and
// that every geoip:/geosite:/ext: reference in routing, dns, sniffing, and outbound rule
// fields resolves strictly inside <baseDir>/geodata/ with matching asset kind.
func validateWorkspaceGeoRefs(doc map[string]any, baseDir string) (bool, error) {
	if hasFoldKeyNonNil(doc, "geodata") {
		return false, fmt.Errorf("xrayadapter: native xray \"geodata\" block is disallowed; manage Geo assets offline via /api/v1/assets/geo")
	}

	col := newGeoRefCollector()

	// 1. routing.rules[].{domain,domains} (site) and {ip,source,sourceIP,localIP} (ip).
	for _, rawRT := range collectFoldValues(doc, "routing") {
		rt, ok := rawRT.(map[string]any)
		if !ok {
			continue
		}
		for _, rawRules := range collectFoldValues(rt, "rules") {
			rules, ok := rawRules.([]any)
			if !ok {
				continue
			}
			for _, rawRule := range rules {
				rule, ok := rawRule.(map[string]any)
				if !ok {
					continue
				}
				for _, v := range collectFoldValues(rule, "domain", "domains") {
					if err := col.addSiteList(v); err != nil {
						return false, err
					}
				}
				for _, v := range collectFoldValues(rule, "ip", "source", "sourceIP", "localIP") {
					if err := col.addIPList(v); err != nil {
						return false, err
					}
				}
			}
		}
	}

	// 2. dns.hosts (keys as site) and dns.servers[].{domains,domain} (site) + {expectIPs,expectedIPs,unexpectedIPs} (ip).
	for _, rawDNS := range collectFoldValues(doc, "dns") {
		dnsMap, ok := rawDNS.(map[string]any)
		if !ok {
			continue
		}
		for _, rawHosts := range collectFoldValues(dnsMap, "hosts") {
			if hosts, ok := rawHosts.(map[string]any); ok {
				for k := range hosts {
					if err := col.addSite(k); err != nil {
						return false, err
					}
				}
			}
		}
		for _, rawSrvs := range collectFoldValues(dnsMap, "servers") {
			servers, ok := rawSrvs.([]any)
			if !ok {
				continue
			}
			for _, rawSrv := range servers {
				srv, ok := rawSrv.(map[string]any)
				if !ok {
					continue
				}
				for _, v := range collectFoldValues(srv, "domains", "domain") {
					if err := col.addSiteList(v); err != nil {
						return false, err
					}
				}
				for _, v := range collectFoldValues(srv, "expectIPs", "expectedIPs", "unexpectedIPs") {
					if err := col.addIPList(v); err != nil {
						return false, err
					}
				}
			}
		}
	}

	// 3. inbounds[].sniffing.{domainsExcluded (site), ipsExcluded (ip)}.
	for _, rawIns := range collectFoldValues(doc, "inbounds") {
		inbounds, ok := rawIns.([]any)
		if !ok {
			continue
		}
		for _, rawIn := range inbounds {
			in, ok := rawIn.(map[string]any)
			if !ok {
				continue
			}
			for _, rawSniff := range collectFoldValues(in, "sniffing") {
				sniff, ok := rawSniff.(map[string]any)
				if !ok {
					continue
				}
				for _, v := range collectFoldValues(sniff, "domainsExcluded") {
					if err := col.addSiteList(v); err != nil {
						return false, err
					}
				}
				for _, v := range collectFoldValues(sniff, "ipsExcluded") {
					if err := col.addIPList(v); err != nil {
						return false, err
					}
				}
			}
		}
	}

	// 4. outbounds[].settings.{ipsBlocked, finalRules[].ip} (freedom ip) and settings.rules[].domain (dns outbound site).
	for _, rawOuts := range collectFoldValues(doc, "outbounds") {
		outbounds, ok := rawOuts.([]any)
		if !ok {
			continue
		}
		for _, rawOut := range outbounds {
			ob, ok := rawOut.(map[string]any)
			if !ok {
				continue
			}
			proto := ""
			for _, pv := range collectFoldValues(ob, "protocol") {
				if s, ok := pv.(string); ok {
					proto = strings.ToLower(strings.TrimSpace(s))
				}
			}
			for _, rawSettings := range collectFoldValues(ob, "settings") {
				settings, ok := rawSettings.(map[string]any)
				if !ok {
					continue
				}
				switch proto {
				case "freedom":
					for _, v := range collectFoldValues(settings, "ipsBlocked") {
						if err := col.addIPList(v); err != nil {
							return false, err
						}
					}
					for _, rawFRs := range collectFoldValues(settings, "finalRules") {
						if frs, ok := rawFRs.([]any); ok {
							for _, rawFR := range frs {
								if fr, ok := rawFR.(map[string]any); ok {
									for _, v := range collectFoldValues(fr, "ip") {
										if err := col.addIPList(v); err != nil {
											return false, err
										}
									}
								}
							}
						}
					}
				case "dns":
					for _, rawRules := range collectFoldValues(settings, "rules") {
						if drs, ok := rawRules.([]any); ok {
							for _, rawDR := range drs {
								if dr, ok := rawDR.(map[string]any); ok {
									for _, v := range collectFoldValues(dr, "domain") {
										if err := col.addSiteList(v); err != nil {
											return false, err
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	if len(col.checks) == 0 {
		return false, nil
	}
	if strings.TrimSpace(baseDir) == "" {
		return true, model.WrapCoded("GEO_ASSET_MISSING", fmt.Errorf("xrayadapter: GEO_ASSET_MISSING (%s): workspace directory is required to resolve geodata/ (upload via PUT /api/v1/assets/geo/%s)", col.checks[0].raw, col.checks[0].ref.File))
	}
	for _, chk := range col.checks {
		if err := geodata.HasTypedCode(baseDir, chk.ref.File, chk.wantKind, chk.ref.Code); err != nil {
			if errors.Is(err, geodata.ErrGeoAssetMissing) {
				return true, model.WrapCoded("GEO_ASSET_MISSING", fmt.Errorf("xrayadapter: GEO_ASSET_MISSING (%s): %w (upload via PUT /api/v1/assets/geo/%s)", chk.raw, err, chk.ref.File))
			}
			if errors.Is(err, geodata.ErrGeoCodeNotFound) {
				return true, model.WrapCoded("GEO_CODE_NOT_FOUND", fmt.Errorf("xrayadapter: GEO_CODE_NOT_FOUND (%s): %w (inspect available codes via GET /api/v1/assets/geo/%s/codes)", chk.raw, err, chk.ref.File))
			}
			return true, model.WrapCoded("GEO_INVALID_FORMAT", fmt.Errorf("xrayadapter: GEO_INVALID_FORMAT (%s): %w", chk.raw, err))
		}
	}
	return true, nil
}

// setAssetEnvLocked binds both XRAY_LOCATION_ASSET and lowercase xray.location.asset
// (which Xray checks first) to geoDir and returns a restore function.
func setAssetEnvLocked(geoDir string) func() {
	prevUpper, hadUpper := os.LookupEnv(xrayAssetLocationEnv)
	prevLower, hadLower := os.LookupEnv(xrayAssetLocationLowerEnv)
	_ = os.Setenv(xrayAssetLocationEnv, geoDir)
	_ = os.Setenv(xrayAssetLocationLowerEnv, geoDir)
	return func() {
		if hadUpper {
			_ = os.Setenv(xrayAssetLocationEnv, prevUpper)
		} else {
			_ = os.Unsetenv(xrayAssetLocationEnv)
		}
		if hadLower {
			_ = os.Setenv(xrayAssetLocationLowerEnv, prevLower)
		} else {
			_ = os.Unsetenv(xrayAssetLocationLowerEnv)
		}
	}
}

func refreshXrayRegistriesLocked(geoDir, fp string) error {
	// Reclaim closed instances from Xray's WeakCacheMap before refreshing factories.
	runtime.GC()
	errIP := commongeodata.IPReg.Reload()
	errDom := commongeodata.DomainReg.Reload()
	if errIP == nil && errDom == nil {
		lastGeoDir = geoDir
		lastGeoDigest = fp
		return nil
	}
	// Do not advance lastGeoDigest on partial reload failure so subsequent startups retry reload.
	if errIP != nil {
		return errIP
	}
	return errDom
}

// withWorkspaceGeoAssetEnv binds Xray's asset location env strictly to <baseDir>/geodata for
// the duration of fn under xrayGeoMu, refreshing global matcher factories when fingerprint changes.
func withWorkspaceGeoAssetEnv(baseDir string, active bool, fn func() error) error {
	if !active || strings.TrimSpace(baseDir) == "" {
		return fn()
	}
	geoDir := filepath.Join(baseDir, geodata.SubdirName)
	if abs, err := filepath.Abs(geoDir); err == nil {
		geoDir = abs
	}

	xrayGeoMu.Lock()
	defer xrayGeoMu.Unlock()

	restore := setAssetEnvLocked(geoDir)
	defer restore()

	fp := geodata.WorkspaceFingerprint(baseDir)
	if lastGeoDir != "" && (lastGeoDir != geoDir || lastGeoDigest != fp) {
		_ = refreshXrayRegistriesLocked(geoDir, fp)
	} else if lastGeoDir == "" {
		lastGeoDir = geoDir
		lastGeoDigest = fp
	}

	return fn()
}

// ReloadGeoAssets refreshes Xray-core's in-memory GeoIP/GeoSite registries from <baseDir>/geodata/.
func ReloadGeoAssets(baseDir string) error {
	if strings.TrimSpace(baseDir) == "" {
		return nil
	}
	fp := geodata.WorkspaceFingerprint(baseDir)
	if fp == "" {
		// Never invoke Xray's Reload when workspace geodata/ is empty, avoiding fallback to host system paths.
		return nil
	}
	geoDir := filepath.Join(baseDir, geodata.SubdirName)
	if abs, err := filepath.Abs(geoDir); err == nil {
		geoDir = abs
	}

	xrayGeoMu.Lock()
	defer xrayGeoMu.Unlock()

	restore := setAssetEnvLocked(geoDir)
	defer restore()

	return refreshXrayRegistriesLocked(geoDir, fp)
}
