package geodata

import (
	"sort"
	"strings"
)

func extractMapSlice(raw any) []map[string]any {
	switch list := raw.(type) {
	case []map[string]any:
		return list
	case []any:
		out := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func collectMapFieldValuesFold(m map[string]any, names ...string) []any {
	var vals []any
	for k, v := range m {
		if v == nil {
			continue
		}
		for _, want := range names {
			if strings.EqualFold(k, want) {
				vals = append(vals, v)
				break
			}
		}
	}
	return vals
}

// CollectConfigGeoAssetRefs extracts sorted deduplicated .dat filenames referenced by
// routing, dns, sniffing, and freedom/dns outbound rule fields in decoded service maps.
// Supports both []any (YAML/JSON) and []map[string]any (TOML) slices and case-insensitive keys.
func CollectConfigGeoAssetRefs(routing map[string]any, inbounds, outbounds []map[string]any, xrayMap map[string]any, extraMaps ...map[string]any) []string {
	seen := make(map[string]struct{})
	addSite := func(s string) {
		if ref, ok, err := ParseGeoSiteRef(s); ok && err == nil {
			seen[ref.File] = struct{}{}
		}
	}
	addIP := func(s string) {
		if ref, ok, err := ParseGeoIPRef(s); ok && err == nil {
			seen[ref.File] = struct{}{}
		}
	}
	addSiteList := func(v any) {
		switch x := v.(type) {
		case string:
			addSite(x)
		case []string:
			for _, item := range x {
				addSite(item)
			}
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok {
					addSite(s)
				}
			}
		}
	}
	addIPList := func(v any) {
		switch x := v.(type) {
		case string:
			addIP(x)
		case []string:
			for _, item := range x {
				addIP(item)
			}
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok {
					addIP(s)
				}
			}
		}
	}

	scanRouting := func(rt map[string]any) {
		if rt == nil {
			return
		}
		for _, rawRules := range collectMapFieldValuesFold(rt, "rules") {
			for _, rule := range extractMapSlice(rawRules) {
				for _, v := range collectMapFieldValuesFold(rule, "domain", "domains") {
					addSiteList(v)
				}
				for _, v := range collectMapFieldValuesFold(rule, "ip", "cidrs", "source", "sourceIP", "localIP") {
					addIPList(v)
				}
			}
		}
	}

	scanDNS := func(dnsMap map[string]any) {
		if dnsMap == nil {
			return
		}
		for _, rawHosts := range collectMapFieldValuesFold(dnsMap, "hosts") {
			if hosts, ok := rawHosts.(map[string]any); ok {
				for k := range hosts {
					addSite(k)
				}
			}
		}
		for _, rawSrvs := range collectMapFieldValuesFold(dnsMap, "servers") {
			for _, srv := range extractMapSlice(rawSrvs) {
				for _, v := range collectMapFieldValuesFold(srv, "domains", "domain") {
					addSiteList(v)
				}
				for _, v := range collectMapFieldValuesFold(srv, "expectIPs", "expectedIPs", "unexpectedIPs") {
					addIPList(v)
				}
			}
		}
	}

	scanInbounds := func(items []map[string]any) {
		for _, in := range items {
			for _, rawSniff := range collectMapFieldValuesFold(in, "sniffing") {
				if sniff, ok := rawSniff.(map[string]any); ok {
					for _, v := range collectMapFieldValuesFold(sniff, "domainsExcluded") {
						addSiteList(v)
					}
					for _, v := range collectMapFieldValuesFold(sniff, "ipsExcluded") {
						addIPList(v)
					}
				}
			}
		}
	}

	scanOutbounds := func(items []map[string]any) {
		for _, ob := range items {
			proto := ""
			for _, pv := range collectMapFieldValuesFold(ob, "protocol") {
				if s, ok := pv.(string); ok {
					proto = strings.ToLower(strings.TrimSpace(s))
				}
			}
			for _, rawSettings := range collectMapFieldValuesFold(ob, "settings") {
				settings, ok := rawSettings.(map[string]any)
				if !ok {
					continue
				}
				switch proto {
				case "freedom":
					for _, v := range collectMapFieldValuesFold(settings, "ipsBlocked") {
						addIPList(v)
					}
					for _, rawFRs := range collectMapFieldValuesFold(settings, "finalRules") {
						for _, fr := range extractMapSlice(rawFRs) {
							for _, v := range collectMapFieldValuesFold(fr, "ip") {
								addIPList(v)
							}
						}
					}
				case "dns":
					for _, rawRules := range collectMapFieldValuesFold(settings, "rules") {
						for _, dr := range extractMapSlice(rawRules) {
							for _, v := range collectMapFieldValuesFold(dr, "domain") {
								addSiteList(v)
							}
						}
					}
				}
			}
		}
	}

	scanRouting(routing)
	scanInbounds(inbounds)
	scanOutbounds(outbounds)
	for _, rawDNS := range collectMapFieldValuesFold(xrayMap, "dns") {
		if dnsMap, ok := rawDNS.(map[string]any); ok {
			scanDNS(dnsMap)
		}
	}
	for _, em := range extraMaps {
		if em == nil {
			continue
		}
		for _, v := range collectMapFieldValuesFold(em, "routing") {
			if rt, ok := v.(map[string]any); ok {
				scanRouting(rt)
			}
		}
		for _, v := range collectMapFieldValuesFold(em, "dns") {
			if dnsMap, ok := v.(map[string]any); ok {
				scanDNS(dnsMap)
			}
		}
		for _, v := range collectMapFieldValuesFold(em, "inbounds") {
			if ins := extractMapSlice(v); len(ins) > 0 {
				scanInbounds(ins)
			}
		}
		for _, v := range collectMapFieldValuesFold(em, "outbounds") {
			if outs := extractMapSlice(v); len(outs) > 0 {
				scanOutbounds(outs)
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
