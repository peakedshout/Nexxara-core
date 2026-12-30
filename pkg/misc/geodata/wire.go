package geodata

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// wireReadTag reads a protobuf field tag and returns (fieldNumber, wireType, bytesConsumed).
func wireReadTag(b []byte) (uint64, uint8, int, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, 0, fmt.Errorf("%w: truncated or overflow tag varint", ErrGeoInvalidFormat)
	}
	fieldNum := v >> 3
	wireType := uint8(v & 0x7)
	if fieldNum == 0 {
		return 0, 0, 0, fmt.Errorf("%w: invalid field number 0", ErrGeoInvalidFormat)
	}
	return fieldNum, wireType, n, nil
}

func wireReadBytes(b []byte) ([]byte, int, error) {
	ln, n := binary.Uvarint(b)
	if n <= 0 {
		return nil, 0, fmt.Errorf("%w: truncated length varint", ErrGeoInvalidFormat)
	}
	if ln > uint64(len(b)-n) {
		return nil, 0, fmt.Errorf("%w: length-delimited field exceeds buffer", ErrGeoInvalidFormat)
	}
	end := n + int(ln)
	return b[n:end], end, nil
}

func wireSkipValue(b []byte, wireType uint8) (int, error) {
	switch wireType {
	case 0: // varint
		_, n := binary.Uvarint(b)
		if n <= 0 {
			return 0, fmt.Errorf("%w: invalid varint", ErrGeoInvalidFormat)
		}
		return n, nil
	case 1: // 64-bit
		if len(b) < 8 {
			return 0, fmt.Errorf("%w: truncated fixed64", ErrGeoInvalidFormat)
		}
		return 8, nil
	case 2: // length-delimited
		_, n, err := wireReadBytes(b)
		return n, err
	case 5: // 32-bit
		if len(b) < 4 {
			return 0, fmt.Errorf("%w: truncated fixed32", ErrGeoInvalidFormat)
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("%w: unsupported protobuf wire type %d", ErrGeoInvalidFormat, wireType)
	}
}

// InspectBytes validates a GeoIPList or GeoSiteList binary payload and returns its kind and codes.
func InspectBytes(data []byte, fileNameHint string) (*InspectResult, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty file", ErrGeoInvalidFormat)
	}
	if len(data) > MaxAssetSizeBytes {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrGeoInvalidFormat, MaxAssetSizeBytes)
	}

	seen := make(map[string]struct{})
	var codes []string
	geoipVotes := 0
	geositeVotes := 0
	entryCount := 0

	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n, err := wireReadTag(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if fieldNum != 1 || wireType != 2 {
			return nil, fmt.Errorf("%w: unexpected top-level field %d (wire %d)", ErrGeoInvalidFormat, fieldNum, wireType)
		}
		entryBytes, consumed, err := wireReadBytes(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += consumed
		entryCount++

		code, entryKind, err := inspectEntry(entryBytes)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", entryCount-1, err)
		}
		if code != "" {
			upper := strings.ToUpper(code)
			if _, ok := seen[upper]; !ok {
				seen[upper] = struct{}{}
				codes = append(codes, upper)
			}
		}
		switch entryKind {
		case "geoip":
			geoipVotes++
		case "geosite":
			geositeVotes++
		}
	}

	if entryCount == 0 || len(codes) == 0 {
		return nil, fmt.Errorf("%w: no geo entries found", ErrGeoInvalidFormat)
	}
	if geoipVotes > 0 && geositeVotes > 0 {
		return nil, fmt.Errorf("%w: mixed geoip and geosite entries in single file", ErrGeoInvalidFormat)
	}

	sort.Strings(codes)
	kind := "custom"
	switch {
	case geoipVotes > 0:
		kind = "geoip"
	case geositeVotes > 0:
		kind = "geosite"
	default:
		lowerName := strings.ToLower(strings.TrimSpace(fileNameHint))
		if strings.Contains(lowerName, "geoip") {
			kind = "geoip"
		} else if strings.Contains(lowerName, "geosite") {
			kind = "geosite"
		}
	}

	return &InspectResult{
		Kind:      kind,
		Codes:     codes,
		CodeCount: len(codes),
	}, nil
}

func inspectEntry(b []byte) (code string, kind string, err error) {
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return "", "", err
		}
		pos += n
		switch fieldNum {
		case 1: // code (string)
			if wireType != 2 {
				return "", "", fmt.Errorf("%w: entry.code must be string", ErrGeoInvalidFormat)
			}
			val, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return "", "", err
			}
			pos += consumed
			code = string(val)
		case 2: // cidr (GeoIP) or domain (GeoSite)
			if wireType != 2 {
				return "", "", fmt.Errorf("%w: entry field 2 must be embedded message", ErrGeoInvalidFormat)
			}
			sub, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return "", "", err
			}
			pos += consumed
			subKind, err := inspectSubItem(sub, kind)
			if err != nil {
				return "", "", err
			}
			if kind == "" {
				kind = subKind
			} else if subKind != "" && kind != subKind {
				return "", "", fmt.Errorf("%w: inconsistent entry sub-message type (%s vs %s)", ErrGeoInvalidFormat, kind, subKind)
			}
		case 3: // GeoIP.reverse_match (bool varint)
			if wireType != 0 {
				return "", "", fmt.Errorf("%w: entry field 3 must be varint", ErrGeoInvalidFormat)
			}
			_, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 {
				return "", "", fmt.Errorf("%w: invalid reverse_match varint", ErrGeoInvalidFormat)
			}
			pos += consumed
			if kind == "" {
				kind = "geoip"
			} else if kind != "geoip" {
				return "", "", fmt.Errorf("%w: reverse_match present on non-geoip entry", ErrGeoInvalidFormat)
			}
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return "", "", err
			}
			pos += skipped
		}
	}
	if code == "" {
		return "", "", fmt.Errorf("%w: entry missing code", ErrGeoInvalidFormat)
	}
	return code, kind, nil
}

func inspectSubItem(b []byte, _ string) (string, error) {
	if len(b) == 0 {
		return "", fmt.Errorf("%w: empty cidr/domain sub-message", ErrGeoInvalidFormat)
	}
	// Detect whether sub-message is CIDR or Domain by inspecting field tags.
	// CIDR:   field 1 = bytes (ip, len 4 or 16), field 2 = varint (prefix <= 128)
	// Domain: field 1 = varint (type 0..3), field 2 = bytes (value), field 3 = bytes (attribute)
	pos := 0
	detected := ""
	ipLen := 0
	var prefixVal uint64
	hasPrefix := false
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return "", err
		}
		pos += n
		switch fieldNum {
		case 1:
			switch wireType {
			case 2: // CIDR.ip
				if detected == "geosite" {
					return "", fmt.Errorf("%w: unexpected bytes field 1 in domain", ErrGeoInvalidFormat)
				}
				detected = "geoip"
				rawIP, consumed, err := wireReadBytes(b[pos:])
				if err != nil {
					return "", err
				}
				pos += consumed
				ipLen = len(rawIP)
				if ipLen != 4 && ipLen != 16 {
					return "", fmt.Errorf("%w: invalid CIDR IP length %d", ErrGeoInvalidFormat, ipLen)
				}
			case 0: // Domain.type
				if detected == "geoip" {
					return "", fmt.Errorf("%w: unexpected varint field 1 in cidr", ErrGeoInvalidFormat)
				}
				detected = "geosite"
				v, consumed := binary.Uvarint(b[pos:])
				if consumed <= 0 {
					return "", fmt.Errorf("%w: invalid domain type varint", ErrGeoInvalidFormat)
				}
				pos += consumed
				if v > 3 {
					return "", fmt.Errorf("%w: invalid domain type %d", ErrGeoInvalidFormat, v)
				}
			default:
				return "", fmt.Errorf("%w: invalid wire type %d for sub-message field 1", ErrGeoInvalidFormat, wireType)
			}
		case 2:
			switch wireType {
			case 0: // CIDR.prefix
				if detected == "geosite" {
					return "", fmt.Errorf("%w: unexpected varint field 2 in domain", ErrGeoInvalidFormat)
				}
				detected = "geoip"
				v, consumed := binary.Uvarint(b[pos:])
				if consumed <= 0 {
					return "", fmt.Errorf("%w: invalid CIDR prefix varint", ErrGeoInvalidFormat)
				}
				pos += consumed
				prefixVal = v
				hasPrefix = true
			case 2: // Domain.value
				if detected == "geoip" {
					return "", fmt.Errorf("%w: unexpected bytes field 2 in cidr", ErrGeoInvalidFormat)
				}
				detected = "geosite"
				_, consumed, err := wireReadBytes(b[pos:])
				if err != nil {
					return "", err
				}
				pos += consumed
			default:
				return "", fmt.Errorf("%w: invalid wire type %d for sub-message field 2", ErrGeoInvalidFormat, wireType)
			}
		case 3: // Domain.attribute
			if wireType != 2 || detected == "geoip" {
				return "", fmt.Errorf("%w: unexpected field 3 in sub-message", ErrGeoInvalidFormat)
			}
			detected = "geosite"
			_, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return "", err
			}
			pos += consumed
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return "", err
			}
			pos += skipped
		}
	}
	if detected == "geoip" {
		if ipLen != 4 && ipLen != 16 {
			return "", fmt.Errorf("%w: CIDR missing valid IP bytes (len=%d)", ErrGeoInvalidFormat, ipLen)
		}
		if hasPrefix {
			if ipLen == 4 && prefixVal > 32 {
				return "", fmt.Errorf("%w: IPv4 CIDR prefix %d > 32", ErrGeoInvalidFormat, prefixVal)
			}
			if ipLen == 16 && prefixVal > 128 {
				return "", fmt.Errorf("%w: IPv6 CIDR prefix %d > 128", ErrGeoInvalidFormat, prefixVal)
			}
		}
	}
	return detected, nil
}

// DecodeGeoIPCode scans a GeoIPList protobuf payload and decodes all entries matching targetCode.
func DecodeGeoIPCode(data []byte, targetCode string) ([]netip.Prefix, bool, error) {
	want := strings.ToUpper(strings.TrimSpace(targetCode))
	if want == "" {
		return nil, false, fmt.Errorf("%w: empty code", ErrGeoCodeNotFound)
	}
	var allPrefixes []netip.Prefix
	var reverse bool
	matched := false
	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n, err := wireReadTag(data[pos:])
		if err != nil {
			return nil, false, err
		}
		pos += n
		if fieldNum != 1 || wireType != 2 {
			skipped, err := wireSkipValue(data[pos:], wireType)
			if err != nil {
				return nil, false, err
			}
			pos += skipped
			continue
		}
		entryBytes, consumed, err := wireReadBytes(data[pos:])
		if err != nil {
			return nil, false, err
		}
		pos += consumed
		if !entryMatchesCode(entryBytes, want) {
			continue
		}
		pfxs, rev, err := decodeGeoIPEntry(entryBytes)
		if err != nil {
			return nil, false, err
		}
		allPrefixes = append(allPrefixes, pfxs...)
		reverse = reverse || rev
		matched = true
	}
	if !matched {
		return nil, false, fmt.Errorf("%w: %s", ErrGeoCodeNotFound, want)
	}
	return allPrefixes, reverse, nil
}

// DecodeGeoSiteCode scans a GeoSiteList protobuf payload and decodes all entries matching targetCode
// (optionally filtering domains by '@' separated attributes such as "cn" or "!cn").
func DecodeGeoSiteCode(data []byte, targetCode, attrs string) ([]DomainEntry, error) {
	want := strings.ToUpper(strings.TrimSpace(targetCode))
	if want == "" {
		return nil, fmt.Errorf("%w: empty code", ErrGeoCodeNotFound)
	}
	var allDomains []DomainEntry
	matched := false
	pos := 0
	for pos < len(data) {
		fieldNum, wireType, n, err := wireReadTag(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if fieldNum != 1 || wireType != 2 {
			skipped, err := wireSkipValue(data[pos:], wireType)
			if err != nil {
				return nil, err
			}
			pos += skipped
			continue
		}
		entryBytes, consumed, err := wireReadBytes(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += consumed
		if !entryMatchesCode(entryBytes, want) {
			continue
		}
		domains, err := decodeGeoSiteEntry(entryBytes)
		if err != nil {
			return nil, err
		}
		allDomains = append(allDomains, domains...)
		matched = true
	}
	if !matched {
		return nil, fmt.Errorf("%w: %s", ErrGeoCodeNotFound, want)
	}
	return filterDomainAttrs(allDomains, attrs), nil
}

func entryMatchesCode(entry []byte, upperWant string) bool {
	// Follow protobuf last-wins semantics for repeated scalar field 1 (code), matching inspectEntry.
	var lastCode string
	found := false
	pos := 0
	for pos < len(entry) {
		fieldNum, wireType, n, err := wireReadTag(entry[pos:])
		if err != nil {
			return false
		}
		pos += n
		if fieldNum == 1 && wireType == 2 {
			val, consumed, err := wireReadBytes(entry[pos:])
			if err != nil {
				return false
			}
			pos += consumed
			lastCode = string(val)
			found = true
			continue
		}
		skipped, err := wireSkipValue(entry[pos:], wireType)
		if err != nil {
			return false
		}
		pos += skipped
	}
	return found && strings.EqualFold(lastCode, upperWant)
}

func decodeGeoIPEntry(b []byte) ([]netip.Prefix, bool, error) {
	var prefixes []netip.Prefix
	var reverse bool
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return nil, false, err
		}
		pos += n
		switch {
		case fieldNum == 2 && wireType == 2:
			sub, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return nil, false, err
			}
			pos += consumed
			pfx, err := decodeCIDR(sub)
			if err != nil {
				return nil, false, err
			}
			prefixes = append(prefixes, pfx)
		case fieldNum == 3 && wireType == 0:
			v, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 {
				return nil, false, fmt.Errorf("%w: invalid reverse_match varint", ErrGeoInvalidFormat)
			}
			pos += consumed
			reverse = v != 0
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return nil, false, err
			}
			pos += skipped
		}
	}
	return prefixes, reverse, nil
}

func decodeCIDR(b []byte) (netip.Prefix, error) {
	var rawIP []byte
	var prefixLen uint64
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return netip.Prefix{}, err
		}
		pos += n
		switch fieldNum {
		case 1:
			if wireType != 2 {
				return netip.Prefix{}, fmt.Errorf("%w: unexpected wire type %d for CIDR.ip", ErrGeoInvalidFormat, wireType)
			}
			val, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return netip.Prefix{}, err
			}
			pos += consumed
			rawIP = val
		case 2:
			if wireType != 0 {
				return netip.Prefix{}, fmt.Errorf("%w: unexpected wire type %d for CIDR.prefix", ErrGeoInvalidFormat, wireType)
			}
			v, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 {
				return netip.Prefix{}, fmt.Errorf("%w: invalid CIDR prefix", ErrGeoInvalidFormat)
			}
			pos += consumed
			prefixLen = v
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return netip.Prefix{}, err
			}
			pos += skipped
		}
	}
	addr, ok := netip.AddrFromSlice(rawIP)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%w: invalid CIDR ip bytes (len=%d)", ErrGeoInvalidFormat, len(rawIP))
	}
	if prefixLen > uint64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("%w: CIDR prefix %d exceeds %d", ErrGeoInvalidFormat, prefixLen, addr.BitLen())
	}
	return netip.PrefixFrom(addr, int(prefixLen)).Masked(), nil
}

func decodeGeoSiteEntry(b []byte) ([]DomainEntry, error) {
	var out []DomainEntry
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if fieldNum == 2 && wireType == 2 {
			sub, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return nil, err
			}
			pos += consumed
			d, err := decodeDomain(sub)
			if err != nil {
				return nil, err
			}
			if d.Value != "" {
				out = append(out, d)
			}
			continue
		}
		skipped, err := wireSkipValue(b[pos:], wireType)
		if err != nil {
			return nil, err
		}
		pos += skipped
	}
	return out, nil
}

func decodeDomain(b []byte) (DomainEntry, error) {
	var d DomainEntry
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return DomainEntry{}, err
		}
		pos += n
		switch fieldNum {
		case 1:
			if wireType != 0 {
				return DomainEntry{}, fmt.Errorf("%w: unexpected wire type %d for Domain.type (not a geosite file)", ErrGeoInvalidFormat, wireType)
			}
			v, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 || v > 3 {
				return DomainEntry{}, fmt.Errorf("%w: invalid domain type", ErrGeoInvalidFormat)
			}
			pos += consumed
			d.Type = DomainType(v)
		case 2:
			if wireType != 2 {
				return DomainEntry{}, fmt.Errorf("%w: unexpected wire type %d for Domain.value (not a geosite file)", ErrGeoInvalidFormat, wireType)
			}
			val, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return DomainEntry{}, err
			}
			pos += consumed
			d.Value = string(val)
		case 3:
			if wireType != 2 {
				return DomainEntry{}, fmt.Errorf("%w: unexpected wire type %d for Domain.attribute", ErrGeoInvalidFormat, wireType)
			}
			sub, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return DomainEntry{}, err
			}
			pos += consumed
			key, active, err := decodeAttr(sub)
			if err != nil {
				return DomainEntry{}, err
			}
			if key != "" && active {
				d.Attrs = append(d.Attrs, strings.ToLower(key))
			}
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return DomainEntry{}, err
			}
			pos += skipped
		}
	}
	return d, nil
}

func decodeAttr(b []byte) (string, bool, error) {
	var key string
	active := true
	hasBool := false
	pos := 0
	for pos < len(b) {
		fieldNum, wireType, n, err := wireReadTag(b[pos:])
		if err != nil {
			return "", false, err
		}
		pos += n
		switch {
		case fieldNum == 1 && wireType == 2:
			val, consumed, err := wireReadBytes(b[pos:])
			if err != nil {
				return "", false, err
			}
			pos += consumed
			key = string(val)
		case fieldNum == 2 && wireType == 0:
			v, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 {
				return "", false, fmt.Errorf("%w: invalid attribute bool_value", ErrGeoInvalidFormat)
			}
			pos += consumed
			hasBool = true
			active = v != 0
		case fieldNum == 3 && wireType == 0:
			_, consumed := binary.Uvarint(b[pos:])
			if consumed <= 0 {
				return "", false, fmt.Errorf("%w: invalid attribute int_value", ErrGeoInvalidFormat)
			}
			pos += consumed
			if !hasBool {
				active = true
			}
		default:
			skipped, err := wireSkipValue(b[pos:], wireType)
			if err != nil {
				return "", false, err
			}
			pos += skipped
		}
	}
	return key, active, nil
}

func filterDomainAttrs(domains []DomainEntry, attrs string) []DomainEntry {
	attrs = strings.TrimSpace(strings.ToLower(attrs))
	if attrs == "" {
		return domains
	}
	parts := strings.Split(attrs, "@")
	type attrCond struct {
		key string
		neg bool
	}
	conds := make([]attrCond, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "!") {
			conds = append(conds, attrCond{key: p[1:], neg: true})
		} else {
			conds = append(conds, attrCond{key: p, neg: false})
		}
	}
	if len(conds) == 0 {
		return domains
	}
	filtered := make([]DomainEntry, 0, len(domains)/2)
	for _, d := range domains {
		match := true
		for _, c := range conds {
			has := false
			for _, a := range d.Attrs {
				if a == c.key {
					has = true
					break
				}
			}
			if c.neg {
				if has {
					match = false
					break
				}
			} else if !has {
				match = false
				break
			}
		}
		if match {
			filtered = append(filtered, d)
		}
	}
	return filtered
}
