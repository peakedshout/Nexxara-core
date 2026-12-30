package geodata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"strings"
)

const (
	// SubdirName is the workspace-relative directory holding managed Geo .dat assets.
	SubdirName = "geodata"
	// DefaultGeoIPFile is the canonical filename for geoip:<code> references.
	DefaultGeoIPFile = "geoip.dat"
	// DefaultGeoSiteFile is the canonical filename for geosite:<code> references.
	DefaultGeoSiteFile = "geosite.dat"
	// MaxAssetSizeBytes is the maximum allowed uncompressed .dat size (32 MiB).
	MaxAssetSizeBytes = 32 << 20
)

var (
	// ErrInvalidGeoName indicates an invalid or unsafe Geo asset filename.
	ErrInvalidGeoName = errors.New("geodata: invalid geo asset name")
	// ErrGeoAssetMissing indicates that a referenced .dat file does not exist in workspace geodata/.
	ErrGeoAssetMissing = errors.New("geodata: geo asset missing")
	// ErrGeoCodeNotFound indicates that a referenced category code was not found in the .dat file.
	ErrGeoCodeNotFound = errors.New("geodata: geo code not found")
	// ErrGeoInvalidFormat indicates malformed, wrong-kind, or non-Geo protobuf data.
	ErrGeoInvalidFormat = errors.New("geodata: invalid geo protobuf format")
)

// DomainType matches the standard V2Ray/Xray protobuf Domain.Type enum.
type DomainType uint8

const (
	DomainSubstr DomainType = 0
	DomainRegex  DomainType = 1
	DomainRoot   DomainType = 2
	DomainFull   DomainType = 3
)

// DomainEntry represents a single decoded domain rule from a GeoSite entry.
type DomainEntry struct {
	Type  DomainType
	Value string
	Attrs []string
}

// GeoIPEntry represents a single country/category entry in a GeoIPList.
type GeoIPEntry struct {
	Code         string
	Prefixes     []netip.Prefix
	ReverseMatch bool
}

// GeoSiteEntry represents a single category entry in a GeoSiteList.
type GeoSiteEntry struct {
	Code    string
	Domains []DomainEntry
}

// InspectResult summarizes a validated Geo .dat file.
type InspectResult struct {
	Kind      string   // "geoip" | "geosite" | "custom"
	Codes     []string // sorted unique uppercase category codes
	CodeCount int
}

// GeoRef is a parsed geoip:, geosite:, or ext:<file.dat>:<code> reference.
type GeoRef struct {
	Kind    string // "geoip" | "geosite"
	File    string // e.g. "geoip.dat", "geosite.dat", "custom.dat"
	Code    string // uppercase code, e.g. "CN", "GEOLOCATION-!CN"
	Attrs   string // lowercase '@' separated attrs for geosite (e.g. "cn" or "!cn")
	Reverse bool   // true if negated via !geoip: or geoip:!
}

// ValidateAssetName enforces strict filename rules: ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.dat$
// with no path separators or ".." segments.
func ValidateAssetName(name string) error {
	if len(name) < 5 || len(name) > 68 || !strings.HasSuffix(name, ".dat") {
		return fmt.Errorf("%w: %q must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\.dat$", ErrInvalidGeoName, name)
	}
	base := name[:len(name)-4]
	if len(base) == 0 || len(base) > 64 {
		return fmt.Errorf("%w: %q invalid base length", ErrInvalidGeoName, name)
	}
	c0 := base[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < 'A' || c0 > 'Z') && (c0 < '0' || c0 > '9') {
		return fmt.Errorf("%w: %q must start with alphanumeric character", ErrInvalidGeoName, name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("%w: %q must not contain '..'", ErrInvalidGeoName, name)
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: %q contains disallowed character %q", ErrInvalidGeoName, name, c)
		}
	}
	return nil
}

func cutReversePrefix(s string) (string, bool) {
	rev := false
	for strings.HasPrefix(s, "!") {
		s = s[1:]
		rev = !rev
	}
	return s, rev
}

// ParseGeoIPRef parses geoip:<code>, !geoip:<code>, geoip:!<code>, ext:<file.dat>:<code>,
// or ext-ip:<file.dat>:<code> (case-insensitive prefixes, trimmed).
func ParseGeoIPRef(raw string) (GeoRef, bool, error) {
	return parseGeoIPRefMode(raw, false)
}

// ParseXrayGeoIPRef parses GeoIP references using Xray-core's exact lowercase prefix semantics.
func ParseXrayGeoIPRef(raw string) (GeoRef, bool, error) {
	return parseGeoIPRefMode(raw, true)
}

func parseGeoIPRefMode(raw string, strictXray bool) (GeoRef, bool, error) {
	s := raw
	if !strictXray {
		s = strings.TrimSpace(raw)
	}
	if s == "" {
		return GeoRef{}, false, nil
	}
	body, rev := cutReversePrefix(s)
	cmp := body
	if !strictXray {
		cmp = strings.ToLower(body)
	}
	var file, code string
	switch {
	case strings.HasPrefix(cmp, "geoip:"):
		file = DefaultGeoIPFile
		code = body[len("geoip:"):]
	case strings.HasPrefix(cmp, "ext:"):
		rest := body[len("ext:"):]
		f, c, ok := strings.Cut(rest, ":")
		if !ok {
			return GeoRef{}, true, fmt.Errorf("invalid geoip ext reference %q (expected ext:<file.dat>:<code>)", raw)
		}
		file, code = f, c
	case strings.HasPrefix(cmp, "ext-ip:"):
		rest := body[len("ext-ip:"):]
		f, c, ok := strings.Cut(rest, ":")
		if !ok {
			return GeoRef{}, true, fmt.Errorf("invalid geoip ext-ip reference %q (expected ext-ip:<file.dat>:<code>)", raw)
		}
		file, code = f, c
	default:
		return GeoRef{}, false, nil
	}
	if err := ValidateAssetName(file); err != nil {
		return GeoRef{}, true, fmt.Errorf("invalid geoip file in %q: %w", raw, err)
	}
	if !strictXray {
		code = strings.TrimSpace(code)
	}
	code, codeRev := cutReversePrefix(code)
	rev = rev != codeRev
	if code == "" {
		return GeoRef{}, true, fmt.Errorf("empty geoip code in %q", raw)
	}
	return GeoRef{
		Kind:    "geoip",
		File:    file,
		Code:    strings.ToUpper(code),
		Reverse: rev,
	}, true, nil
}

// ParseGeoSiteRef parses geosite:<code>[@attr], ext:<file.dat>:<code>[@attr],
// ext-domain:<file.dat>:<code>[@attr], or ext-site:<file.dat>:<code>[@attr].
func ParseGeoSiteRef(raw string) (GeoRef, bool, error) {
	return parseGeoSiteRefMode(raw, false)
}

// ParseXrayGeoSiteRef parses GeoSite references using Xray-core's exact lowercase prefix semantics.
func ParseXrayGeoSiteRef(raw string) (GeoRef, bool, error) {
	return parseGeoSiteRefMode(raw, true)
}

func parseGeoSiteRefMode(raw string, strictXray bool) (GeoRef, bool, error) {
	s := raw
	if !strictXray {
		s = strings.TrimSpace(raw)
	}
	if s == "" {
		return GeoRef{}, false, nil
	}
	cmp := s
	if !strictXray {
		cmp = strings.ToLower(s)
	}
	var file, codeWithAttrs string
	switch {
	case strings.HasPrefix(cmp, "geosite:"):
		file = DefaultGeoSiteFile
		codeWithAttrs = s[len("geosite:"):]
	case strings.HasPrefix(cmp, "ext:"):
		rest := s[len("ext:"):]
		f, c, ok := strings.Cut(rest, ":")
		if !ok {
			return GeoRef{}, true, fmt.Errorf("invalid geosite ext reference %q (expected ext:<file.dat>:<code>)", raw)
		}
		file, codeWithAttrs = f, c
	case strings.HasPrefix(cmp, "ext-domain:"):
		rest := s[len("ext-domain:"):]
		f, c, ok := strings.Cut(rest, ":")
		if !ok {
			return GeoRef{}, true, fmt.Errorf("invalid geosite ext-domain reference %q", raw)
		}
		file, codeWithAttrs = f, c
	case strings.HasPrefix(cmp, "ext-site:"):
		rest := s[len("ext-site:"):]
		f, c, ok := strings.Cut(rest, ":")
		if !ok {
			return GeoRef{}, true, fmt.Errorf("invalid geosite ext-site reference %q", raw)
		}
		file, codeWithAttrs = f, c
	default:
		return GeoRef{}, false, nil
	}
	if err := ValidateAssetName(file); err != nil {
		return GeoRef{}, true, fmt.Errorf("invalid geosite file in %q: %w", raw, err)
	}
	if !strictXray {
		codeWithAttrs = strings.TrimSpace(codeWithAttrs)
	}
	code, attrs, hasAttr := strings.Cut(codeWithAttrs, "@")
	if code == "" {
		return GeoRef{}, true, fmt.Errorf("empty geosite code in %q", raw)
	}
	if hasAttr {
		if attrs == "" {
			return GeoRef{}, true, fmt.Errorf("empty geosite attribute in %q", raw)
		}
		for _, tok := range strings.Split(attrs, "@") {
			if tok == "" || tok == "!" {
				return GeoRef{}, true, fmt.Errorf("empty geosite attribute in %q", raw)
			}
		}
	}
	return GeoRef{
		Kind:  "geosite",
		File:  file,
		Code:  strings.ToUpper(code),
		Attrs: strings.ToLower(attrs),
	}, true, nil
}

func appendWireTag(dst []byte, fieldNum uint64, wireType uint8) []byte {
	return binary.AppendUvarint(dst, (fieldNum<<3)|uint64(wireType))
}

func appendWireBytes(dst []byte, fieldNum uint64, payload []byte) []byte {
	dst = appendWireTag(dst, fieldNum, 2)
	dst = binary.AppendUvarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

// EncodeGeoIPList encodes GeoIPEntry items into a standard V2Ray/Xray geoip.dat protobuf payload.
func EncodeGeoIPList(entries []GeoIPEntry) []byte {
	var out []byte
	for _, e := range entries {
		var eb []byte
		eb = appendWireBytes(eb, 1, []byte(strings.ToUpper(e.Code)))
		for _, p := range e.Prefixes {
			if !p.IsValid() {
				continue
			}
			p = p.Masked()
			addr := p.Addr()
			bitLen := p.Bits()
			if addr.Is4In6() && bitLen >= 96 {
				addr = addr.Unmap()
				bitLen -= 96
			}
			var cb []byte
			cb = appendWireBytes(cb, 1, addr.AsSlice())
			if bitLen > 0 {
				cb = appendWireTag(cb, 2, 0)
				cb = binary.AppendUvarint(cb, uint64(bitLen))
			}
			eb = appendWireBytes(eb, 2, cb)
		}
		if e.ReverseMatch {
			eb = appendWireTag(eb, 3, 0)
			eb = binary.AppendUvarint(eb, 1)
		}
		out = appendWireBytes(out, 1, eb)
	}
	return out
}

// EncodeGeoSiteList encodes GeoSiteEntry items into a standard V2Ray/Xray geosite.dat protobuf payload.
func EncodeGeoSiteList(entries []GeoSiteEntry) []byte {
	var out []byte
	for _, e := range entries {
		var eb []byte
		eb = appendWireBytes(eb, 1, []byte(strings.ToUpper(e.Code)))
		for _, d := range e.Domains {
			var db []byte
			if d.Type != DomainSubstr {
				db = appendWireTag(db, 1, 0)
				db = binary.AppendUvarint(db, uint64(d.Type))
			}
			db = appendWireBytes(db, 2, []byte(d.Value))
			for _, a := range d.Attrs {
				var ab []byte
				ab = appendWireBytes(ab, 1, []byte(a))
				ab = appendWireTag(ab, 2, 0)
				ab = binary.AppendUvarint(ab, 1)
				db = appendWireBytes(db, 3, ab)
			}
			eb = appendWireBytes(eb, 2, db)
		}
		out = appendWireBytes(out, 1, eb)
	}
	return out
}

func ipv4PrefixBounds(p netip.Prefix) (uint32, uint32) {
	a4 := p.Addr().As4()
	lo := binary.BigEndian.Uint32(a4[:])
	b := p.Bits()
	if b <= 0 {
		return 0, ^uint32(0)
	}
	if b >= 32 {
		return lo, lo
	}
	mask := ^uint32(0) << (32 - b)
	lo &= mask
	hi := lo | ^mask
	return lo, hi
}

type u128 struct {
	hi uint64
	lo uint64
}

func u128Cmp(a, b u128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func u128Add1(a u128) (u128, bool) {
	lo, carry := bits.Add64(a.lo, 1, 0)
	hi, overflow := bits.Add64(a.hi, 0, carry)
	return u128{hi: hi, lo: lo}, overflow != 0
}

func addrToU128(a netip.Addr) u128 {
	b16 := a.As16()
	return u128{
		hi: binary.BigEndian.Uint64(b16[:8]),
		lo: binary.BigEndian.Uint64(b16[8:]),
	}
}

func ipv6PrefixBounds(p netip.Prefix) (u128, u128) {
	v := addrToU128(p.Addr())
	b := p.Bits()
	if b <= 0 {
		return u128{0, 0}, u128{^uint64(0), ^uint64(0)}
	}
	if b >= 128 {
		return v, v
	}
	if b <= 64 {
		var hiMask uint64
		if b == 64 {
			hiMask = ^uint64(0)
		} else {
			hiMask = ^uint64(0) << (64 - b)
		}
		lo := u128{hi: v.hi & hiMask, lo: 0}
		hi := u128{hi: lo.hi | ^hiMask, lo: ^uint64(0)}
		return lo, hi
	}
	loMask := ^uint64(0) << (128 - b)
	lo := u128{hi: v.hi, lo: v.lo & loMask}
	hi := u128{hi: v.hi, lo: lo.lo | ^loMask}
	return lo, hi
}
