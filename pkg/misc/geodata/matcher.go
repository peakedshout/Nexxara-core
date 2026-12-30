package geodata

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

type ipv4Range struct {
	lo uint32
	hi uint32
}

type ipv6Range struct {
	lo u128
	hi u128
}

// IPSet is an immutable, goroutine-safe IP matcher using merged sorted intervals
// for O(log N) zero-allocation lookups across thousands of IPv4/IPv6 CIDRs.
type IPSet struct {
	v4 []ipv4Range
	v6 []ipv6Range
}

// NewIPSet compiles a slice of prefixes into canonical merged IPv4/IPv6 intervals.
func NewIPSet(prefixes []netip.Prefix) *IPSet {
	var r4 []ipv4Range
	var r6 []ipv6Range
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		addr := p.Addr()
		if addr.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
			addr = p.Addr()
		}
		if addr.Is4() {
			lo, hi := ipv4PrefixBounds(p)
			r4 = append(r4, ipv4Range{lo: lo, hi: hi})
		} else if addr.Is6() {
			lo, hi := ipv6PrefixBounds(p)
			r6 = append(r6, ipv6Range{lo: lo, hi: hi})
		}
	}
	return &IPSet{
		v4: mergeIPv4Ranges(r4),
		v6: mergeIPv6Ranges(r6),
	}
}

func mergeIPv4Ranges(in []ipv4Range) []ipv4Range {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].lo != in[j].lo {
			return in[i].lo < in[j].lo
		}
		return in[i].hi < in[j].hi
	})
	out := in[:1]
	for _, cur := range in[1:] {
		last := &out[len(out)-1]
		if cur.lo <= last.hi || (last.hi != ^uint32(0) && cur.lo == last.hi+1) {
			if cur.hi > last.hi {
				last.hi = cur.hi
			}
			continue
		}
		out = append(out, cur)
	}
	return out
}

func mergeIPv6Ranges(in []ipv6Range) []ipv6Range {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if c := u128Cmp(in[i].lo, in[j].lo); c != 0 {
			return c < 0
		}
		return u128Cmp(in[i].hi, in[j].hi) < 0
	})
	out := in[:1]
	for _, cur := range in[1:] {
		last := &out[len(out)-1]
		adjacent := false
		if next, overflow := u128Add1(last.hi); !overflow && u128Cmp(cur.lo, next) == 0 {
			adjacent = true
		}
		if u128Cmp(cur.lo, last.hi) <= 0 || adjacent {
			if u128Cmp(cur.hi, last.hi) > 0 {
				last.hi = cur.hi
			}
			continue
		}
		out = append(out, cur)
	}
	return out
}

// Empty reports whether the IPSet contains zero IPv4 and zero IPv6 ranges.
func (s *IPSet) Empty() bool {
	return s == nil || (len(s.v4) == 0 && len(s.v6) == 0)
}

// Match reports whether ip falls within any prefix in the IPSet (zero allocations).
func (s *IPSet) Match(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		if len(s.v4) == 0 {
			return false
		}
		a4 := ip.As4()
		v := binary.BigEndian.Uint32(a4[:])
		idx := sort.Search(len(s.v4), func(i int) bool {
			return s.v4[i].hi >= v
		})
		return idx < len(s.v4) && v >= s.v4[idx].lo
	}
	if ip.Is6() {
		if len(s.v6) == 0 {
			return false
		}
		v := addrToU128(ip)
		idx := sort.Search(len(s.v6), func(i int) bool {
			return u128Cmp(s.v6[i].hi, v) >= 0
		})
		return idx < len(s.v6) && u128Cmp(v, s.v6[idx].lo) >= 0
	}
	return false
}

type suffixNode struct {
	children map[string]*suffixNode
	terminal bool
}

// DomainSet is an immutable, goroutine-safe domain matcher combining an O(1) exact map,
// a reversed-label suffix trie (zero allocations on match), substring list, and regex list.
type DomainSet struct {
	exact   map[string]struct{}
	suffix  *suffixNode
	substrs []string
	regexes []*regexp.Regexp
}

// NewDomainSet compiles decoded DomainEntry items into a high-performance DomainSet.
func NewDomainSet(entries []DomainEntry) *DomainSet {
	ds, _ := newDomainSet(entries, false)
	return ds
}

// NewDomainSetStrict compiles DomainEntry items and returns an error on invalid regex patterns.
func NewDomainSetStrict(entries []DomainEntry) (*DomainSet, error) {
	return newDomainSet(entries, true)
}

func newDomainSet(entries []DomainEntry, strictRegex bool) (*DomainSet, error) {
	ds := &DomainSet{}
	for _, e := range entries {
		switch e.Type {
		case DomainFull:
			v := normalizeDomain(e.Value)
			if v == "" {
				continue
			}
			if ds.exact == nil {
				ds.exact = make(map[string]struct{})
			}
			ds.exact[v] = struct{}{}
		case DomainRoot:
			v := strings.Trim(normalizeDomain(e.Value), ".")
			if v == "" || strings.Contains(v, "..") {
				continue
			}
			ds.insertSuffix(v)
		case DomainSubstr:
			v := strings.ToLower(strings.TrimSpace(e.Value))
			if v != "" {
				ds.substrs = append(ds.substrs, v)
			}
		case DomainRegex:
			expr := strings.TrimSpace(e.Value)
			if expr == "" {
				continue
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				if strictRegex {
					return nil, err
				}
				continue
			}
			ds.regexes = append(ds.regexes, re)
		}
	}
	return ds, nil
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, ".")
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func (ds *DomainSet) insertSuffix(domain string) {
	domain = strings.Trim(domain, ".")
	if domain == "" || strings.Contains(domain, "..") {
		return
	}
	if ds.suffix == nil {
		ds.suffix = &suffixNode{}
	}
	node := ds.suffix
	end := len(domain)
	for end > 0 {
		dot := strings.LastIndexByte(domain[:end], '.')
		label := domain[dot+1 : end]
		if label == "" {
			return
		}
		if node.children == nil {
			node.children = make(map[string]*suffixNode, 1)
		}
		next, ok := node.children[label]
		if !ok {
			next = &suffixNode{}
			node.children[label] = next
		}
		node = next
		if node.terminal {
			// A broader suffix already covers this subdomain.
			return
		}
		if dot < 0 {
			break
		}
		end = dot
	}
	if node == ds.suffix {
		return
	}
	node.terminal = true
	// Clear redundant narrower children once a broader parent suffix becomes terminal.
	node.children = nil
}

// Empty reports whether the DomainSet has no rules.
func (ds *DomainSet) Empty() bool {
	return ds == nil || (len(ds.exact) == 0 && ds.suffix == nil && len(ds.substrs) == 0 && len(ds.regexes) == 0)
}

// Match reports whether normalizedHost (lowercase ASCII, no trailing dot) matches the DomainSet.
func (ds *DomainSet) Match(normalizedHost string) bool {
	if ds == nil || normalizedHost == "" {
		return false
	}
	if len(ds.exact) > 0 {
		if _, ok := ds.exact[normalizedHost]; ok {
			return true
		}
	}
	if ds.suffix != nil && matchSuffixTrie(ds.suffix, normalizedHost) {
		return true
	}
	for i := range ds.substrs {
		if strings.Contains(normalizedHost, ds.substrs[i]) {
			return true
		}
	}
	for i := range ds.regexes {
		if ds.regexes[i].MatchString(normalizedHost) {
			return true
		}
	}
	return false
}

func matchSuffixTrie(root *suffixNode, host string) bool {
	node := root
	end := len(host)
	for end > 0 {
		dot := strings.LastIndexByte(host[:end], '.')
		label := host[dot+1 : end]
		if label == "" || node.children == nil {
			return false
		}
		next, ok := node.children[label]
		if !ok {
			return false
		}
		if next.terminal {
			return true
		}
		node = next
		if dot < 0 {
			break
		}
		end = dot
	}
	return false
}
