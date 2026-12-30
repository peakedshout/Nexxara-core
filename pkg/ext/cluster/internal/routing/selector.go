package routing

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// RouteCandidate pairs an online, verified ClusterRouteRecord with live control-plane metrics.
type RouteCandidate struct {
	Record *model.ClusterRouteRecord
	RTTMs  int64
}

// SelectorContext provides parsed strategy parameters and sequence generation to a RouteSelector.
type SelectorContext struct {
	Params  map[string]string
	NextSeq func() uint64
}

// RouteSelector selects one node from a non-empty, deterministically sorted candidate slice.
// Custom algorithms can be plugged in via RegisterRouteSelector.
type RouteSelector func(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error)

var (
	selectorMu       sync.RWMutex
	selectors        = map[string]RouteSelector{}
	customLowestRTT  atomic.Bool
	customRoundRobin atomic.Bool
)

func init() {
	selectors["lowest_rtt"] = selectLowestRTT
	selectors["round_robin"] = selectRoundRobin
	selectors["failover"] = selectFailover
	selectors["random"] = selectRandom
	selectors["weighted"] = selectWeighted
	selectors["tag_affinity"] = selectTagAffinity
}

// RegisterRouteSelector registers (or replaces) a named pluggable route selection algorithm.
func RegisterRouteSelector(name string, fn RouteSelector) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" || fn == nil {
		return
	}
	selectorMu.Lock()
	selectors[key] = fn
	switch key {
	case "lowest_rtt":
		customLowestRTT.Store(true)
	case "round_robin":
		customRoundRobin.Store(true)
	}
	selectorMu.Unlock()
}

// ListRouteSelectors returns the sorted names of all registered route selector algorithms.
func ListRouteSelectors() []string {
	selectorMu.RLock()
	defer selectorMu.RUnlock()
	out := make([]string, 0, len(selectors))
	for k := range selectors {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseSelectorSpec parses a selector string with optional URL-style query parameters, e.g.:
//   - "lowest_rtt"
//   - "weighted?rtt_weight=0.7&prefer_p2p=true&prefer_tag=hk&max_rtt_ms=150"
//   - "tag_affinity?prefer_tag=jp&fallback=round_robin"
func ParseSelectorSpec(spec string) (string, map[string]string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "lowest_rtt", nil
	}
	name, rawQuery, hasQuery := strings.Cut(spec, "?")
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "lowest_rtt"
	}
	if !hasQuery || strings.TrimSpace(rawQuery) == "" {
		return name, nil
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return name, nil
	}
	params := make(map[string]string, len(vals))
	for k, v := range vals {
		if len(v) > 0 {
			params[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v[0])
		}
	}
	return name, params
}

// runRouteSelector looks up and invokes the requested selector (defaulting to lowest_rtt).
func runRouteSelector(spec string, candidates []RouteCandidate, nextSeq func() uint64) (RouteCandidate, error) {
	if len(candidates) == 0 {
		return RouteCandidate{}, ErrTargetNotFound
	}
	name, params := ParseSelectorSpec(spec)
	selectorMu.RLock()
	fn, ok := selectors[name]
	selectorMu.RUnlock()
	if !ok {
		return RouteCandidate{}, fmt.Errorf("cluster: unknown route selector %q", name)
	}
	return fn(candidates, SelectorContext{Params: params, NextSeq: nextSeq})
}

func filterByMaxRTT(candidates []RouteCandidate, params map[string]string) ([]RouteCandidate, error) {
	if len(params) == 0 {
		return candidates, nil
	}
	maxStr := params["max_rtt_ms"]
	if maxStr == "" {
		return candidates, nil
	}
	maxMs := parsePositiveInt64(maxStr)
	if maxMs <= 0 {
		return candidates, nil
	}
	filtered := make([]RouteCandidate, 0, len(candidates))
	for _, c := range candidates {
		if c.RTTMs == 0 || c.RTTMs <= maxMs {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) > 0 {
		return filtered, nil
	}
	if parseBoolParam(params, "strict") {
		return nil, fmt.Errorf("%w: no candidate within max_rtt_ms=%d", ErrTargetNotFound, maxMs)
	}
	// Soft cap fallback: retain original candidates so traffic still passes if all links are high-RTT.
	return candidates, nil
}

func selectLowestRTT(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	best := pool[0]
	for _, c := range pool[1:] {
		if c.RTTMs > 0 && (best.RTTMs == 0 || c.RTTMs < best.RTTMs) {
			best = c
		}
	}
	return best, nil
}

func selectRoundRobin(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	var seq uint64
	if sctx.NextSeq != nil {
		seq = sctx.NextSeq()
	}
	return pool[int(seq%uint64(len(pool)))], nil
}

func selectFailover(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	if tag := sctx.Params["prefer_tag"]; tag != "" {
		for _, c := range pool {
			if recordHasTag(c.Record, tag) {
				return c, nil
			}
		}
	}
	return pool[0], nil
}

func selectRandom(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	if seedStr := sctx.Params["seed"]; seedStr != "" {
		if seed, err := strconv.ParseUint(seedStr, 10, 64); err == nil {
			r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
			return pool[r.IntN(len(pool))], nil
		}
	}
	return pool[rand.IntN(len(pool))], nil
}

// selectWeighted computes a tunable composite score (higher is better):
//
//	score = rtt_weight * rttScore + tag_weight * tagMatch + p2p_bonus + public_bonus
//
// Parameters:
//   - rtt_weight    (float, default 0.7)
//   - tag_weight    (float, default 0.3)
//   - prefer_tag    (string, optional)
//   - prefer_p2p    (bool, default false; +0.25 if node advertises cluster data-bus endpoint)
//   - prefer_public (bool, default false; +0.20 if node reachability == "public")
//   - max_rtt_ms    (int, optional; soft cap unless strict=true)
func selectWeighted(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	rttWeight := parseFloatParam(sctx.Params, "rtt_weight", 0.7)
	tagWeight := parseFloatParam(sctx.Params, "tag_weight", 0.3)
	preferTag := sctx.Params["prefer_tag"]
	preferP2P := parseBoolParam(sctx.Params, "prefer_p2p")
	preferPublic := parseBoolParam(sctx.Params, "prefer_public")

	var maxRTT int64
	for _, c := range pool {
		if c.RTTMs > maxRTT {
			maxRTT = c.RTTMs
		}
	}

	best := pool[0]
	bestScore := -1e9
	for _, c := range pool {
		// Normalize RTT score to [0, 1] (lower RTT -> closer to 1.0). Unknown RTT (0) gets neutral 0.5.
		rttScore := 0.5
		if c.RTTMs > 0 && maxRTT > 0 {
			rttScore = 1.0 - float64(c.RTTMs)/float64(maxRTT+1)
		}
		score := rttWeight * rttScore
		if preferTag != "" && recordHasTag(c.Record, preferTag) {
			score += tagWeight
		}
		if preferP2P && hasEndpointTransport(c.Record.DataEndpoints, "cluster") {
			score += 0.25
		}
		if preferPublic && strings.EqualFold(c.Record.Reachability, "public") {
			score += 0.20
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	return best, nil
}

// selectTagAffinity filters candidates matching prefer_tag (or prefer_export) and delegates to
// fallback (default "lowest_rtt"); if no preferred candidate is online, transparently falls back
// to the full pool using the fallback strategy.
func selectTagAffinity(candidates []RouteCandidate, sctx SelectorContext) (RouteCandidate, error) {
	pool, err := filterByMaxRTT(candidates, sctx.Params)
	if err != nil {
		return RouteCandidate{}, err
	}
	preferTag := sctx.Params["prefer_tag"]
	preferExport := sctx.Params["prefer_export"]
	fallback := sctx.Params["fallback"]
	if fallback == "" {
		fallback = "lowest_rtt"
	}
	if strings.HasPrefix(strings.ToLower(fallback), "tag_affinity") {
		fallback = "lowest_rtt"
	}

	var preferred []RouteCandidate
	if preferTag != "" || preferExport != "" {
		for _, c := range pool {
			tagOK := preferTag == "" || recordHasTag(c.Record, preferTag)
			expOK := preferExport == "" || recordHasExport(c.Record, preferExport)
			if tagOK && expOK {
				preferred = append(preferred, c)
			}
		}
	}
	if len(preferred) > 0 {
		return runRouteSelector(fallback, preferred, sctx.NextSeq)
	}
	if parseBoolParam(sctx.Params, "strict") {
		return RouteCandidate{}, fmt.Errorf("%w: no online candidate matches affinity (prefer_tag=%q prefer_export=%q)", ErrTargetNotFound, preferTag, preferExport)
	}
	return runRouteSelector(fallback, pool, sctx.NextSeq)
}

func recordHasTag(rec *model.ClusterRouteRecord, tag string) bool {
	if rec == nil {
		return false
	}
	for _, t := range rec.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	for _, exp := range rec.Exports {
		for _, t := range exp.Tags {
			if strings.EqualFold(t, tag) {
				return true
			}
		}
	}
	return false
}

func recordHasExport(rec *model.ClusterRouteRecord, name string) bool {
	if rec == nil {
		return false
	}
	for _, exp := range rec.Exports {
		if strings.EqualFold(exp.Name, name) {
			return true
		}
	}
	return false
}

func parseFloatParam(params map[string]string, key string, def float64) float64 {
	if len(params) == 0 {
		return def
	}
	raw, ok := params[key]
	if !ok || raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	return v
}

func parsePositiveInt64(raw string) int64 {
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func parseBoolParam(params map[string]string, key string) bool {
	if len(params) == 0 {
		return false
	}
	raw, ok := params[key]
	if !ok || raw == "" {
		return false
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false
	}
	return v
}
