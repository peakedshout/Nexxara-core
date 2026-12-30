package cluster

import (
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	muxStreamOpenTimeout = 2 * time.Second
	muxStaleEvictWindow  = 1500 * time.Millisecond
	muxIdleTTLDirectP2P  = 90 * time.Second
	muxIdleTTLRelay      = 60 * time.Second
	muxPrefFallbackTTL   = 60 * time.Second
)

type muxPoolKey struct {
	peerID   string
	pathType string // "direct" | "p2p" | "relay"
}

type muxPrefFallbackKey struct {
	peerID   string
	pathType string
	prefBit  uint8
}

var (
	muxPathsDirect = []string{"direct"}
	muxPathsP2P    = []string{"p2p"}
	muxPathsRelay  = []string{"relay"}
	muxPathsAuto   = []string{"direct", "p2p", "relay"}
)

type poolStageMatch struct {
	pathType  string
	allowMask uint8 // bitmask of permitted transports (protoMaskUDP | protoMaskTCP)
	prefBit   uint8 // preferred transport bit (0 if no preference)
}

// negotiatePoolStageMatch evaluates the allowed protocol mask and soft preference bit for one
// data-plane stage against dual-stack protocols. Shared by both tryDialPooledMux and
// recordDialPrefOutcome so preference fallback keys always align identically.
func negotiatePoolStageMatch(pathType string, effPolA, effPolC model.ClusterTransportPolicy) poolStageMatch {
	m := poolStageMatch{pathType: pathType}
	switch pathType {
	case "direct":
		res := NegotiateTransportStage(effPolA.Direct, effPolC.Direct, staticProtosUDPTCP, defaultDirectProtoOrder)
		if res.Allowed {
			m.allowMask = protosToMask(res.Protos)
			m.prefBit = protoBit(res.Preferred)
		}
	case "p2p":
		res := NegotiateTransportStage(effPolA.P2P, effPolC.P2P, staticProtosUDPTCP, defaultP2PProtoOrder)
		if res.Allowed {
			m.allowMask = protosToMask(res.Protos)
			m.prefBit = protoBit(res.Preferred)
		}
	case "relay":
		if effPolA.Relay != model.TransportRuleDeny && effPolC.Relay != model.TransportRuleDeny {
			m.allowMask = ruleAllowMask(effPolA.Relay)
			m.prefBit = protoBit(rulePreferProto(effPolA.Relay))
		}
	}
	return m
}

func (b *clusterDataBus) isPrefFallbackActiveLocked(peerID, pathType string, prefBit uint8) bool {
	if prefBit == 0 || len(b.prefFallback) == 0 {
		return false
	}
	exp, ok := b.prefFallback[muxPrefFallbackKey{peerID: peerID, pathType: pathType, prefBit: prefBit}]
	return ok && time.Now().Before(exp)
}

func (b *clusterDataBus) recordPrefFallback(peerID, pathType string, prefBit uint8) {
	if b == nil || peerID == "" || prefBit == 0 {
		return
	}
	now := time.Now()
	b.p2pMu.Lock()
	if b.prefFallback == nil {
		b.prefFallback = make(map[muxPrefFallbackKey]time.Time)
	} else if len(b.prefFallback) > 64 {
		for k, exp := range b.prefFallback {
			if !now.Before(exp) {
				delete(b.prefFallback, k)
			}
		}
	}
	b.prefFallback[muxPrefFallbackKey{peerID: peerID, pathType: pathType, prefBit: prefBit}] = now.Add(muxPrefFallbackTTL)
	b.p2pMu.Unlock()
}

func (b *clusterDataBus) clearPrefFallback(peerID, pathType string, prefBit uint8) {
	if b == nil || peerID == "" || prefBit == 0 {
		return
	}
	b.p2pMu.Lock()
	delete(b.prefFallback, muxPrefFallbackKey{peerID: peerID, pathType: pathType, prefBit: prefBit})
	b.p2pMu.Unlock()
}

func (b *clusterDataBus) updatePrefFallback(peerID, pathType string, wantPrefBit, gotBit uint8) {
	if wantPrefBit == 0 || gotBit == 0 {
		return
	}
	if gotBit == wantPrefBit {
		b.clearPrefFallback(peerID, pathType, wantPrefBit)
	} else {
		b.recordPrefFallback(peerID, pathType, wantPrefBit)
	}
}

func (b *clusterDataBus) recordDialPrefOutcome(targetPeerID, endpoint, pathType, planPreferred string, effPolA model.ClusterTransportPolicy, gotTransport string) {
	if b == nil || targetPeerID == "" {
		return
	}
	gotBit := protoBit(gotTransport)
	if gotBit == 0 {
		return
	}
	planPrefBit := protoBit(planPreferred)
	if planPrefBit != 0 {
		b.updatePrefFallback(targetPeerID, pathType, planPrefBit, gotBit)
	}
	var effPolC model.ClusterTransportPolicy
	if b.driver != nil && b.driver.routes != nil {
		effPolC = b.driver.routes.TargetTransportPolicy(targetPeerID, endpoint)
	}
	localPrefBit := negotiatePoolStageMatch(pathType, effPolA, effPolC).prefBit
	if localPrefBit != 0 && localPrefBit != planPrefBit {
		b.updatePrefFallback(targetPeerID, pathType, localPrefBit, gotBit)
	}
}

func considerMuxCandidate(s dataMuxSession, m poolStageMatch, bestPref, bestAny *dataMuxSession) {
	if m.allowMask == 0 {
		return
	}
	sBit := protoBit(s.PathTransport())
	if sBit != 0 && (m.allowMask&sBit) == 0 {
		return
	}
	if s.NumStreams() >= s.MaxStreams() {
		return
	}
	if m.prefBit != 0 && sBit == m.prefBit {
		if *bestPref == nil || s.NumStreams() < (*bestPref).NumStreams() {
			*bestPref = s
		}
	}
	if *bestAny == nil || s.NumStreams() < (*bestAny).NumStreams() {
		*bestAny = s
	}
}

func (b *clusterDataBus) resolvePoolStageChoiceLocked(peerID string, m poolStageMatch, bestPref, bestAny dataMuxSession) (chosen dataMuxSession, blockedByPref bool) {
	if bestPref != nil {
		return bestPref, false
	}
	if bestAny == nil {
		return nil, false
	}
	if m.prefBit == 0 || b.isPrefFallbackActiveLocked(peerID, m.pathType, m.prefBit) {
		return bestAny, false
	}
	// Stage is reachable via a non-preferred protocol and has no active fallback cooldown.
	// Signal the caller to cold-dial the preferred protocol instead of reusing the wrong
	// protocol or downgrading to a lower-priority stage (e.g. relay).
	return nil, true
}

func (b *clusterDataBus) pickPooledMux(peerID string, matches []poolStageMatch) dataMuxSession {
	if b == nil || peerID == "" || len(matches) == 0 {
		return nil
	}
	// Fast path under RLock: zero allocations and no write lock when all pooled sessions are healthy.
	b.p2pMu.RLock()
	needPrune := false
	for _, m := range matches {
		if m.allowMask == 0 {
			continue
		}
		list := b.muxPool[muxPoolKey{peerID: peerID, pathType: m.pathType}]
		if len(list) == 0 {
			continue
		}
		var bestPref, bestAny dataMuxSession
		for _, s := range list {
			if s == nil || s.IsClosed() {
				needPrune = true
				continue
			}
			considerMuxCandidate(s, m, &bestPref, &bestAny)
		}
		best, blocked := b.resolvePoolStageChoiceLocked(peerID, m, bestPref, bestAny)
		if !needPrune {
			if blocked {
				b.p2pMu.RUnlock()
				return nil
			}
			if best != nil {
				b.p2pMu.RUnlock()
				return best
			}
		}
	}
	b.p2pMu.RUnlock()
	if !needPrune {
		return nil
	}

	// Slow path under Lock: compact closed sessions in place without allocating a new slice.
	var toClose []dataMuxSession
	b.p2pMu.Lock()
	var selected dataMuxSession
	blockedByPref := false
	for _, m := range matches {
		key := muxPoolKey{peerID: peerID, pathType: m.pathType}
		list := b.muxPool[key]
		if len(list) == 0 {
			continue
		}
		alive := list[:0]
		var bestPref, bestAny dataMuxSession
		for _, s := range list {
			if s == nil || s.IsClosed() {
				if s != nil {
					toClose = append(toClose, s)
				}
				continue
			}
			alive = append(alive, s)
			considerMuxCandidate(s, m, &bestPref, &bestAny)
		}
		if len(alive) == 0 {
			delete(b.muxPool, key)
		} else {
			clear(list[len(alive):])
			b.muxPool[key] = alive
		}
		if selected != nil || blockedByPref {
			continue
		}
		best, blocked := b.resolvePoolStageChoiceLocked(peerID, m, bestPref, bestAny)
		if blocked {
			blockedByPref = true
		} else if best != nil {
			selected = best
		}
	}
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
	return selected
}

// evictMuxPoolForPolicyChange detaches pooled mux sessions whose transport no longer satisfies
// a hot-reloaded node TransportPolicy stage rule (including newly switched explicit preferences).
// Idle sessions are closed immediately; sessions with active in-flight streams are detached from
// the pool so new streams establish compliant connections while existing streams drain cleanly.
func (b *clusterDataBus) evictMuxPoolForPolicyChange(prev, next model.ClusterTransportPolicy) {
	if b == nil {
		return
	}
	var toClose []dataMuxSession
	b.p2pMu.Lock()
	for key, list := range b.muxPool {
		prevRule := prev.RuleForStage(key.pathType)
		nextRule := next.RuleForStage(key.pathType)
		if prevRule == nextRule {
			continue
		}
		nextMask := ruleAllowMask(nextRule)
		nextPrefBit := protoBit(rulePreferProto(nextRule))
		kept := list[:0]
		for _, s := range list {
			if s == nil || s.IsClosed() {
				if s != nil {
					toClose = append(toClose, s)
				}
				continue
			}
			sBit := protoBit(s.PathTransport())
			allowed := nextMask != 0 && (sBit == 0 || (nextMask&sBit) != 0)
			prefMismatch := nextPrefBit != 0 && sBit != 0 && sBit != nextPrefBit
			if !allowed || prefMismatch {
				if s.NumStreams() == 0 {
					toClose = append(toClose, s)
				}
				continue
			}
			kept = append(kept, s)
		}
		if len(kept) == 0 {
			delete(b.muxPool, key)
		} else {
			clear(list[len(kept):])
			b.muxPool[key] = kept
		}
	}
	for fk := range b.prefFallback {
		if prev.RuleForStage(fk.pathType) != next.RuleForStage(fk.pathType) {
			delete(b.prefFallback, fk)
		}
	}
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}

func (b *clusterDataBus) storePooledMux(peerID string, sess dataMuxSession) {
	if b == nil || peerID == "" || sess == nil {
		return
	}
	key := muxPoolKey{peerID: peerID, pathType: sess.PathType()}
	b.p2pMu.Lock()
	if b.muxClosed || (b.driver != nil && b.driver.IsDegraded()) {
		b.p2pMu.Unlock()
		_ = sess.Close()
		return
	}
	b.muxPool[key] = append(b.muxPool[key], sess)
	b.p2pMu.Unlock()
}

func (b *clusterDataBus) evictPooledMux(peerID string, sess dataMuxSession) {
	if b == nil || peerID == "" || sess == nil {
		return
	}
	key := muxPoolKey{peerID: peerID, pathType: sess.PathType()}
	b.p2pMu.Lock()
	list := b.muxPool[key]
	if len(list) > 0 {
		out := list[:0]
		for _, item := range list {
			if item != sess {
				out = append(out, item)
			}
		}
		if len(out) == 0 {
			delete(b.muxPool, key)
		} else {
			clear(list[len(out):])
			b.muxPool[key] = out
		}
	}
	b.p2pMu.Unlock()
	_ = sess.Close()
}

func (b *clusterDataBus) detachPeerMuxLocked(peerID string, includeServer bool) []dataMuxSession {
	var toClose []dataMuxSession
	for k, list := range b.muxPool {
		if k.peerID == peerID {
			toClose = append(toClose, list...)
			delete(b.muxPool, k)
		}
	}
	if includeServer {
		if set, ok := b.muxServerConns[peerID]; ok {
			for s := range set {
				toClose = append(toClose, s)
			}
			delete(b.muxServerConns, peerID)
		}
	}
	for fk := range b.prefFallback {
		if fk.peerID == peerID {
			delete(b.prefFallback, fk)
		}
	}
	return toClose
}

func (b *clusterDataBus) evictAllPooledMuxForPeer(peerID string) {
	if b == nil || peerID == "" {
		return
	}
	b.p2pMu.Lock()
	toClose := b.detachPeerMuxLocked(peerID, false)
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}

func (b *clusterDataBus) registerMuxServerSession(peerID string, sess dataMuxSession) {
	if b == nil || peerID == "" || sess == nil {
		return
	}
	b.p2pMu.Lock()
	if b.muxClosed || (b.driver != nil && b.driver.IsDegraded()) {
		b.p2pMu.Unlock()
		_ = sess.Close()
		return
	}
	set := b.muxServerConns[peerID]
	if set == nil {
		set = make(map[dataMuxSession]struct{})
		b.muxServerConns[peerID] = set
	}
	set[sess] = struct{}{}
	b.p2pMu.Unlock()
}

func (b *clusterDataBus) unregisterMuxServerSession(peerID string, sess dataMuxSession) {
	if b == nil || peerID == "" || sess == nil {
		return
	}
	b.p2pMu.Lock()
	if set, ok := b.muxServerConns[peerID]; ok {
		delete(set, sess)
		if len(set) == 0 {
			delete(b.muxServerConns, peerID)
		}
	}
	b.p2pMu.Unlock()
}

func (b *clusterDataBus) kickMuxPeer(peerID string) bool {
	if b == nil || peerID == "" {
		return false
	}
	b.p2pMu.Lock()
	toClose := b.detachPeerMuxLocked(peerID, true)
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
	return len(toClose) > 0
}

func (b *clusterDataBus) evictAllMuxForDegraded() int {
	if b == nil {
		return 0
	}
	var toClose []dataMuxSession
	b.p2pMu.Lock()
	for k, list := range b.muxPool {
		toClose = append(toClose, list...)
		delete(b.muxPool, k)
	}
	for pid, set := range b.muxServerConns {
		for s := range set {
			toClose = append(toClose, s)
		}
		delete(b.muxServerConns, pid)
	}
	clear(b.prefFallback)
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
	return len(toClose)
}

func (b *clusterDataBus) closeAllMux() {
	if b == nil {
		return
	}
	var toClose []dataMuxSession
	b.p2pMu.Lock()
	b.muxClosed = true
	for k, list := range b.muxPool {
		toClose = append(toClose, list...)
		delete(b.muxPool, k)
	}
	for pid, set := range b.muxServerConns {
		for s := range set {
			toClose = append(toClose, s)
		}
		delete(b.muxServerConns, pid)
	}
	clear(b.prefFallback)
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}

// sweepIdleMux closes and evicts closed or long-idle outbound pooled mux sessions so dead
// UDP P2P sockets / quic.Transports never leak FDs and idle Relay E2EE sessions free relay slots.
func (b *clusterDataBus) sweepIdleMux(now time.Time) {
	if b == nil {
		return
	}
	var toClose []dataMuxSession
	b.p2pMu.Lock()
	for key, list := range b.muxPool {
		defaultTTL := muxIdleTTLDirectP2P
		if key.pathType == "relay" {
			defaultTTL = muxIdleTTLRelay
		}
		alive := list[:0]
		for _, s := range list {
			if s == nil {
				continue
			}
			ttl := s.IdleTTL()
			if ttl <= 0 {
				ttl = defaultTTL
			}
			if key.pathType == "relay" && ttl > muxIdleTTLRelay {
				ttl = muxIdleTTLRelay
			}
			if s.IsClosed() || (s.NumStreams() == 0 && now.Sub(s.LastActive()) > ttl) {
				toClose = append(toClose, s)
				continue
			}
			alive = append(alive, s)
		}
		if len(alive) == 0 {
			delete(b.muxPool, key)
		} else {
			clear(list[len(alive):])
			b.muxPool[key] = alive
		}
	}
	for fk, exp := range b.prefFallback {
		if !now.Before(exp) {
			delete(b.prefFallback, fk)
		}
	}
	b.p2pMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}
