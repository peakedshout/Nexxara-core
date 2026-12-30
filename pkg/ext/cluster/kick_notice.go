package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const (
	rpcKickPeer        = "cluster.kick_peer"
	kickNoticeTTL      = 2 * time.Minute
	kickNoticeMaxTTL   = 5 * time.Minute
	kickClockSkew      = 30 * time.Second
	kickBroadcastLimit = 8
	kickRPCTimeout     = 3 * time.Second
	kickSelfRPCTimeout = 500 * time.Millisecond
)

var (
	// ErrPeerKicked indicates a peer was kicked by a cluster Seed and has not yet presented
	// a post-kick Seed-signed SessionTicket or CapabilityGrant.
	ErrPeerKicked = errors.New("PEER_KICKED")
)

// PeerKickNotice is a Seed-signed, non-replayable control directive instructing cluster peers
// to immediately tear down all active data-plane (P2P/Direct/Relay) and control sessions with
// TargetPeerID and block direct-dial bypass until Seed re-authorizes TargetPeerID with a fresh
// post-kick SessionTicket/Grant (or the short quarantine expires).
type PeerKickNotice struct {
	ClusterName  string    `json:"clusterName"`
	TargetPeerID string    `json:"targetPeerId"`
	Reason       string    `json:"reason,omitempty"`
	IssuerPeerID string    `json:"issuerPeerId"`
	IssuedAt     time.Time `json:"issuedAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Nonce        string    `json:"nonce"`
	Signature    []byte    `json:"signature,omitempty"`
}

type seedKickRecord struct {
	IssuerPeerID   string
	IssuedAt       time.Time // Seed issuer's clock domain (same-issuer comparison is 0-skew)
	LocalExpiresAt time.Time // Receiver's local clock domain (immune to cross-node clock skew)
	Reason         string
}

func peerKickCanonicalBytes(n *PeerKickNotice) []byte {
	var b strings.Builder
	b.Grow(192)
	b.WriteString("nexxara-peer-kick-v1\x00")
	b.WriteString(n.ClusterName)
	b.WriteByte(0)
	b.WriteString(n.TargetPeerID)
	b.WriteByte(0)
	b.WriteString(n.IssuerPeerID)
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(n.IssuedAt.UTC().UnixNano(), 10))
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(n.ExpiresAt.UTC().UnixNano(), 10))
	b.WriteByte(0)
	b.WriteString(n.Nonce)
	b.WriteByte(0)
	b.WriteString(n.Reason)
	return []byte(b.String())
}

// SignPeerKickNotice signs notice with a Seed peer's Ed25519 private key.
func SignPeerKickNotice(id *identity.Identity, n *PeerKickNotice) error {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return errors.New("cluster: missing seed private key for kick notice")
	}
	if n == nil || n.TargetPeerID == "" || n.ClusterName == "" {
		return errors.New("cluster: invalid kick notice")
	}
	if n.Nonce == "" {
		var rnd [16]byte
		_, _ = rand.Read(rnd[:])
		n.Nonce = hex.EncodeToString(rnd[:])
	}
	n.IssuerPeerID = id.PeerID
	if n.IssuedAt.IsZero() {
		n.IssuedAt = time.Now().UTC()
	}
	if n.ExpiresAt.IsZero() {
		n.ExpiresAt = n.IssuedAt.Add(kickNoticeTTL)
	}
	n.Signature = ed25519.Sign(id.PrivateKey, peerKickCanonicalBytes(n))
	return nil
}

// VerifyPeerKickNotice strictly validates a Seed-signed PeerKickNotice against trusted Seed keys.
func VerifyPeerKickNotice(n *PeerKickNotice, trustedSeeds map[string]ed25519.PublicKey, expectedCluster string, now time.Time) error {
	return verifyPeerKickNoticeWithSkew(n, trustedSeeds, expectedCluster, now, kickClockSkew)
}

func verifyPeerKickNoticeWithSkew(n *PeerKickNotice, trustedSeeds map[string]ed25519.PublicKey, expectedCluster string, now time.Time, skew time.Duration) error {
	if n == nil || n.TargetPeerID == "" || n.IssuerPeerID == "" || n.Nonce == "" || len(n.Signature) != ed25519.SignatureSize {
		return errors.New("cluster: malformed peer kick notice")
	}
	if expectedCluster != "" && n.ClusterName != expectedCluster {
		return fmt.Errorf("cluster: kick notice cluster mismatch (%q != %q)", n.ClusterName, expectedCluster)
	}
	ttl := n.ExpiresAt.Sub(n.IssuedAt)
	if ttl <= 0 || ttl > kickNoticeMaxTTL {
		return errors.New("cluster: kick notice TTL out of bounds")
	}
	if skew < 0 {
		skew = 0
	}
	nowUTC := now.UTC()
	if nowUTC.After(n.ExpiresAt.Add(skew)) {
		return errors.New("cluster: kick notice expired")
	}
	if nowUTC.Add(skew).Before(n.IssuedAt) {
		return errors.New("cluster: kick notice issued in the future")
	}
	pub, ok := trustedSeeds[n.IssuerPeerID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("cluster: kick notice issuer %s is not a trusted seed", n.IssuerPeerID)
	}
	if !ed25519.Verify(pub, peerKickCanonicalBytes(n), n.Signature) {
		return errors.New("cluster: invalid kick notice signature")
	}
	return nil
}

func (f *FederationDriver) recordKickOnce(nonce string, exp, now time.Time) bool {
	if nonce == "" {
		return false
	}
	f.replayMu.Lock()
	defer f.replayMu.Unlock()
	if f.seenKicks == nil {
		f.seenKicks = make(map[string]time.Time)
	}
	if len(f.seenKicks) > 1024 {
		for k, e := range f.seenKicks {
			if !now.Before(e) {
				delete(f.seenKicks, k)
			}
		}
	}
	if prevExp, exists := f.seenKicks[nonce]; exists && now.Before(prevExp) {
		return false
	}
	if exp.IsZero() || !exp.After(now) {
		exp = now.Add(kickNoticeTTL)
	}
	f.seenKicks[nonce] = exp
	return true
}

func (f *FederationDriver) recordSeedKick(targetPeerID, issuerPeerID string, issuedAt time.Time, ttl time.Duration, reason string) {
	if f == nil || targetPeerID == "" || issuerPeerID == "" {
		return
	}
	if ttl < time.Second {
		ttl = kickNoticeTTL
	} else if ttl > kickNoticeMaxTTL {
		ttl = kickNoticeMaxTTL
	}
	localExp := time.Now().UTC().Add(ttl)
	f.kickMu.Lock()
	if f.seedKickedPeers == nil {
		f.seedKickedPeers = make(map[string]map[string]seedKickRecord)
	}
	byIssuer := f.seedKickedPeers[targetPeerID]
	if byIssuer == nil {
		byIssuer = make(map[string]seedKickRecord, 2)
		f.seedKickedPeers[targetPeerID] = byIssuer
	}
	if prev, ok := byIssuer[issuerPeerID]; !ok || !issuedAt.UTC().Before(prev.IssuedAt) {
		byIssuer[issuerPeerID] = seedKickRecord{
			IssuerPeerID:   issuerPeerID,
			IssuedAt:       issuedAt.UTC(),
			LocalExpiresAt: localExp,
			Reason:         reason,
		}
	}
	f.kickMu.Unlock()
}

// checkSeedKickAdmission enforces active Seed kick quarantines on incoming data-plane streams
// and non-Seed control-plane coordination. Direct no-ticket bypass dials, non-Seed tickets,
// or cross-Seed tickets (whose wall clocks may differ) cannot lift another Seed's kick early;
// only a fresh SessionTicket/Grant signed by the SAME trusted Seed AFTER rec.IssuedAt (0-skew
// same-issuer comparison) or local relative TTL expiry lifts that Seed's quarantine record.
func (f *FederationDriver) checkSeedKickAdmission(callerPeerID, authIssuerID string, authIssuedAt time.Time, authIsSeedSigned bool) error {
	if f == nil || callerPeerID == "" {
		return nil
	}
	f.kickMu.RLock()
	if len(f.seedKickedPeers) == 0 || len(f.seedKickedPeers[callerPeerID]) == 0 {
		f.kickMu.RUnlock()
		return nil
	}
	now := time.Now().UTC()
	var (
		hasPrune      bool
		blocked       bool
		blockedReason string
	)
	for issuerID, rec := range f.seedKickedPeers[callerPeerID] {
		if !now.Before(rec.LocalExpiresAt) {
			hasPrune = true
			continue
		}
		if authIsSeedSigned && authIssuerID != "" && authIssuerID == issuerID && !authIssuedAt.IsZero() && authIssuedAt.UTC().After(rec.IssuedAt) {
			hasPrune = true
			continue
		}
		blocked = true
		if blockedReason == "" && rec.Reason != "" {
			blockedReason = rec.Reason
		}
	}
	f.kickMu.RUnlock()

	if hasPrune {
		f.kickMu.Lock()
		if byIssuer := f.seedKickedPeers[callerPeerID]; len(byIssuer) > 0 {
			for issuerID, rec := range byIssuer {
				if !now.Before(rec.LocalExpiresAt) {
					delete(byIssuer, issuerID)
					continue
				}
				if authIsSeedSigned && authIssuerID != "" && authIssuerID == issuerID && !authIssuedAt.IsZero() && authIssuedAt.UTC().After(rec.IssuedAt) {
					delete(byIssuer, issuerID)
				}
			}
			if len(byIssuer) == 0 {
				delete(f.seedKickedPeers, callerPeerID)
			}
		}
		f.kickMu.Unlock()
	}

	if blocked {
		if blockedReason != "" {
			return fmt.Errorf("%w: %s", ErrPeerKicked, blockedReason)
		}
		return ErrPeerKicked
	}
	return nil
}

func (f *FederationDriver) sweepSeedKickState(now time.Time) {
	nowUTC := now.UTC()
	f.kickMu.Lock()
	for pid, byIssuer := range f.seedKickedPeers {
		for issuerID, rec := range byIssuer {
			if !nowUTC.Before(rec.LocalExpiresAt) {
				delete(byIssuer, issuerID)
			}
		}
		if len(byIssuer) == 0 {
			delete(f.seedKickedPeers, pid)
		}
	}
	f.kickMu.Unlock()

	f.replayMu.Lock()
	for k, e := range f.seenKicks {
		if !nowUTC.Before(e) {
			delete(f.seenKicks, k)
		}
	}
	f.replayMu.Unlock()
}

// broadcastPeerKick signs and pushes a PeerKickNotice from a Seed peer to all online cluster
// peers (both public peers and NAT-behind outbound_only peers via ReverseRpc), as well as a
// best-effort self-teardown push to targetPeerID itself before closing its detached ReverseRpc
// slots (defense-in-depth for honest kicked Relays/Members/Leaves).
// Returns true when this method assumes responsibility for closing targetKickChs.
func (f *FederationDriver) broadcastPeerKick(targetPeerID, reason string, detachedTargetSlots []*reversePeerSlot, targetKickChs []chan struct{}) bool {
	if f == nil || f.cfg == nil || f.cfg.Tier != model.ClusterTierSeed || f.id == nil || f.ctx == nil || f.ctx.Err() != nil {
		return false
	}
	targetPeerID = strings.TrimSpace(targetPeerID)
	if targetPeerID == "" || targetPeerID == f.id.PeerID || strings.HasPrefix(reason, "seed_kick:") {
		return false
	}
	now := time.Now().UTC()
	notice := &PeerKickNotice{
		ClusterName:  f.cfg.ClusterName,
		TargetPeerID: targetPeerID,
		Reason:       reason,
		IssuedAt:     now,
		ExpiresAt:    now.Add(kickNoticeTTL),
	}
	if err := SignPeerKickNotice(f.id, notice); err != nil {
		slog.Warn("cluster failed to sign peer kick notice", "component", "cluster", "targetPeerId", targetPeerID, "err", err)
		return false
	}

	type kickTarget struct {
		peerID   string
		addrs    []string
		isTarget bool
	}
	targetMap := make(map[string]*kickTarget)
	for _, v := range f.routes.Views(nil) {
		if v.IsSelf || v.PeerID == "" {
			continue
		}
		if v.State != model.ClusterNodeOnline && v.State != model.ClusterNodeDegraded {
			continue
		}
		kt := &kickTarget{peerID: v.PeerID, isTarget: v.PeerID == targetPeerID}
		if v.Reachability != "outbound_only" {
			kt.addrs = append(kt.addrs, v.ControlAddrs...)
			if v.ControlAddr != "" && !hasStrFold(kt.addrs, v.ControlAddr) {
				kt.addrs = append(kt.addrs, v.ControlAddr)
			}
		}
		targetMap[v.PeerID] = kt
	}
	f.revMu.RLock()
	for pid, slots := range f.reversePeers {
		if pid == "" || pid == f.id.PeerID || pid == targetPeerID || len(slots) == 0 {
			continue
		}
		if _, exists := targetMap[pid]; !exists {
			targetMap[pid] = &kickTarget{peerID: pid}
		}
	}
	f.revMu.RUnlock()
	if len(detachedTargetSlots) > 0 {
		if kt, exists := targetMap[targetPeerID]; exists {
			kt.isTarget = true
		} else {
			targetMap[targetPeerID] = &kickTarget{peerID: targetPeerID, isTarget: true}
		}
	}

	closeTargetChs := func() {
		for _, ch := range targetKickChs {
			close(ch)
		}
	}
	if len(targetMap) == 0 {
		closeTargetChs()
		return true
	}

	go func() {
		sem := make(chan struct{}, kickBroadcastLimit)
		var wg sync.WaitGroup
		dispatchedTarget := false
		for _, kt := range targetMap {
			if f.ctx.Err() != nil {
				break
			}
			if kt.isTarget {
				dispatchedTarget = true
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(t *kickTarget) {
				defer wg.Done()
				defer func() { <-sem }()
				if t.isTarget {
					defer closeTargetChs()
					pCtx, cancel := context.WithTimeout(f.ctx, kickSelfRPCTimeout)
					defer cancel()
					for _, s := range detachedTargetSlots {
						if s == nil || s.rrc == nil || s.rrc.Context().Err() != nil {
							continue
						}
						if err := s.rrc.Rpc(pCtx, rpcKickPeer, notice, nil); err == nil {
							return
						}
					}
					if len(t.addrs) > 0 {
						defer func() {
							if f.pool != nil {
								f.pool.evictPeer(targetPeerID)
							}
						}()
						for _, addr := range t.addrs {
							aCtx, aCancel := context.WithTimeout(pCtx, kickSelfRPCTimeout)
							err := f.callPeerRPC(aCtx, addr, rpcKickPeer, notice, nil)
							aCancel()
							if err == nil {
								return
							}
						}
					}
					return
				}
				pCtx, cancel := context.WithTimeout(f.ctx, kickRPCTimeout)
				defer cancel()
				if handled, err := f.callReversePeerRPC(pCtx, t.peerID, rpcKickPeer, notice, nil); handled && err == nil {
					return
				}
				for _, addr := range t.addrs {
					aCtx, aCancel := context.WithTimeout(pCtx, kickRPCTimeout)
					err := f.callPeerRPC(aCtx, addr, rpcKickPeer, notice, nil)
					aCancel()
					if err == nil {
						return
					}
				}
			}(kt)
		}
		if !dispatchedTarget {
			closeTargetChs()
		}
		wg.Wait()
	}()
	return true
}

func (f *FederationDriver) handleRPCKickPeer(ctx nxrpc.Rpc) (any, error) {
	var notice PeerKickNotice
	if err := ctx.Bind(&notice); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), "")
	if err != nil {
		return nil, err
	}
	if callerID != "" && callerID != notice.IssuerPeerID {
		return nil, fmt.Errorf("cluster: kick notice sender %s != issuer %s", callerID, notice.IssuerPeerID)
	}
	if err := f.applyIncomingPeerKick(&notice, true); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

func (f *FederationDriver) applyIncomingPeerKick(notice *PeerKickNotice, directFromIssuer bool) error {
	trustedSeeds := f.trustedSeedKeys()
	localNow := time.Now().UTC()
	var verr error
	if off, hasOff := f.getPeerClockOffset(notice.IssuerPeerID); hasOff {
		verr = VerifyPeerKickNotice(notice, trustedSeeds, f.cfg.ClusterName, localNow.Add(off))
	} else if directFromIssuer {
		// Live mTLS push authenticated directly as notice.IssuerPeerID before the first
		// sync clock sample: allow up to maxClockSkewCompensation wall-clock skew while
		// still enforcing Seed signature, cluster binding, relative TTL bounds, and Nonce anti-replay.
		verr = verifyPeerKickNoticeWithSkew(notice, trustedSeeds, f.cfg.ClusterName, localNow, maxClockSkewCompensation)
	} else {
		verr = VerifyPeerKickNotice(notice, trustedSeeds, f.cfg.ClusterName, localNow)
	}
	if verr != nil {
		slog.Warn("cluster rejected invalid peer kick notice", "component", "cluster", "err", verr)
		return verr
	}
	ttl := notice.ExpiresAt.Sub(notice.IssuedAt)
	if ttl < time.Second {
		ttl = kickNoticeTTL
	} else if ttl > kickNoticeMaxTTL {
		ttl = kickNoticeMaxTTL
	}
	if !f.recordKickOnce(notice.Nonce, localNow.Add(ttl), localNow) {
		return nil
	}
	if f.id != nil && notice.TargetPeerID == f.id.PeerID {
		if f.dataBus != nil {
			f.dataBus.kickAllActiveData("kicked_by_seed")
		}
		if f.relay != nil {
			f.relay.closeAll()
		}
		slog.Warn("cluster local data sessions terminated by seed kick notice",
			"component", "cluster", "issuerPeerId", notice.IssuerPeerID, "reason", notice.Reason)
		return nil
	}
	f.recordSeedKick(notice.TargetPeerID, notice.IssuerPeerID, notice.IssuedAt, ttl, notice.Reason)
	disconnected := f.DisconnectPeerLocal(notice.TargetPeerID, "seed_kick:"+notice.Reason)
	slog.Warn("cluster peer forcibly disconnected by seed kick notice",
		"component", "cluster",
		"targetPeerId", notice.TargetPeerID,
		"issuerPeerId", notice.IssuerPeerID,
		"reason", notice.Reason,
		"hadActiveSessions", disconnected)
	return nil
}
