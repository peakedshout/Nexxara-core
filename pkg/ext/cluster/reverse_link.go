package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

const (
	maxReverseLinkSlots        = 2
	reverseDialMinBackoff      = 500 * time.Millisecond
	reverseDialMaxBackoff      = 15 * time.Second
	reverseRapidDropBackoff    = 300 * time.Millisecond
	reverseStandbyPollInterval = 2 * time.Second
)

type reversePeerSlot struct {
	rrc       nxrpc.ReverseRpc
	transport string // "tcp" | "udp"
	kickCh    chan struct{}
	attached  time.Time
}

func reverseTransportFromCtx(ctx context.Context) string {
	netName := strings.ToLower(strings.TrimSpace(nxrpc.GetSessionAuthInfo(ctx).Get(nxrpc.LocalPubNetwork)))
	if strings.HasPrefix(netName, "udp") {
		return "udp"
	}
	return "tcp"
}

func isReverseAppError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "VISIBILITY_DENIED") ||
		strings.Contains(msg, "STEP_UP_REQUIRED") ||
		strings.Contains(msg, ErrClusterDegraded.Error()) ||
		strings.Contains(msg, ErrPeerKicked.Error()) ||
		strings.Contains(msg, ErrNodeRevoked.Error()) ||
		strings.Contains(msg, ErrPeerAdmissionDenied.Error()) ||
		strings.Contains(msg, ErrTicketUnauthorized.Error()) ||
		strings.Contains(msg, ErrTicketInvalid.Error()) ||
		strings.Contains(msg, "unauthorized reverse proxy forwarder")
}

// callReversePeerRPC invokes header over peerID's active ReverseRpc slots, failing over
// transparently from primary to standby when the primary transport/stream is broken or timed out.
// Returns handled=false when peerID has no active ReverseRpc slots on this node.
func (f *FederationDriver) callReversePeerRPC(ctx context.Context, peerID, header string, req, resp any) (bool, error) {
	slots := f.getReversePeerSlots(peerID)
	if len(slots) == 0 {
		return false, nil
	}
	var lastErr error
	for idx, rr := range slots {
		if rr == nil || rr.Context().Err() != nil {
			continue
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(slots) > 1 && idx == 0 {
			// Cap the primary attempt to half the remaining budget (max 5s) when a standby
			// slot is ready so a half-open primary never starves immediate standby failover.
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem >= 2*time.Second {
					capDur := min(rem/2, 5*time.Second)
					attemptCtx, cancel = context.WithTimeout(ctx, capDur)
				}
			} else {
				attemptCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
			}
		} else if _, hasDL := ctx.Deadline(); !hasDL && header == rpcSessionOffer {
			attemptCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}

		err := rr.Rpc(attemptCtx, header, req, resp)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return true, nil
		}
		lastErr = err
		if rr.Context().Err() == nil && isReverseAppError(err) {
			return true, err
		}
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
	}
	if lastErr != nil {
		return true, lastErr
	}
	return false, nil
}

func (f *FederationDriver) needsReverseRPC() bool {
	if f == nil || f.cfg == nil {
		return false
	}
	if f.cfg.Tier == model.ClusterTierLeaf {
		return true
	}
	if f.cfg.Tier == model.ClusterTierSeed {
		return false
	}
	reach := f.currentReachability()
	return reach == "outbound_only" || reach == "nat" || len(f.cfg.Listen) == 0
}

func (f *FederationDriver) desiredReverseSlots() int {
	if !f.needsReverseRPC() {
		return 0
	}
	pol := f.currentReverseLinkPolicy()
	if pol.Mode == "single" {
		return 1
	}
	return maxReverseLinkSlots
}

func (f *FederationDriver) ensureReverseRPCLoop() {
	f.reconcileReverseRPCLoops(false, false)
}

// reconcileReverseRPCLoops adjusts active ReverseRpc slot workers (0, 1, or 2) to match current
// reachability and ReverseLink policy. Toggling mode alone only bounces Standby (slot 1) so
// Primary (slot 0) stays uninterrupted; changing preferTransport bounces both slots.
func (f *FederationDriver) reconcileReverseRPCLoops(restartPrimary, restartStandby bool) {
	if f == nil || f.ctx == nil || f.ctx.Err() != nil {
		return
	}
	desired := f.desiredReverseSlots()

	f.reverseSlotMu.Lock()
	var toCancel []context.CancelFunc
	for slot := 0; slot < maxReverseLinkSlots; slot++ {
		bounce := (slot == 0 && restartPrimary) || (slot == 1 && restartStandby)
		if slot >= desired || bounce {
			if cancel := f.reverseCancel[slot]; cancel != nil {
				toCancel = append(toCancel, cancel)
				f.reverseCancel[slot] = nil
			}
		}
	}
	f.reverseSlotMu.Unlock()
	for _, cancel := range toCancel {
		cancel()
	}

	for slot := 0; slot < desired; slot++ {
		f.startReverseSlot(slot)
	}
}

func (f *FederationDriver) startReverseSlot(slot int) {
	if slot < 0 || slot >= maxReverseLinkSlots || f.ctx == nil || f.ctx.Err() != nil {
		return
	}
	if slot >= f.desiredReverseSlots() {
		return
	}
	if !f.reverseStarted[slot].CompareAndSwap(false, true) {
		return
	}
	slotCtx, slotCancel := context.WithCancel(f.ctx)
	f.reverseSlotMu.Lock()
	if f.ctx.Err() != nil || slot >= f.desiredReverseSlots() {
		f.reverseSlotMu.Unlock()
		slotCancel()
		f.reverseStarted[slot].Store(false)
		return
	}
	f.reverseCancel[slot] = slotCancel
	f.reverseSlotMu.Unlock()

	f.wg.Add(1)
	go f.reverseRPCSlotLoop(slotCtx, slot, slotCancel)
}

type reverseAnchorCandidate struct {
	addr      string
	anchorKey string // peerID when known, else normalized host
	scheme    string // "tcp" | "udp"
}

// selectReverseAnchors computes ordered ReverseRpc anchor targets for Primary (index 0) and
// optional Standby (index 1) plus any overflow fallback addresses according to ReverseLink policy.
func (f *FederationDriver) selectReverseAnchors() (slotTargets []string, overflow []string) {
	rawAddrs := f.candidateLeafLandingAddrs()
	if len(rawAddrs) == 0 {
		rawAddrs = f.candidateSyncAddrs()
	}
	if len(rawAddrs) == 0 {
		return nil, nil
	}

	// Map known control addresses -> PeerID so dual-stack addresses of the same Seed/Signal
	// share one anchorKey even when configured with IP vs hostname or discovered via CRDT.
	peerByAddr := make(map[string]string, len(rawAddrs))
	for _, s := range f.currentSeeds() {
		if s.PeerID != "" {
			for _, a := range s.EffectiveAddrs() {
				if ca := canonicalPeerAddr(a); ca != "" {
					peerByAddr[ca] = s.PeerID
				}
			}
		}
	}
	for _, v := range f.routes.Views(nil) {
		if v.PeerID == "" {
			continue
		}
		if ca := canonicalPeerAddr(v.ControlAddr); ca != "" {
			peerByAddr[ca] = v.PeerID
		}
		for _, a := range v.ControlAddrs {
			if ca := canonicalPeerAddr(a); ca != "" {
				peerByAddr[ca] = v.PeerID
			}
		}
	}

	cands := make([]reverseAnchorCandidate, 0, len(rawAddrs))
	seen := make(map[string]bool, len(rawAddrs))
	for _, raw := range rawAddrs {
		ca := canonicalPeerAddr(raw)
		if ca == "" || seen[ca] {
			continue
		}
		seen[ca] = true
		u, err := model.NormalizeEndpointURL(ca, "tcp")
		if err != nil {
			continue
		}
		key := peerByAddr[ca]
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(u.Host))
		}
		cands = append(cands, reverseAnchorCandidate{
			addr:      ca,
			anchorKey: key,
			scheme:    u.Scheme,
		})
	}
	if len(cands) == 0 {
		return nil, nil
	}

	pol := f.currentReverseLinkPolicy()
	if pol.PreferTransport == "tcp" || pol.PreferTransport == "udp" {
		// Stable-reorder within each anchor group so preferred transport comes first without
		// disturbing anchor priority order.
		var ordered []reverseAnchorCandidate
		groupSeen := make(map[string]bool, len(cands))
		for _, c := range cands {
			if groupSeen[c.anchorKey] {
				continue
			}
			groupSeen[c.anchorKey] = true
			var pref, other []reverseAnchorCandidate
			for _, item := range cands {
				if item.anchorKey != c.anchorKey {
					continue
				}
				if item.scheme == pol.PreferTransport {
					pref = append(pref, item)
				} else {
					other = append(other, item)
				}
			}
			ordered = append(ordered, pref...)
			ordered = append(ordered, other...)
		}
		cands = ordered
	}

	primary := cands[0]
	if pol.Mode == "single" {
		for _, c := range cands[1:] {
			overflow = append(overflow, c.addr)
		}
		return []string{primary.addr}, overflow
	}

	// Pick Standby (index 1):
	//   1) Always prefer a distinct anchor (cross-Seed / Seed + Signal HA) when available.
	//   2) In "auto" / "dual" mode, if only one anchor exists, pick an alternate transport
	//      (tcp <-> udp) on that anchor for single-Seed dual-transport active/standby.
	standbyIdx := -1
	for i := 1; i < len(cands); i++ {
		if cands[i].anchorKey != primary.anchorKey {
			standbyIdx = i
			break
		}
	}
	if standbyIdx < 0 && pol.Mode != "cross_anchor" {
		for i := 1; i < len(cands); i++ {
			if cands[i].scheme != primary.scheme {
				standbyIdx = i
				break
			}
		}
	}

	if standbyIdx < 0 {
		for i := 1; i < len(cands); i++ {
			overflow = append(overflow, cands[i].addr)
		}
		return []string{primary.addr}, overflow
	}

	slotTargets = []string{primary.addr, cands[standbyIdx].addr}
	for i := 1; i < len(cands); i++ {
		if i == standbyIdx {
			continue
		}
		overflow = append(overflow, cands[i].addr)
	}
	return slotTargets, overflow
}

func reverseSlotRole(slot int) string {
	if slot == 0 {
		return "primary"
	}
	return "standby"
}

func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// Apply +/-20% jitter so fleets never synchronize reconnects into a thundering herd.
	factor := 0.8 + rand.Float64()*0.4
	out := time.Duration(float64(d) * factor)
	if out < 10*time.Millisecond {
		return 10 * time.Millisecond
	}
	return out
}

func (f *FederationDriver) reverseRetryWait(failStreak int) time.Duration {
	if failStreak <= 0 {
		return 0
	}
	maxW := reverseDialMaxBackoff
	if f.currentSyncIntervalSec() <= 1 {
		maxW = time.Second
	}
	shift := failStreak - 1
	if shift > 5 {
		shift = 5
	}
	w := reverseDialMinBackoff << shift
	if w > maxW {
		w = maxW
	}
	return jitterDuration(w)
}

func isKeepSessionReverseErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return errors.Is(err, ErrClusterDegraded) || errors.Is(err, ErrLeafLandingDenied) ||
		strings.Contains(msg, ErrClusterDegraded.Error()) ||
		strings.Contains(msg, ErrLeafLandingDenied.Error())
}

func (f *FederationDriver) reverseRPCSlotLoop(slotCtx context.Context, slot int, slotCancel context.CancelFunc) {
	role := reverseSlotRole(slot)
	defer func() {
		slotCancel()
		f.reverseSlotMu.Lock()
		f.reverseCancel[slot] = nil
		f.reverseSlotMu.Unlock()
		f.reverseStarted[slot].Store(false)
		// Double-check after clearing the flag so a concurrent hot-reload or policy bounce
		// restarts this slot without a race gap.
		if f.ctx.Err() == nil && slot < f.desiredReverseSlots() {
			f.startReverseSlot(slot)
		}
		f.wg.Done()
	}()

	overflowIdx := 0
	failStreak := 0
	attachedOnce := false
	reconnecting := false
	immediateRetry := false
	var lastDialWarn time.Time
	var lastDropWarn time.Time
	var lastAttachLog time.Time

	for {
		if slotCtx.Err() != nil || f.ctx.Err() != nil || slot >= f.desiredReverseSlots() {
			return
		}

		targets, overflow := f.selectReverseAnchors()
		if slot >= len(targets) {
			// Standby stays dormant when only one single-protocol anchor is available.
			select {
			case <-slotCtx.Done():
				return
			case <-time.After(reverseStandbyPollInterval):
				continue
			}
		}

		// Primary owns targets[0]; Standby owns targets[1]. When this slot hits consecutive
		// failures and additional backup addresses exist in overflow, rotate across them without
		// colliding with the peer slot's assigned target.
		addr := targets[slot]
		if failStreak > 0 && len(overflow) > 0 {
			cycle := len(overflow) + 1
			pick := overflowIdx % cycle
			overflowIdx++
			if pick > 0 {
				addr = overflow[pick-1]
			}
		}

		selfRec, err := f.buildSignedSelfRecord(model.ClusterNodeOnline)
		if err != nil {
			select {
			case <-slotCtx.Done():
				return
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}
		if f.cfg.Tier != model.ClusterTierLeaf {
			_, _ = f.routes.Merge(selfRec, time.Now())
		}

		dialCtx, cancel := context.WithTimeout(slotCtx, f.controlRPCTimeout())
		bypassBackoff := immediateRetry
		immediateRetry = false
		sess, peerID, release, err := f.pool.acquireForReverseRPC(dialCtx, addr, bypassBackoff)
		cancel()
		if err != nil {
			failStreak++
			reconnecting = true
			if !errors.Is(err, errPeerDialBackoff) && slotCtx.Err() == nil && f.ctx.Err() == nil {
				now := time.Now()
				if lastDialWarn.IsZero() || now.Sub(lastDialWarn) >= reconnectWarnInterval {
					lastDialWarn = now
					slog.Warn("cluster ReverseRpc dial failed, retrying",
						"component", "cluster", "role", role, "addr", addr, "failStreak", failStreak, "err", err)
				}
			}
			wait := f.reverseRetryWait(failStreak)
			select {
			case <-slotCtx.Done():
				return
			case <-time.After(wait):
				continue
			}
		}

		nowAttach := time.Now()
		if !attachedOnce || (reconnecting && (lastAttachLog.IsZero() || nowAttach.Sub(lastAttachLog) >= reconnectWarnInterval)) {
			slog.Info("cluster ReverseRpc attached to anchor",
				"component", "cluster", "role", role, "addr", addr, "anchorPeerId", peerID)
			lastAttachLog = nowAttach
		}
		attachedOnce = true
		reconnecting = false
		failStreak = 0
		overflowIdx = 0
		lastDialWarn = time.Time{}

		revStart := time.Now()
		revErr := sess.ReverseRpc(slotCtx, rpcReverse, selfRec, map[string]nxrpc.ClientReverseRpcHandler{
			rpcQuery: func(rctx nxrpc.ClientReverseRpcContext) (any, error) {
				return f.buildLocalSummary()
			},
			rpcProxy: func(rctx nxrpc.ClientReverseRpcContext) (any, error) {
				var preq proxyReq
				if err := rctx.Bind(&preq); err != nil {
					return nil, err
				}
				if peerID != "" {
					if f.routes.IsRevoked(peerID) {
						return nil, ErrNodeRevoked
					}
					if !preq.Forwarded {
						preq.CallerPeerID = peerID
					} else {
						fwdTier, terr := f.resolveCallerTier(peerID, model.ClusterTierMember)
						if terr != nil || fwdTier != model.ClusterTierSeed {
							return nil, fmt.Errorf("cluster: unauthorized reverse proxy forwarder %s", peerID)
						}
					}
				}
				return f.executeLocalProxy(rctx.Context(), &preq)
			},
			rpcSessionOffer: func(rctx nxrpc.ClientReverseRpcContext) (any, error) {
				var offer SessionIncoming
				if err := rctx.Bind(&offer); err != nil {
					return nil, err
				}
				if err := f.validateAndSanitizeIncomingOffer(peerID, &offer); err != nil {
					return nil, err
				}
				f.dispatchIncomingSession(&offer)
				return map[string]bool{"ok": true}, nil
			},
			rpcKickPeer: func(rctx nxrpc.ClientReverseRpcContext) (any, error) {
				var notice PeerKickNotice
				if err := rctx.Bind(&notice); err != nil {
					return nil, err
				}
				if peerID != "" && peerID != notice.IssuerPeerID {
					return nil, fmt.Errorf("cluster: kick notice sender %s != issuer %s", peerID, notice.IssuerPeerID)
				}
				if err := f.applyIncomingPeerKick(&notice, true); err != nil {
					return nil, err
				}
				return map[string]bool{"ok": true}, nil
			},
		})
		release()

		if slotCtx.Err() != nil || f.ctx.Err() != nil {
			return
		}

		lived := time.Since(revStart)
		if revErr != nil {
			reconnecting = true
			if lived >= 2*time.Second {
				lastDropWarn = time.Time{}
				lastAttachLog = time.Time{}
			}
			// Invalidate the underlying session on any transport/stream failure (including stream
			// keepPing timeout or toInit deadline) so the next attempt dials a fresh connection
			// instead of re-entering toInit on a half-open socket.
			if sess.Context().Err() != nil || isAuthRevocationErr(revErr) || !isKeepSessionReverseErr(revErr) {
				f.pool.invalidateSession(addr, sess)
			}
			now := time.Now()
			if lastDropWarn.IsZero() || now.Sub(lastDropWarn) >= reconnectWarnInterval {
				lastDropWarn = now
				slog.Warn("cluster ReverseRpc disconnected, reconnecting",
					"component", "cluster", "role", role, "addr", addr, "anchorPeerId", peerID, "err", revErr)
			}
		}

		// When a previously healthy link breaks, redial immediately (0ms, bypassing stale pool
		// backoff) to restore redundancy as fast as possible; rapid/repeated drops back off.
		if lived >= time.Second && !isAuthRevocationErr(revErr) && !isKeepSessionReverseErr(revErr) {
			immediateRetry = true
			continue
		}
		select {
		case <-slotCtx.Done():
			return
		case <-time.After(jitterDuration(reverseRapidDropBackoff)):
		}
	}
}
