package cluster

import (
	"log/slog"
	"time"
)

const (
	// maxClockSkewCompensation bounds per-issuer clock offset compensation so an unsynced
	// node up to +-15 minutes off still verifies short-lived tickets, grants, and kick notices
	// cleanly while preventing unbounded timestamp shifts.
	maxClockSkewCompensation = 15 * time.Minute
	maxClockSampleRTT        = 5 * time.Second
	clockSkewWarnThreshold   = 10 * time.Second
	clockSkewWarnInterval    = 5 * time.Minute
)

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// recordPeerClockSample observes the wall-clock offset between local time and a trusted
// Seed/Signal peer's reported ServerTime using the midpoint of a low-RTT control RPC.
// Offsets are strictly keyed per issuerPeerID so no peer can influence another issuer's clock domain.
func (f *FederationDriver) recordPeerClockSample(peerID string, remoteTime, localStart, localEnd time.Time) {
	if f == nil || peerID == "" || remoteTime.IsZero() || localStart.IsZero() || localEnd.IsZero() {
		return
	}
	if f.id != nil && peerID == f.id.PeerID {
		return
	}
	if f.routes.IsRevoked(peerID) {
		return
	}
	if !f.isTrustedSeed(peerID) {
		if _, ok := f.trustedSignalKeys()[peerID]; !ok {
			return
		}
	}
	rtt := localEnd.Sub(localStart)
	if rtt < 0 || rtt > maxClockSampleRTT {
		return
	}
	localMid := localStart.UTC().Add(rtt / 2)
	rawOffset := remoteTime.UTC().Sub(localMid)
	absRaw := absDuration(rawOffset)

	if absRaw > clockSkewWarnThreshold {
		f.maybeLogClockSkewWarn(peerID, rawOffset, rtt)
	}

	clamped := rawOffset
	if clamped > maxClockSkewCompensation {
		clamped = maxClockSkewCompensation
	} else if clamped < -maxClockSkewCompensation {
		clamped = -maxClockSkewCompensation
	}

	f.clockMu.Lock()
	if f.peerClockOffsets == nil {
		f.peerClockOffsets = make(map[string]time.Duration)
	}
	if prev, ok := f.peerClockOffsets[peerID]; !ok || absDuration(clamped-prev) > 2*time.Second {
		f.peerClockOffsets[peerID] = clamped
	} else {
		f.peerClockOffsets[peerID] = (prev + clamped) / 2
	}
	f.clockMu.Unlock()
}

func (f *FederationDriver) maybeLogClockSkewWarn(peerID string, offset, rtt time.Duration) {
	now := time.Now()
	f.clockMu.Lock()
	if f.lastClockSkewWarn == nil {
		f.lastClockSkewWarn = make(map[string]time.Time)
	}
	last, ok := f.lastClockSkewWarn[peerID]
	if ok && now.Sub(last) < clockSkewWarnInterval {
		f.clockMu.Unlock()
		return
	}
	f.lastClockSkewWarn[peerID] = now
	f.clockMu.Unlock()

	slog.Warn("cluster clock skew detected with control peer; please synchronize node clocks via NTP",
		"component", "cluster",
		"peerId", peerID,
		"offsetSec", int64(offset/time.Second),
		"rttMs", rtt.Milliseconds(),
		"clamped", absDuration(offset) > maxClockSkewCompensation)
}

func (f *FederationDriver) getPeerClockOffset(peerID string) (time.Duration, bool) {
	if f == nil || peerID == "" {
		return 0, false
	}
	if f.id != nil && peerID == f.id.PeerID {
		return 0, true
	}
	f.clockMu.RLock()
	off, ok := f.peerClockOffsets[peerID]
	f.clockMu.RUnlock()
	return off, ok
}

// adjustedNowForIssuer converts localNow into issuerPeerID's estimated UTC clock domain when
// a trusted low-RTT clock sample exists for issuerPeerID.
func (f *FederationDriver) adjustedNowForIssuer(issuerPeerID string, localNow time.Time) time.Time {
	if localNow.IsZero() {
		localNow = time.Now()
	}
	nowUTC := localNow.UTC()
	if f == nil || issuerPeerID == "" || (f.id != nil && issuerPeerID == f.id.PeerID) {
		return nowUTC
	}
	if off, ok := f.getPeerClockOffset(issuerPeerID); ok {
		return nowUTC.Add(off)
	}
	return nowUTC
}
