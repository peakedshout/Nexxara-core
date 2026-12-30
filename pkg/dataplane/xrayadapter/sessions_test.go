package xrayadapter

import (
	"net"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func TestSessionTracker_RingBufferOrderAndFinishedBindGuard(t *testing.T) {
	tr := &SessionTracker{active: make(map[uint64]*trackedActiveSession)}

	// 1. Finish > maxRecentSessions entries and verify O(1) ring buffer keeps newest 256 in order.
	const total = maxRecentSessions + 50
	ids := make([]uint64, 0, total)
	for i := 0; i < total; i++ {
		e := tr.startDispatchedSession(LocalSessionRecord{
			InstanceID: "inst-ring",
			Network:    "tcp",
			Status:     "active",
			Active:     true,
		})
		ids = append(ids, e.rec.ID)
		tr.finishDispatchedSession(e)
	}
	snaps := tr.Snapshot("inst-ring")
	if len(snaps) != maxRecentSessions {
		t.Fatalf("expected %d recent records, got %d", maxRecentSessions, len(snaps))
	}
	wantNewest := ids[len(ids)-1]
	wantOldest := ids[len(ids)-maxRecentSessions]
	if snaps[0].ID != wantNewest || snaps[len(snaps)-1].ID != wantOldest {
		t.Fatalf("unexpected ring buffer ordering: newest=%d (want %d) oldest=%d (want %d)", snaps[0].ID, wantNewest, snaps[len(snaps)-1].ID, wantOldest)
	}

	// 2. bindTransportConn on an already-finished session MUST return nil so caller falls back to trackConn.
	e := tr.startDispatchedSession(LocalSessionRecord{
		InstanceID: "inst-finished",
		Network:    "tcp",
		Status:     "active",
		Active:     true,
	})
	tr.finishDispatchedSession(e)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if bound := tr.bindTransportConn(e, wrapXrayConn(c1), "peer-x", nxtransport.StreamPathMeta{PathType: "p2p"}); bound != nil {
		t.Fatalf("expected bindTransportConn on finished entry to return nil, got %T", bound)
	}
}
