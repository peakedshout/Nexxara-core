package command

import (
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAPIAuthManager_SlidingIdleRevocationAndPassiveProbe(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	mgr := newAPIAuthManager(&model.APIConfig{
		SessionTTLMinutes:  60,
		SessionIdleMinutes: 5,
	})
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	tok, exp, effIdle, err := mgr.issueSessionWithLimits("admin", 0, 0, kernel.SessionLimits{})
	if err != nil {
		t.Fatalf("issueSessionWithLimits: %v", err)
	}
	if effIdle != 5*time.Minute {
		t.Fatalf("expected effIdle=5m, got %v", effIdle)
	}
	if exp.Sub(now) != 60*time.Minute {
		t.Fatalf("expected exp=+60m, got %v", exp.Sub(now))
	}

	// Active request at +3m slides idle expiry to +8m.
	advance(3 * time.Minute)
	claims, _, idleExp, err := mgr.verifySession(tok, true)
	if err != nil || claims.Sub != "admin" {
		t.Fatalf("expected valid at +3m, err=%v", err)
	}
	if !idleExp.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("expected idleExp=%v, got %v", now.Add(5*time.Minute), idleExp)
	}

	// Passive probe (GET /auth/me) at +7m (+4m since last active) MUST succeed without sliding idleExp.
	advance(4 * time.Minute)
	_, _, passiveIdleExp, err := mgr.verifySession(tok, false)
	if err != nil {
		t.Fatalf("expected passive probe valid at +7m, err=%v", err)
	}
	if !passiveIdleExp.Equal(idleExp) {
		t.Fatalf("passive probe must NOT extend idleExp: want %v got %v", idleExp, passiveIdleExp)
	}

	// At +8m01s (5m01s since last active), session must be rejected and permanently revoked.
	advance(1*time.Minute + time.Second)
	if _, _, _, err := mgr.verifySession(tok, true); err == nil {
		t.Fatalf("expected idle-expired session to be rejected at +8m01s")
	}

	// Even if clock moves back before idleExp, the permanently revoked jti must remain rejected.
	advance(-2 * time.Minute)
	if _, _, _, err := mgr.verifySession(tok, true); err == nil {
		t.Fatalf("expected permanently revoked jti to stay rejected")
	}
}

func TestAPIAuthManager_ClientCanNarrowNeverExtendLimits(t *testing.T) {
	mgr := newAPIAuthManager(&model.APIConfig{
		SessionTTLMinutes:  60,
		SessionIdleMinutes: 10,
	})
	ctxLimits := kernel.SessionLimits{
		MaxTTL:         30 * time.Minute,
		MaxIdleTimeout: 5 * time.Minute,
	}

	// Attempt to exceed both server and context limits -> clamped to 30m / 5m.
	_, exp, effIdle, err := mgr.issueSessionWithLimits("admin", 120*time.Minute, 60*time.Minute, ctxLimits)
	if err != nil {
		t.Fatalf("issueSessionWithLimits clamp: %v", err)
	}
	if effIdle != 5*time.Minute {
		t.Fatalf("expected clamped effIdle=5m, got %v", effIdle)
	}
	if rem := time.Until(exp); rem < 29*time.Minute || rem > 31*time.Minute {
		t.Fatalf("expected clamped TTL ~30m, got %v", rem)
	}

	// Narrower client request -> honored as 10m / 2m.
	_, exp2, effIdle2, err := mgr.issueSessionWithLimits("admin", 10*time.Minute, 2*time.Minute, ctxLimits)
	if err != nil {
		t.Fatalf("issueSessionWithLimits narrow: %v", err)
	}
	if effIdle2 != 2*time.Minute {
		t.Fatalf("expected narrowed effIdle=2m, got %v", effIdle2)
	}
	if rem := time.Until(exp2); rem < 9*time.Minute || rem > 11*time.Minute {
		t.Fatalf("expected narrowed TTL ~10m, got %v", rem)
	}
}

func TestAPIAuthManager_ConcurrentVerifyAndRevokeNoRace(t *testing.T) {
	mgr := newAPIAuthManager(&model.APIConfig{
		SessionTTLMinutes:  30,
		SessionIdleMinutes: 5,
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				tok, exp, _, err := mgr.issueSessionWithLimits("admin", 0, 0, kernel.SessionLimits{})
				if err != nil {
					t.Errorf("issue: %v", err)
					return
				}
				claims, _, _, err := mgr.verifySession(tok, true)
				if err != nil {
					t.Errorf("verify active: %v", err)
					return
				}
				_, _, _, _ = mgr.verifySession(tok, false)
				mgr.revoke(claims.JTI, exp)
				if _, _, _, err := mgr.verifySession(tok, true); err == nil {
					t.Errorf("expected revoked token to fail")
					return
				}
			}
		}()
	}
	wg.Wait()
}
