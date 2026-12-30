package admission_test

import (
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/admission"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAdmissionStore_DenylistAllowlistTTLPersistenceAndKickHook(t *testing.T) {
	ws := t.TempDir()

	var mu sync.Mutex
	var kicked []string
	unregKick := kernel.DefaultRegistry().RegisterPeerKickHook("test-admission-kick", func(peerID, reason string) bool {
		mu.Lock()
		kicked = append(kicked, peerID+":"+reason)
		mu.Unlock()
		return true
	})
	defer unregKick()

	st, err := admission.NewStore(ws, &model.AdmissionConfig{
		Enable:     true,
		Mode:       model.AdmissionModeDenylist,
		ScopeTiers: []string{"leaf"},
		FilePath:   "admission.json",
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Denylist mode allows peers by default.
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-1", Tier: "leaf"}); !dec.Allowed {
		t.Fatalf("expected leaf-1 allowed by default in denylist mode, got %+v", dec)
	}

	// 2. AddBlacklist blocks peer immediately AND invokes kernel.KickPeer.
	if _, wasKicked, err := st.AddBlacklist("leaf-1", "abuse", 30*time.Second); err != nil || !wasKicked {
		t.Fatalf("AddBlacklist failed: kicked=%v err=%v", wasKicked, err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "signal", PeerID: "leaf-1", Tier: "leaf"}); dec.Allowed {
		t.Fatalf("expected blacklisted leaf-1 denied")
	}
	// ScopeTiers=["leaf"] must NOT block backbone member peers.
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-1", Tier: "member"}); !dec.Allowed {
		t.Fatalf("expected member tier bypassed when scopeTiers=[leaf], got %+v", dec)
	}

	// 3. Persistence across reload.
	reloaded, err := admission.NewStore(ws, &model.AdmissionConfig{
		Enable:   true,
		FilePath: "admission.json",
	})
	if err != nil {
		t.Fatalf("reload Store: %v", err)
	}
	if dec := reloaded.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-1", Tier: "leaf"}); dec.Allowed {
		t.Fatalf("expected persisted blacklist entry to survive reload")
	}

	// 4. RemoveBlacklist restores access.
	if removed, err := st.RemoveBlacklist("leaf-1"); err != nil || !removed {
		t.Fatalf("RemoveBlacklist: removed=%v err=%v", removed, err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-1", Tier: "leaf"}); !dec.Allowed {
		t.Fatalf("expected leaf-1 allowed after RemoveBlacklist, got %+v", dec)
	}

	// 5. Switch to allowlist mode: unlisted leaf denied, whitelisted leaf allowed.
	if err := st.SetPolicy(model.AdmissionModeAllowlist, []string{"leaf"}); err != nil {
		t.Fatalf("SetPolicy allowlist: %v", err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-2", Tier: "leaf"}); dec.Allowed {
		t.Fatalf("expected unlisted leaf-2 denied in allowlist mode")
	}
	if _, err := st.AddWhitelist("leaf-2", "approved-device", 0); err != nil {
		t.Fatalf("AddWhitelist: %v", err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-2", Tier: "leaf"}); !dec.Allowed {
		t.Fatalf("expected whitelisted leaf-2 allowed, got %+v", dec)
	}

	// 6. Blacklist always overrides whitelist (defense in depth).
	if _, _, err := st.AddBlacklist("leaf-2", "compromised", 0); err != nil {
		t.Fatalf("AddBlacklist override: %v", err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-2", Tier: "leaf"}); dec.Allowed {
		t.Fatalf("expected blacklist to override whitelist")
	}
	_, _ = st.RemoveBlacklist("leaf-2")

	// 7. Removing from whitelist in allowlist mode immediately triggers KickPeer.
	removed, wasKicked, err := st.RemoveWhitelist("leaf-2")
	if err != nil || !removed || !wasKicked {
		t.Fatalf("RemoveWhitelist: removed=%v kicked=%v err=%v", removed, wasKicked, err)
	}
	if dec := st.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "leaf-2", Tier: "leaf"}); dec.Allowed {
		t.Fatalf("expected leaf-2 denied after RemoveWhitelist")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(kicked) < 2 {
		t.Fatalf("expected KickPeer invoked on blacklist add and whitelist remove, got %+v", kicked)
	}
}

func TestAdmissionStore_PersistedScopeWideningAndStaticRemovalSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	staticCfg := &model.AdmissionConfig{
		Enable:     true,
		Mode:       model.AdmissionModeAllowlist,
		ScopeTiers: []string{"leaf"},
		FilePath:   "admission.json",
		Whitelist:  []model.AdmissionEntry{{PeerID: "static-peer", Reason: "initial"}},
	}
	st, err := admission.NewStore(dir, staticCfg)
	if err != nil {
		t.Fatalf("NewStore initial: %v", err)
	}
	// Widen scopeTiers to [] (all tiers) and remove the static whitelist peer.
	if err := st.SetPolicy(model.AdmissionModeAllowlist, []string{}); err != nil {
		t.Fatalf("SetPolicy widen: %v", err)
	}
	if removed, _, err := st.RemoveWhitelist("static-peer"); err != nil || !removed {
		t.Fatalf("RemoveWhitelist static-peer: removed=%v err=%v", removed, err)
	}

	// Reload with the same static manager.yaml config and verify persisted state wins.
	reloaded, err := admission.NewStore(dir, staticCfg)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	view := reloaded.PolicyView()
	if len(view.ScopeTiers) != 0 {
		t.Fatalf("expected persisted empty scopeTiers to survive restart, got %v", view.ScopeTiers)
	}
	if dec := reloaded.Evaluate(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: "static-peer", Tier: "member"}); dec.Allowed {
		t.Fatalf("expected removed static-peer to remain denied across all tiers after restart")
	}
}
