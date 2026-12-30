package cluster

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

type stubRuntimeHost struct {
	localDir string
}

func (s *stubRuntimeHost) LocalDir() string                             { return s.localDir }
func (s *stubRuntimeHost) ManagerConfig() *model.ManagerConfig          { return nil }
func (s *stubRuntimeHost) TrustStore() *identity.TrustStore             { return nil }
func (s *stubRuntimeHost) ManageView() (*model.ManagerView, error)      { return nil, nil }
func (s *stubRuntimeHost) LinkView() []*model.ViewManagerLinkUnit       { return nil }
func (s *stubRuntimeHost) EditViewService() []kernel.ServiceConfigEntry { return nil }
func (s *stubRuntimeHost) EditReadRaw(string) ([]byte, error)           { return nil, nil }
func (s *stubRuntimeHost) EditSave(string, []byte) error                { return nil }
func (s *stubRuntimeHost) Reload() error                                { return nil }
func (s *stubRuntimeHost) ReloadInstance(string) error                  { return nil }
func (s *stubRuntimeHost) SubscribeEvents(context.Context, []model.EventType) (<-chan model.Event, error) {
	return nil, nil
}
func (s *stubRuntimeHost) PublishEvent(model.Event)              {}
func (s *stubRuntimeHost) ServeAdminListener(net.Listener) error { return nil }
func (s *stubRuntimeHost) AuthenticateRequest(*http.Request) (kernel.AuthPrincipal, bool) {
	return kernel.AuthPrincipal{}, false
}
func (s *stubRuntimeHost) HandleLocalAPI(http.ResponseWriter, *http.Request) {}
func (s *stubRuntimeHost) CollectSubprocessSessions(context.Context, string) []model.LocalSessionRecord {
	return nil
}

func TestClusterRuntimeConfig_HotPatchPersistReloadAndValidation(t *testing.T) {
	dir := t.TempDir()
	host := &stubRuntimeHost{localDir: dir}

	bootCfg := &model.ClusterConfig{
		Enable:      true,
		ClusterName: "rt-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Identity: &model.IdentityConfig{},
	}

	drv, err := NewFederationDriver(bootCfg, host)
	if err != nil {
		t.Fatalf("NewFederationDriver: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := drv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Hot-patch mutable fields via PatchRuntimeConfig and verify immediate live effect.
	patch := `{
		"tags": ["hk", "core-v2"],
		"visibility": "instances",
		"hop": {"enable": true},
		"mux": {"profile": "high"},
		"relay": {"maxSessions": 64, "maxBytesPerSec": 10485760, "mux": {"profile": "low"}},
		"acls": [{"id": "allow-hk", "subjectTags": ["dev"], "allowExports": ["egress:hk"]}]
	}`
	view, err := drv.PatchRuntimeConfig([]byte(patch))
	if err != nil {
		t.Fatalf("PatchRuntimeConfig: %v", err)
	}
	if view.Boot.NodeName != "seed-1" || view.Boot.Tier != model.ClusterTierSeed || !view.Boot.SignalEnable || !view.Boot.RelayEnable {
		t.Fatalf("unexpected immutable boot view: %+v", view.Boot)
	}
	if view.RuntimeFile != "runtime/cluster.yaml" {
		t.Fatalf("expected runtimeFile runtime/cluster.yaml, got %q", view.RuntimeFile)
	}
	if view.Runtime.Visibility != "instances" || len(view.Runtime.Tags) != 2 || len(view.Runtime.ACLs) != 1 {
		t.Fatalf("unexpected runtime view after patch: %+v", view.Runtime)
	}
	if st := drv.Status(); st.Visibility != "instances" || !hasStrFold(st.Infra, model.ClusterInfraHop) {
		t.Fatalf("expected live Status() to reflect patched visibility and hop infra, got %+v", st)
	}
	if got := drv.localMuxLimits(); got.SmuxMaxStreams != 32 {
		t.Fatalf("expected live mux profile=high (32 streams), got %+v", got)
	}
	if got := drv.localRelayMuxLimits(); got.SmuxMaxStreams != 4 {
		t.Fatalf("expected live relay mux profile=low (4 streams), got %+v", got)
	}
	if drv.relay.maxBytesPerSec.Load() != 10485760 {
		t.Fatalf("expected live relay maxBytesPerSec=10485760, got %d", drv.relay.maxBytesPerSec.Load())
	}

	// 2. Verify persistence file exists under <localDir>/runtime/cluster.yaml.
	rtPath := filepath.Join(dir, "runtime", "cluster.yaml")
	if _, err := os.Stat(rtPath); err != nil {
		t.Fatalf("expected runtime/cluster.yaml to be persisted: %v", err)
	}

	// 3. SetACLs persists to runtime/cluster.yaml as well.
	if err := drv.SetACLs([]model.ClusterACLRule{
		{ID: "rule-a", SubjectTags: []string{"ops"}, AllowExports: []string{"*"}},
		{ID: "rule-b", SubjectTags: []string{"dev"}, AllowExports: []string{"service:git"}},
	}); err != nil {
		t.Fatalf("SetACLs: %v", err)
	}
	_ = drv.Close()

	// 4. Reboot a brand-new driver with minimal bootCfg on the same workspace -> runtime/cluster.yaml wins.
	drv2, err := NewFederationDriver(bootCfg, host)
	if err != nil {
		t.Fatalf("NewFederationDriver reboot: %v", err)
	}
	defer drv2.Close()
	v2 := drv2.ConfigView()
	if v2.Runtime.Visibility != "instances" || len(v2.Runtime.ACLs) != 2 || v2.Runtime.ACLs[1].ID != "rule-b" {
		t.Fatalf("expected persisted runtime config after reboot, got %+v", v2.Runtime)
	}
	if drv2.localMuxLimits().SmuxMaxStreams != 32 || drv2.localRelayMuxLimits().SmuxMaxStreams != 4 {
		t.Fatalf("expected persisted mux limits after reboot, local=%+v relay=%+v", drv2.localMuxLimits(), drv2.localRelayMuxLimits())
	}

	// 5. Out-of-band edit + ReloadRuntimeConfig hot-applies new disk values.
	diskEdit := "tags:\n  - reloaded\nreachability: public\nvisibility: none\n"
	if err := os.WriteFile(rtPath, []byte(diskEdit), 0o600); err != nil {
		t.Fatalf("write diskEdit: %v", err)
	}
	v3, err := drv2.ReloadRuntimeConfig()
	if err != nil {
		t.Fatalf("ReloadRuntimeConfig: %v", err)
	}
	if v3.Runtime.Visibility != "none" || len(v3.Runtime.Tags) != 1 || v3.Runtime.Tags[0] != "reloaded" {
		t.Fatalf("expected reloaded disk config, got %+v", v3.Runtime)
	}

	// 6. Validation guards reject invalid values without corrupting active state.
	if _, err := drv2.PatchRuntimeConfig([]byte(`{"visibility": "invalid-vis"}`)); err == nil {
		t.Fatalf("expected invalid visibility to fail")
	}
	if _, err := drv2.PatchRuntimeConfig([]byte(`{"mux": {"profile": "turbo"}}`)); err == nil {
		t.Fatalf("expected invalid mux profile to fail")
	}
	leafDrv, err := NewFederationDriver(&model.ClusterConfig{
		Enable:   true,
		Tier:     model.ClusterTierLeaf,
		Identity: &model.IdentityConfig{},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver leaf: %v", err)
	}
	if _, err := leafDrv.PatchRuntimeConfig([]byte(`{"hop": {"enable": true}}`)); err == nil {
		t.Fatalf("expected hop.enable=true on leaf to be rejected")
	}
	if _, err := leafDrv.PatchRuntimeConfig([]byte(`{"acls": [{"id": "x"}]}`)); err == nil {
		t.Fatalf("expected ACL rules on non-seed to be rejected")
	}
}

func TestClusterRuntimeConfig_HopEnableRejectedWithoutCACertAuth(t *testing.T) {
	dir := t.TempDir()
	host := &stubRuntimeHost{localDir: dir}

	ca, err := identity.GenerateCA("pki-hop-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	if err := ca.SaveCA(caCertPath, caKeyPath); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	nodeKeyPath := filepath.Join(dir, "node.key")
	nodeID, err := identity.LoadOrCreate(nodeKeyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// Sign a member cert WITHOUT hop infra authorization.
	nodeCertPEM, _, err := ca.SignNodeCert(nodeID.PublicKey, "edge-nohop", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert: %v", err)
	}
	nodeCertPath := filepath.Join(dir, "node.crt")
	if err := os.WriteFile(nodeCertPath, nodeCertPEM, 0o600); err != nil {
		t.Fatalf("write node cert: %v", err)
	}

	bootCfg := &model.ClusterConfig{
		Enable:      true,
		ClusterName: "pki-hop-test",
		NodeName:    "edge-nohop",
		Tier:        model.ClusterTierMember,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Identity: &model.IdentityConfig{
			KeyPath:    "node.key",
			CertPath:   "node.crt",
			CACertPath: "ca.crt",
		},
	}

	drv, err := NewFederationDriver(bootCfg, host)
	if err != nil {
		t.Fatalf("NewFederationDriver: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := drv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Attempting to hot-enable hop without CA infra:hop MUST fail before persisting.
	if _, err := drv.PatchRuntimeConfig([]byte(`{"hop": {"enable": true}}`)); err == nil {
		t.Fatalf("expected hop.enable=true without CA cert hop authorization to fail")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "runtime", "cluster.yaml")); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed hop patch not to persist runtime/cluster.yaml, statErr=%v", statErr)
	}
	_ = drv.Close()

	// Rebooting the node on the same workspace MUST succeed cleanly.
	drv2, err := NewFederationDriver(bootCfg, host)
	if err != nil {
		t.Fatalf("NewFederationDriver reboot: %v", err)
	}
	defer drv2.Close()
	if err := drv2.Start(ctx); err != nil {
		t.Fatalf("reboot Start failed after rejected hop patch: %v", err)
	}
}

func TestClusterRuntimeConfig_StartupClampsUnauthorizedHopWithoutDeadlock(t *testing.T) {
	dir := t.TempDir()
	host := &stubRuntimeHost{localDir: dir}

	ca, err := identity.GenerateCA("pki-hop-clamp", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if err := ca.SaveCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	nodeID, err := identity.LoadOrCreate(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// Sign a member cert WITHOUT hop authorization.
	certPEM, _, err := ca.SignNodeCert(nodeID.PublicKey, "edge-clamped", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), certPEM, 0o600); err != nil {
		t.Fatalf("write node.crt: %v", err)
	}
	// Pre-populate runtime/cluster.yaml requesting unauthorized hop.enable: true.
	rtDir := filepath.Join(dir, "runtime")
	if err := os.MkdirAll(rtDir, 0o750); err != nil {
		t.Fatalf("mkdir runtime: %v", err)
	}
	rtPath := filepath.Join(rtDir, "cluster.yaml")
	if err := os.WriteFile(rtPath, []byte("tags:\n  - edge-1\nreachability: outbound_only\nhop:\n  enable: true\n"), 0o600); err != nil {
		t.Fatalf("write runtime/cluster.yaml: %v", err)
	}

	bootCfg := &model.ClusterConfig{
		Enable:      true,
		ClusterName: "pki-hop-clamp",
		NodeName:    "edge-clamped",
		Tier:        model.ClusterTierMember,
		Identity: &model.IdentityConfig{
			KeyPath:    "node.key",
			CertPath:   "node.crt",
			CACertPath: "ca.crt",
		},
	}

	drv, err := NewFederationDriver(bootCfg, host)
	if err != nil {
		t.Fatalf("NewFederationDriver must not fail on unauthorized runtime hop: %v", err)
	}
	defer drv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := drv.Start(ctx); err != nil {
		t.Fatalf("Start must succeed with hop safely clamped (no boot deadlock): %v", err)
	}

	// Effective infra MUST NOT advertise hop (zero-trust CRDT invariant preserved).
	if st := drv.Status(); hasStrFold(st.Infra, model.ClusterInfraHop) {
		t.Fatalf("expected unauthorized hop to be clamped off in Status().Infra, got %+v", st.Infra)
	}

	// ConfigView MUST expose effective hop.enable=false plus an explicit warning.
	view := drv.ConfigView()
	if view.Runtime.Hop != nil && view.Runtime.Hop.Enable {
		t.Fatalf("expected ConfigView().Runtime.Hop.Enable to be clamped false, got true")
	}
	if len(view.Warnings) == 0 || !strings.Contains(view.Warnings[0], "hop") {
		t.Fatalf("expected startup clamp warning mentioning hop, got %+v", view.Warnings)
	}

	// Online PATCH trying to enable hop MUST still be rejected with error, preserving warnings.
	if _, err := drv.PatchRuntimeConfig([]byte(`{"hop": {"enable": true}}`)); err == nil {
		t.Fatalf("expected online PATCH hop.enable=true without cert auth to be rejected")
	}
	if len(drv.ConfigView().Warnings) == 0 {
		t.Fatalf("expected warnings to remain after rejected PATCH")
	}

	// Reloading the unchanged unauthorized disk file MUST also be rejected without crashing.
	if _, err := drv.ReloadRuntimeConfig(); err == nil {
		t.Fatalf("expected ReloadRuntimeConfig with unauthorized hop.enable=true on disk to fail")
	}

	// Saving a valid runtime patch persists clamped hop.enable=false and clears startup warnings.
	fixedView, err := drv.PatchRuntimeConfig([]byte(`{"tags": ["edge-fixed"]}`))
	if err != nil {
		t.Fatalf("PatchRuntimeConfig valid update failed: %v", err)
	}
	if len(fixedView.Warnings) != 0 {
		t.Fatalf("expected warnings cleared after saving valid runtime config, got %+v", fixedView.Warnings)
	}
}
