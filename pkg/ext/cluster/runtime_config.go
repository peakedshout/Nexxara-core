package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

var defaultClusterRuntimeFile = model.RuntimeRelPath("cluster.yaml")

func (f *FederationDriver) localDir() string {
	if f == nil || f.host == nil {
		return ""
	}
	return strings.TrimSpace(f.host.LocalDir())
}

// normalizeRuntimeConfig validates and applies defaults to a ClusterRuntimeConfig against
// immutable boot constraints (tier, listen endpoints).
func normalizeRuntimeConfig(tier model.ClusterTier, hasListen bool, in model.ClusterRuntimeConfig) (model.ClusterRuntimeConfig, error) {
	rt := model.CloneClusterRuntimeConfig(in)

	// Reachability validation & default.
	rt.Reachability = strings.ToLower(strings.TrimSpace(rt.Reachability))
	switch rt.Reachability {
	case "":
		if !hasListen || tier == model.ClusterTierLeaf {
			rt.Reachability = "outbound_only"
		} else {
			rt.Reachability = "public"
		}
	case "public", "nat", "outbound_only":
	default:
		return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: invalid reachability %q (allowed: public, nat, outbound_only)", rt.Reachability)
	}
	if tier == model.ClusterTierLeaf {
		rt.Reachability = "outbound_only"
	}

	// Visibility validation & default.
	rt.Visibility = strings.ToLower(strings.TrimSpace(rt.Visibility))
	switch rt.Visibility {
	case "":
		rt.Visibility = "summary"
	case "none", "summary", "instances":
	default:
		return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: invalid visibility %q (allowed: none, summary, instances)", rt.Visibility)
	}

	// Hop capability is forbidden on leaf peers.
	if tier == model.ClusterTierLeaf && rt.Hop != nil && rt.Hop.Enable {
		return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: hop capability is forbidden on leaf tier")
	}

	// ACLs are authored exclusively on seed peers.
	if tier != model.ClusterTierSeed && len(rt.ACLs) > 0 {
		return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: ACL rules may only be configured on seed tier peers")
	}

	// Validate mux profile names when specified.
	if rt.Mux != nil {
		if err := validateMuxProfile(rt.Mux.Profile); err != nil {
			return model.ClusterRuntimeConfig{}, err
		}
	}
	// Validate and normalize node-default data-plane transport policy.
	if rt.TransportPolicy != nil {
		normTP, err := rt.TransportPolicy.Normalize()
		if err != nil {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: %w", err)
		}
		rt.TransportPolicy = normTP
	}
	// Validate and normalize ReverseRpc active/standby control-link policy.
	if rt.ReverseLink != nil {
		normRL, err := rt.ReverseLink.Normalize()
		if err != nil {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: %w", err)
		}
		rt.ReverseLink = normRL
	}
	// Validate and normalize control-plane transport, discovery, and failback policy.
	if rt.ControlLink != nil {
		normCL, err := rt.ControlLink.Normalize()
		if err != nil {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: %w", err)
		}
		rt.ControlLink = normCL
	}
	// Validate and normalize per-export transport policies.
	for i := range rt.Exports {
		if rt.Exports[i].TransportPolicy != nil {
			normTP, err := rt.Exports[i].TransportPolicy.Normalize()
			if err != nil {
				return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: exports[%d]: %w", i, err)
			}
			rt.Exports[i].TransportPolicy = normTP
		}
	}
	if rt.Relay != nil {
		if rt.Relay.MaxBytesPerSec < 0 {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: relay.maxBytesPerSec must be >= 0")
		}
		if rt.Relay.MaxSessions < 0 {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: relay.maxSessions must be >= 0")
		}
		if rt.Relay.Mux != nil {
			if err := validateMuxProfile(rt.Relay.Mux.Profile); err != nil {
				return model.ClusterRuntimeConfig{}, err
			}
		}
		if rt.Relay.TransportPolicy != "" {
			normRule, err := model.NormalizeTransportRule(rt.Relay.TransportPolicy)
			if err != nil {
				return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: relay.transportPolicy: %w", err)
			}
			rt.Relay.TransportPolicy = normRule
		}
	}

	// Validate seed endpoint URLs.
	for i := range rt.Seeds {
		rt.Seeds[i].Name = strings.TrimSpace(rt.Seeds[i].Name)
		rt.Seeds[i].PeerID = strings.TrimSpace(rt.Seeds[i].PeerID)
		for _, addr := range rt.Seeds[i].Addrs {
			if strings.TrimSpace(addr) == "" {
				continue
			}
			if _, err := model.NormalizeEndpointURL(addr, "tcp"); err != nil {
				return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: invalid seed addr %q: %w", addr, err)
			}
		}
	}

	// Validate numeric timers & apply defaults.
	if rt.StepUpTTLMinutes < 0 || rt.StepUpIdleMinutes < 0 ||
		rt.LeaseTTLSeconds < 0 || rt.SyncIntervalSec < 0 ||
		rt.SeedLostTTLSec < 0 || rt.GrantTTLSeconds < 0 {
		return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: runtime TTL/interval values must be >= 0")
	}
	if rt.LeaseTTLSeconds == 0 {
		rt.LeaseTTLSeconds = 30
	}
	if rt.SyncIntervalSec == 0 {
		rt.SyncIntervalSec = 5
	}
	if rt.SeedLostTTLSec == 0 {
		rt.SeedLostTTLSec = 60
	}
	if rt.GrantTTLSeconds == 0 {
		rt.GrantTTLSeconds = 600
	}
	if rt.TrustAdminCert == nil {
		v := false
		rt.TrustAdminCert = &v
	}

	return rt, nil
}

func validateMuxProfile(profile string) error {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "", "low", "balanced", "high", "disabled", "off", "none":
		return nil
	default:
		return fmt.Errorf("ext/cluster: invalid mux profile %q (allowed: low, balanced, high, disabled)", profile)
	}
}

// loadInitialRuntimeConfig loads <localDir>/runtime/cluster.yaml when present; otherwise
// uses programmatic bootCfg.Runtime (for in-memory SDK/test setups) or clean defaults.
func loadInitialRuntimeConfig(localDir string, bootCfg *model.ClusterConfig) (model.ClusterRuntimeConfig, error) {
	hasListen := len(bootCfg.Listen) > 0
	if localDir != "" {
		raw, exists, err := model.ReadWorkspaceFile(localDir, defaultClusterRuntimeFile)
		if err != nil {
			return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: read %s: %w", defaultClusterRuntimeFile, err)
		}
		if exists {
			var diskCfg model.ClusterRuntimeConfig
			if err := yaml.Unmarshal(raw, &diskCfg); err != nil {
				return model.ClusterRuntimeConfig{}, fmt.Errorf("ext/cluster: parse %s: %w", defaultClusterRuntimeFile, err)
			}
			return normalizeRuntimeConfig(bootCfg.Tier, hasListen, diskCfg)
		}
	}
	if bootCfg.Runtime != nil {
		return normalizeRuntimeConfig(bootCfg.Tier, hasListen, *bootCfg.Runtime)
	}
	return normalizeRuntimeConfig(bootCfg.Tier, hasListen, model.ClusterRuntimeConfig{})
}

func (f *FederationDriver) persistRuntimeConfig(rt model.ClusterRuntimeConfig) error {
	dir := f.localDir()
	if dir == "" {
		return nil
	}
	data, err := yaml.Marshal(&rt)
	if err != nil {
		return fmt.Errorf("ext/cluster: marshal %s: %w", defaultClusterRuntimeFile, err)
	}
	header := "# Nexxara mutable cluster runtime configuration (hot-reloadable via API/CLI)\n"
	return model.WriteWorkspaceFile(dir, defaultClusterRuntimeFile, append([]byte(header), data...), 0o600)
}

func (f *FederationDriver) runtimeConfig() model.ClusterRuntimeConfig {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return model.CloneClusterRuntimeConfig(f.rtCfg)
}

func (f *FederationDriver) runtimeWarnings() []string {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if len(f.rtWarnings) == 0 {
		return nil
	}
	return append([]string(nil), f.rtWarnings...)
}

func (f *FederationDriver) currentSeeds() []model.ClusterSeedSpec {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if len(f.rtCfg.Seeds) == 0 {
		return nil
	}
	out := make([]model.ClusterSeedSpec, len(f.rtCfg.Seeds))
	for i, s := range f.rtCfg.Seeds {
		out[i] = model.ClusterSeedSpec{
			Name:   s.Name,
			PeerID: s.PeerID,
			Addrs:  append([]string(nil), s.Addrs...),
		}
	}
	return out
}

func (f *FederationDriver) currentTags() []string {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return append([]string(nil), f.rtCfg.Tags...)
}

func (f *FederationDriver) currentStaticExports() []model.ClusterExport {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return cloneExports(f.rtCfg.Exports)
}

func (f *FederationDriver) currentDataEndpoints() []model.ClusterEndpoint {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return append([]model.ClusterEndpoint(nil), f.rtCfg.DataEndpoints...)
}

func (f *FederationDriver) currentReachability() string {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return f.rtCfg.Reachability
}

func (f *FederationDriver) currentVisibility() string {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return f.rtCfg.Visibility
}

func (f *FederationDriver) currentTrustAdminCert() bool {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return f.rtCfg.TrustAdminCert != nil && *f.rtCfg.TrustAdminCert
}

func (f *FederationDriver) currentStepUpTTLMinutes() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return f.rtCfg.StepUpTTLMinutes
}

func (f *FederationDriver) currentStepUpIdleMinutes() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return f.rtCfg.StepUpIdleMinutes
}

func (f *FederationDriver) currentLeaseTTLSeconds() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.LeaseTTLSeconds > 0 {
		return f.rtCfg.LeaseTTLSeconds
	}
	return 30
}

func (f *FederationDriver) currentSyncIntervalSec() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.SyncIntervalSec > 0 {
		return f.rtCfg.SyncIntervalSec
	}
	return 5
}

func (f *FederationDriver) currentSeedLostTTLSec() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.SeedLostTTLSec > 0 {
		return f.rtCfg.SeedLostTTLSec
	}
	return 60
}

func (f *FederationDriver) currentControlLinkPolicy() model.ClusterControlLinkPolicy {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return model.EffectiveControlLinkPolicy(f.rtCfg.ControlLink)
}

func (f *FederationDriver) currentGrantTTLSeconds() int {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.GrantTTLSeconds > 0 {
		return f.rtCfg.GrantTTLSeconds
	}
	return 600
}

func (f *FederationDriver) currentInfra() []string {
	if f == nil || f.cfg == nil || f.cfg.Tier == model.ClusterTierLeaf {
		return nil
	}
	var out []string
	if f.hasSignalCapability() {
		out = append(out, model.ClusterInfraSignal)
	}
	if f.hasRelayCapability() {
		out = append(out, model.ClusterInfraRelay)
	}
	f.rtMu.RLock()
	hopEnabled := f.rtCfg.Hop != nil && f.rtCfg.Hop.Enable
	f.rtMu.RUnlock()
	if hopEnabled {
		out = append(out, model.ClusterInfraHop)
	}
	return out
}

func (f *FederationDriver) currentReverseLinkPolicy() model.ClusterReverseLinkPolicy {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	return model.EffectiveReverseLinkPolicy(f.rtCfg.ReverseLink)
}

func (f *FederationDriver) currentMuxConfig() *model.ClusterMuxConfig {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.Mux == nil {
		return nil
	}
	cp := *f.rtCfg.Mux
	if f.rtCfg.Mux.Enable != nil {
		v := *f.rtCfg.Mux.Enable
		cp.Enable = &v
	}
	return &cp
}

func (f *FederationDriver) currentRelayRuntime() (maxSessions int, maxBytesPerSec int64, muxCfg *model.ClusterMuxConfig) {
	f.rtMu.RLock()
	defer f.rtMu.RUnlock()
	if f.rtCfg.Relay == nil {
		return 0, 0, nil
	}
	maxSessions = f.rtCfg.Relay.MaxSessions
	maxBytesPerSec = f.rtCfg.Relay.MaxBytesPerSec
	if f.rtCfg.Relay.Mux != nil {
		cp := *f.rtCfg.Relay.Mux
		if f.rtCfg.Relay.Mux.Enable != nil {
			v := *f.rtCfg.Relay.Mux.Enable
			cp.Enable = &v
		}
		muxCfg = &cp
	}
	return maxSessions, maxBytesPerSec, muxCfg
}

// ConfigView returns a combined snapshot of immutable boot settings and live mutable runtime settings.
func (f *FederationDriver) ConfigView() model.ClusterConfigView {
	driverName := strings.TrimSpace(f.cfg.Driver)
	if driverName == "" {
		driverName = "federation"
	}
	boot := model.ClusterBootConfigView{
		Driver:       driverName,
		ClusterName:  f.cfg.ClusterName,
		NodeName:     f.cfg.NodeName,
		Tier:         f.cfg.Tier,
		Listen:       append([]model.ListenEndpointConfig(nil), f.cfg.Listen...),
		MPTCP:        f.cfg.MPTCP,
		SignalEnable: f.hasSignalCapability(),
		RelayEnable:  f.hasRelayCapability(),
	}
	rtFile := ""
	if f.localDir() != "" {
		rtFile = defaultClusterRuntimeFile
	}
	return model.ClusterConfigView{
		Boot:        boot,
		Runtime:     f.runtimeConfig(),
		RuntimeFile: rtFile,
		Warnings:    f.runtimeWarnings(),
	}
}

func (f *FederationDriver) validateRuntimeConfigForNode(norm model.ClusterRuntimeConfig) error {
	if norm.Hop != nil && norm.Hop.Enable && f.caCert != nil {
		if f.id == nil || f.id.Claims == nil || !f.id.Claims.HasInfra(model.ClusterInfraHop) {
			return fmt.Errorf("ext/cluster: hop.enable requires node CA certificate with infra %q authorization", model.ClusterInfraHop)
		}
	}
	return nil
}

// UpdateRuntimeConfig validates, atomically persists to <localDir>/runtime/cluster.yaml, and
// hot-applies a complete replacement of the mutable cluster runtime configuration.
func (f *FederationDriver) UpdateRuntimeConfig(next model.ClusterRuntimeConfig) (model.ClusterConfigView, error) {
	norm, err := normalizeRuntimeConfig(f.cfg.Tier, len(f.cfg.Listen) > 0, next)
	if err != nil {
		return model.ClusterConfigView{}, err
	}
	if err := f.validateRuntimeConfigForNode(norm); err != nil {
		return model.ClusterConfigView{}, err
	}
	if err := f.applyAndPersistRuntimeConfig(norm, true); err != nil {
		return model.ClusterConfigView{}, err
	}
	return f.ConfigView(), nil
}

// PatchRuntimeConfig merges a partial JSON object onto the current ClusterRuntimeConfig,
// validates, persists to <localDir>/runtime/cluster.yaml, and hot-applies it live.
func (f *FederationDriver) PatchRuntimeConfig(rawPatch []byte) (model.ClusterConfigView, error) {
	var patchMap map[string]json.RawMessage
	if err := json.Unmarshal(rawPatch, &patchMap); err != nil {
		return model.ClusterConfigView{}, fmt.Errorf("ext/cluster: invalid runtime config patch JSON: %w", err)
	}
	if len(patchMap) == 0 {
		return f.ConfigView(), nil
	}
	cur := f.runtimeConfig()
	curBytes, err := json.Marshal(cur)
	if err != nil {
		return model.ClusterConfigView{}, err
	}
	var mergedMap map[string]json.RawMessage
	if err := json.Unmarshal(curBytes, &mergedMap); err != nil {
		return model.ClusterConfigView{}, err
	}
	if mergedMap == nil {
		mergedMap = make(map[string]json.RawMessage, len(patchMap))
	}
	for k, v := range patchMap {
		if string(v) == "null" {
			delete(mergedMap, k)
		} else {
			mergedMap[k] = v
		}
	}
	mergedBytes, err := json.Marshal(mergedMap)
	if err != nil {
		return model.ClusterConfigView{}, err
	}
	var next model.ClusterRuntimeConfig
	if err := json.Unmarshal(mergedBytes, &next); err != nil {
		return model.ClusterConfigView{}, fmt.Errorf("ext/cluster: decode patched runtime config: %w", err)
	}
	return f.UpdateRuntimeConfig(next)
}

// ReloadRuntimeConfig re-reads <localDir>/runtime/cluster.yaml from disk and hot-applies it.
func (f *FederationDriver) ReloadRuntimeConfig() (model.ClusterConfigView, error) {
	dir := f.localDir()
	if dir == "" {
		return f.ConfigView(), nil
	}
	raw, exists, err := model.ReadWorkspaceFile(dir, defaultClusterRuntimeFile)
	if err != nil {
		return model.ClusterConfigView{}, fmt.Errorf("ext/cluster: read %s: %w", defaultClusterRuntimeFile, err)
	}
	if !exists {
		return f.ConfigView(), nil
	}
	var diskCfg model.ClusterRuntimeConfig
	if err := yaml.Unmarshal(raw, &diskCfg); err != nil {
		return model.ClusterConfigView{}, fmt.Errorf("ext/cluster: parse %s: %w", defaultClusterRuntimeFile, err)
	}
	norm, err := normalizeRuntimeConfig(f.cfg.Tier, len(f.cfg.Listen) > 0, diskCfg)
	if err != nil {
		return model.ClusterConfigView{}, err
	}
	if err := f.validateRuntimeConfigForNode(norm); err != nil {
		return model.ClusterConfigView{}, err
	}
	if err := f.applyAndPersistRuntimeConfig(norm, false); err != nil {
		return model.ClusterConfigView{}, err
	}
	return f.ConfigView(), nil
}

// computeRuntimeWarnings collects non-fatal operator warnings for a normalized runtime config
// (such as controlLink.transport filtering out every configured seed address).
func computeRuntimeWarnings(rt model.ClusterRuntimeConfig) []string {
	cl := model.EffectiveControlLinkPolicy(rt.ControlLink)
	if (cl.Transport != "tcp_only" && cl.Transport != "udp_only") || len(rt.Seeds) == 0 {
		return nil
	}
	totalAddrs := 0
	matchedAddrs := 0
	for _, s := range rt.Seeds {
		for _, raw := range s.EffectiveAddrs() {
			sc := controlAddrScheme(raw)
			if sc == "" {
				continue
			}
			totalAddrs++
			if controlLinkAllowsScheme(cl, sc) {
				matchedAddrs++
			}
		}
	}
	if totalAddrs > 0 && matchedAddrs == 0 {
		return []string{
			fmt.Sprintf("controlLink.transport=%q filters out all %d configured seeds[] address(es); add a matching seed URL or relax controlLink.transport", cl.Transport, totalAddrs),
		}
	}
	return nil
}

func (f *FederationDriver) applyAndPersistRuntimeConfig(norm model.ClusterRuntimeConfig, persist bool) error {
	nextWarnings := computeRuntimeWarnings(norm)
	f.rtMu.Lock()
	prev := model.CloneClusterRuntimeConfig(f.rtCfg)
	prevWarnings := append([]string(nil), f.rtWarnings...)
	f.rtCfg = model.CloneClusterRuntimeConfig(norm)
	f.rtWarnings = nextWarnings
	f.rtMu.Unlock()

	if f.cfg.Tier != model.ClusterTierLeaf && f.ctx != nil {
		if err := f.refreshSelfRecord(); err != nil {
			f.rtMu.Lock()
			f.rtCfg = prev
			f.rtWarnings = prevWarnings
			f.rtMu.Unlock()
			slog.Warn("cluster runtime config rejected by self record refresh", "component", "cluster", "peerId", f.id.PeerID, "err", err)
			return fmt.Errorf("ext/cluster: apply runtime config self record: %w", err)
		}
	}
	if persist {
		if err := f.persistRuntimeConfig(norm); err != nil {
			f.rtMu.Lock()
			f.rtCfg = prev
			f.rtWarnings = prevWarnings
			f.rtMu.Unlock()
			if f.cfg.Tier != model.ClusterTierLeaf && f.ctx != nil {
				_ = f.refreshSelfRecord()
			}
			return err
		}
	}

	if f.relay != nil {
		maxSess, maxBps, _ := f.currentRelayRuntime()
		f.relay.UpdateLimits(maxSess, maxBps)
	}
	if f.dataBus != nil && !prev.TransportPolicy.Equal(norm.TransportPolicy) {
		f.dataBus.evictMuxPoolForPolicyChange(
			model.EffectiveTransportPolicy(prev.TransportPolicy, nil),
			model.EffectiveTransportPolicy(norm.TransportPolicy, nil),
		)
	}
	if f.cfg.Tier == model.ClusterTierSeed {
		if err := f.applySeedPolicy(norm.ACLs); err != nil {
			return err
		}
	}
	if f.ctx != nil {
		prevRL := model.EffectiveReverseLinkPolicy(prev.ReverseLink)
		nextRL := model.EffectiveReverseLinkPolicy(norm.ReverseLink)
		prevCL := model.EffectiveControlLinkPolicy(prev.ControlLink)
		nextCL := model.EffectiveControlLinkPolicy(norm.ControlLink)
		if f.pool != nil && prevCL.Transport != nextCL.Transport {
			switch nextCL.Transport {
			case "tcp_only":
				f.pool.evictDisallowedScheme("tcp")
			case "udp_only":
				f.pool.evictDisallowedScheme("udp")
			}
		}
		restartPrimary := prevRL.PreferTransport != nextRL.PreferTransport ||
			prevCL.Transport != nextCL.Transport ||
			(prevCL.DiscoverAddrs != nextCL.DiscoverAddrs && nextCL.DiscoverAddrs != "all")
		restartStandby := restartPrimary || prevRL.Mode != nextRL.Mode || prevCL.DiscoverAddrs != nextCL.DiscoverAddrs
		f.reconcileReverseRPCLoops(restartPrimary, restartStandby)
	}
	if f.ctx != nil {
		if f.cfg.Tier == model.ClusterTierLeaf {
			f.syncLeafTempExportsAsync()
		} else {
			go func() {
				sCtx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
				defer cancel()
				f.syncWithSeedsOnce(sCtx, true)
			}()
		}
	}
	slog.Info("cluster runtime config applied",
		"component", "cluster",
		"cluster", f.cfg.ClusterName,
		"peerId", f.id.PeerID,
		"seeds", len(norm.Seeds),
		"tags", len(norm.Tags),
		"exports", len(norm.Exports),
		"acls", len(norm.ACLs),
		"visibility", norm.Visibility,
		"persisted", persist && f.localDir() != "",
	)
	return nil
}
