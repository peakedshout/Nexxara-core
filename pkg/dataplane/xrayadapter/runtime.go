package xrayadapter

import (
	"fmt"
	"sync"

	"github.com/xtls/xray-core/core"
	featstats "github.com/xtls/xray-core/features/stats"
)

// TrafficSnapshot reports cumulative inbound and outbound bytes observed by Xray-core stats.
type TrafficSnapshot struct {
	InboundUplink    uint64
	InboundDownlink  uint64
	OutboundUplink   uint64
	OutboundDownlink uint64
}

// xrayCoreNewMu serializes core.New calls to avoid upstream Xray-core global
// initialization data races when multiple instances start concurrently under -race.
var xrayCoreNewMu sync.Mutex

// Runtime manages the lifecycle of a single embedded Xray-core instance.
type Runtime struct {
	mu           sync.Mutex
	instanceID   string
	inboundTags  []string
	outboundTags []string
	spec         InstanceSpec
	instance     *core.Instance
	running      bool
}

// NewRuntime compiles spec and constructs a stopped Runtime.
func NewRuntime(spec InstanceSpec) (*Runtime, error) {
	if err := EnsureTransportRegistered(); err != nil {
		return nil, err
	}
	coreCfg, err := BuildCoreConfig(spec)
	if err != nil {
		return nil, err
	}
	inst, err := newAssembledInstance(spec.InstanceID, coreCfg)
	if err != nil {
		return nil, fmt.Errorf("xrayadapter: create instance %q: %w", spec.InstanceID, err)
	}
	inTags := make([]string, 0, len(spec.Inbounds))
	for _, in := range spec.Inbounds {
		if in.Tag != "" {
			inTags = append(inTags, in.Tag)
		}
	}
	outTags := make([]string, 0, len(spec.Outbounds))
	for _, out := range spec.Outbounds {
		if out.Tag != "" {
			outTags = append(outTags, out.Tag)
		}
	}
	return &Runtime{
		instanceID:   spec.InstanceID,
		inboundTags:  inTags,
		outboundTags: outTags,
		spec:         spec,
		instance:     inst,
	}, nil
}

// NewRuntimeFromNative compiles a full native Xray configuration map (supporting
// streamSettings.network="nexxara") and constructs a stopped Runtime.
func NewRuntimeFromNative(instanceID string, nativeMap map[string]any, keyMap map[string]string) (*Runtime, error) {
	return NewRuntimeFromNativeWithBaseDir(instanceID, "", nativeMap, keyMap)
}

// NewRuntimeFromNativeWithBaseDir compiles a full native Xray configuration map,
// resolving relative TLS certificate/key paths inside baseDir (workspace root) in memory,
// and constructs a stopped Runtime.
func NewRuntimeFromNativeWithBaseDir(instanceID, baseDir string, nativeMap map[string]any, keyMap map[string]string) (*Runtime, error) {
	// Hold xrayGeoMu across both Build and core.New when workspace geodata/ may be loaded,
	// eliminating TOCTOU between rule pre-check and Xray's matcher construction.
	var (
		coreCfg *core.Config
		inTags  []string
		outTags []string
		inst    *core.Instance
	)
	buildAndAssemble := func() error {
		var err error
		coreCfg, inTags, outTags, err = buildCoreConfigFromNativeWithBaseDir(instanceID, baseDir, nativeMap, keyMap, false)
		if err != nil {
			return err
		}
		inst, err = newAssembledInstance(instanceID, coreCfg)
		if err != nil {
			return fmt.Errorf("xrayadapter: create native instance %q: %w", instanceID, err)
		}
		return nil
	}
	if err := withWorkspaceGeoAssetEnv(baseDir, baseDir != "", buildAndAssemble); err != nil {
		return nil, err
	}
	return &Runtime{
		instanceID:   instanceID,
		inboundTags:  inTags,
		outboundTags: outTags,
		instance:     inst,
	}, nil
}

// Start boots the underlying Xray-core instance.
func (r *Runtime) Start() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return nil
	}
	if r.instance == nil {
		return fmt.Errorf("xrayadapter: instance %q is closed", r.instanceID)
	}
	if err := r.instance.Start(); err != nil {
		return fmt.Errorf("xrayadapter: start instance %q: %w", r.instanceID, err)
	}
	r.running = true
	return nil
}

// Close shuts down the underlying Xray-core instance cleanly.
func (r *Runtime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.instance == nil {
		return nil
	}
	err := r.instance.Close()
	r.instance = nil
	r.running = false
	return err
}

// Reload builds a new Xray instance from newSpec, stops the previous instance,
// and starts the new one. If compilation fails, the old instance stays intact.
func (r *Runtime) Reload(newSpec InstanceSpec) error {
	coreCfg, err := BuildCoreConfig(newSpec)
	if err != nil {
		return err
	}
	nextInst, err := newAssembledInstance(newSpec.InstanceID, coreCfg)
	if err != nil {
		return fmt.Errorf("xrayadapter: reload create instance %q: %w", newSpec.InstanceID, err)
	}
	inTags := make([]string, 0, len(newSpec.Inbounds))
	for _, in := range newSpec.Inbounds {
		if in.Tag != "" {
			inTags = append(inTags, in.Tag)
		}
	}
	outTags := make([]string, 0, len(newSpec.Outbounds))
	for _, out := range newSpec.Outbounds {
		if out.Tag != "" {
			outTags = append(outTags, out.Tag)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	wasRunning := r.running
	if r.instance != nil {
		_ = r.instance.Close()
		r.instance = nil
		r.running = false
	}
	if wasRunning {
		if err := nextInst.Start(); err != nil {
			_ = nextInst.Close()
			return fmt.Errorf("xrayadapter: reload start instance %q: %w", newSpec.InstanceID, err)
		}
		r.running = true
	}
	r.instanceID = newSpec.InstanceID
	r.inboundTags = inTags
	r.outboundTags = outTags
	r.spec = newSpec
	r.instance = nextInst
	return nil
}

// IsRunning reports whether the Xray instance is currently active.
func (r *Runtime) IsRunning() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// InstanceID returns the identifier of the managed instance.
func (r *Runtime) InstanceID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.instanceID
}

// TrafficSnapshot reads cumulative inbound/outbound byte counters from Xray-core's in-process stats manager.
func (r *Runtime) TrafficSnapshot() TrafficSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	inst := r.instance
	if inst == nil {
		return TrafficSnapshot{}
	}
	raw := inst.GetFeature(featstats.ManagerType())
	if raw == nil {
		return TrafficSnapshot{}
	}
	mgr, ok := raw.(featstats.Manager)
	if !ok || mgr == nil {
		return TrafficSnapshot{}
	}
	var snap TrafficSnapshot
	for _, tag := range r.inboundTags {
		if c := mgr.GetCounter(fmt.Sprintf("inbound>>>%s>>>traffic>>>uplink", tag)); c != nil {
			if v := c.Value(); v > 0 {
				snap.InboundUplink += uint64(v)
			}
		}
		if c := mgr.GetCounter(fmt.Sprintf("inbound>>>%s>>>traffic>>>downlink", tag)); c != nil {
			if v := c.Value(); v > 0 {
				snap.InboundDownlink += uint64(v)
			}
		}
	}
	for _, tag := range r.outboundTags {
		if c := mgr.GetCounter(fmt.Sprintf("outbound>>>%s>>>traffic>>>uplink", tag)); c != nil {
			if v := c.Value(); v > 0 {
				snap.OutboundUplink += uint64(v)
			}
		}
		if c := mgr.GetCounter(fmt.Sprintf("outbound>>>%s>>>traffic>>>downlink", tag)); c != nil {
			if v := c.Value(); v > 0 {
				snap.OutboundDownlink += uint64(v)
			}
		}
	}
	return snap
}
