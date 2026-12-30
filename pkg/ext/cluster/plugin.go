package cluster

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

var (
	activeMu sync.RWMutex
	drivers  = map[kernel.HostContext]Driver{}
	// primaryDriver serves process-wide nxtransport TargetResolver calls for logical targets.
	primaryDriver Driver
	unregDialHook func()
	unregKickHook func()
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "cluster",
		Layer:        "ext",
		Version:      model.Version,
		Description:  "3-tier (seed/member/leaf) cluster control plane with CRDT sync, scoped views, short-lived capability grants, and Pairwise ACLs",
		Capabilities: []string{"cluster-federation", "cluster-pki", "logical-routing", "leaf-governance", "step-up-auth"},
	})
	reg.RegisterLifecycleHook(kernel.HostLifecycleHook{
		Name:     "cluster",
		OnStart:  startClusterHook,
		OnReload: reloadClusterHook,
		OnStop:   stopClusterHook,
	})
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "cluster",
		Prefix:      "/cluster",
		Exact:       false,
		RequireAuth: true,
		Handler:     handleClusterAPI,
	})
	reg.RegisterGraphContributor("cluster", contributeClusterGraph)
	reg.RegisterMetricsProvider("cluster", renderClusterMetrics)
	reg.RegisterPeerIDProvider("cluster", func(h kernel.HostContext) string {
		if drv := ActiveDriver(h); drv != nil {
			return drv.LocalPeerID()
		}
		return ""
	})
	nxtransport.DefaultRegistry().SetTargetResolver(resolveClusterTarget)
}

func startClusterHook(ctx context.Context, h kernel.HostContext) error {
	if h == nil || h.ManagerConfig() == nil || h.ManagerConfig().Cluster == nil || !h.ManagerConfig().Cluster.Enable {
		return nil
	}
	drv, err := NewDriver(h.ManagerConfig().Cluster, h)
	if err != nil {
		return err
	}
	if err := drv.Start(ctx); err != nil {
		return err
	}
	activeMu.Lock()
	drivers[h] = drv
	primaryDriver = drv
	if fd, ok := drv.(*FederationDriver); ok && fd.DataBus() != nil {
		_ = nxtransport.DefaultRegistry().Replace(nxtransport.DefaultKey, fd.DataBus())
		_ = nxtransport.DefaultRegistry().Replace("cluster", fd.DataBus())
	}
	if unregDialHook == nil {
		unregDialHook = kernel.DefaultRegistry().RegisterDialPolicyHook("cluster", func(fromPeerID, toPeerID string) error {
			activeMu.RLock()
			cur := primaryDriver
			activeMu.RUnlock()
			if cur == nil {
				return nil
			}
			return cur.CheckPairwiseDial(fromPeerID, toPeerID)
		})
	}
	if unregKickHook == nil {
		unregKickHook = kernel.DefaultRegistry().RegisterPeerKickHook("cluster", func(peerID, reason string) bool {
			activeMu.RLock()
			list := make([]Driver, 0, len(drivers))
			for _, d := range drivers {
				list = append(list, d)
			}
			if len(list) == 0 && primaryDriver != nil {
				list = append(list, primaryDriver)
			}
			activeMu.RUnlock()
			kicked := false
			for _, d := range list {
				if d.DisconnectPeerLocal(peerID, reason) {
					kicked = true
				}
			}
			return kicked
		})
	}
	activeMu.Unlock()
	return nil
}

func reloadClusterHook(h kernel.HostContext) error {
	drv := ActiveDriver(h)
	if drv == nil {
		return nil
	}
	_, err := drv.ReloadRuntimeConfig()
	return err
}

func stopClusterHook(h kernel.HostContext) error {
	activeMu.Lock()
	drv, ok := drivers[h]
	if ok {
		delete(drivers, h)
	}
	if primaryDriver == drv {
		primaryDriver = nil
		for _, other := range drivers {
			primaryDriver = other
			break
		}
		if primaryDriver == nil {
			nxtransport.DefaultRegistry().Unregister(nxtransport.DefaultKey)
			nxtransport.DefaultRegistry().Unregister("cluster")
		} else if fd, ok := primaryDriver.(*FederationDriver); ok && fd.DataBus() != nil {
			_ = nxtransport.DefaultRegistry().Replace(nxtransport.DefaultKey, fd.DataBus())
			_ = nxtransport.DefaultRegistry().Replace("cluster", fd.DataBus())
		}
	}
	if primaryDriver == nil && unregDialHook != nil {
		unregDialHook()
		unregDialHook = nil
	}
	if primaryDriver == nil && unregKickHook != nil {
		unregKickHook()
		unregKickHook = nil
	}
	activeMu.Unlock()
	if drv != nil {
		return drv.Close()
	}
	return nil
}

// ActiveDriver returns the cluster Driver bound to host h, or nil when cluster is disabled.
func ActiveDriver(h kernel.HostContext) Driver {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return drivers[h]
}

// SetPrimaryDriver sets the driver used by nxtransport's logical TargetResolver (for tests/standalone).
func SetPrimaryDriver(d Driver) {
	activeMu.Lock()
	primaryDriver = d
	activeMu.Unlock()
}

// resolveClusterTarget rewrites logical Xray nexxaraSettings.target ("egress:hk", "service:nas",
// "hop:sg", "signal:*", "relay:*", "tag:hk", "peer:<id>", or multi-hop "chain:hop:sg->egress:us")
// into concrete peer/endpoint options using the live CRDT directory or leaf scoped route view.
func resolveClusterTarget(_ context.Context, opts nxtransport.DialOptions) (nxtransport.DialOptions, error) {
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return opts, nil
	}
	lower := strings.ToLower(target)

	// Declarative multi-hop chain: resolve each logical hop independently and enforce infra=hop on middle hops.
	if strings.HasPrefix(lower, "chain:") {
		body := strings.TrimSpace(target[6:])
		normalized := strings.ReplaceAll(body, "->", ",")
		parts := strings.Split(normalized, ",")
		needsCluster := false
		for _, p := range parts {
			if isLogicalTargetPrefix(strings.TrimSpace(p)) {
				needsCluster = true
				break
			}
		}
		if !needsCluster {
			return opts, nil
		}
		activeMu.RLock()
		drv := primaryDriver
		activeMu.RUnlock()
		if drv == nil {
			return opts, fmt.Errorf("cluster: logical chain target %q requires an active cluster driver", target)
		}
		selector := ""
		if opts.Metadata != nil {
			selector = opts.Metadata["selector"]
		}
		var cleanParts []string
		for _, p := range parts {
			if h := strings.TrimSpace(p); h != "" {
				cleanParts = append(cleanParts, h)
			}
		}
		resolvedHops := make([]string, 0, len(cleanParts))
		for idx, hop := range cleanParts {
			isIntermediate := idx < len(cleanParts)-1
			hopTarget, hopSelector := splitTargetAndSelector(hop, selector)
			if isLogicalTargetPrefix(hopTarget) {
				rec, err := drv.ResolveTarget(hopTarget, hopSelector)
				if err != nil {
					return opts, fmt.Errorf("cluster: resolve chain hop %q: %w", hop, err)
				}
				if isIntermediate && !hasStrFold(rec.Infra, model.ClusterInfraHop) {
					return opts, fmt.Errorf("%w: peer %s (%s)", ErrHopCapabilityMissing, rec.PeerID, rec.NodeName)
				}
				resolvedHops = append(resolvedHops, rec.PeerID)
			} else {
				resolvedHops = append(resolvedHops, hopTarget)
			}
		}
		if len(resolvedHops) == 0 {
			return opts, fmt.Errorf("cluster: empty chain target %q", target)
		}
		resolved := opts
		if opts.Metadata != nil {
			resolved.Metadata = maps.Clone(opts.Metadata)
		}
		resolved.Target = "chain:" + strings.Join(resolvedHops, ",")
		if err := attachLeafGrantMetadata(drv, &resolved); err != nil {
			return opts, err
		}
		return resolved, nil
	}

	targetBase, effectiveSelector := splitTargetAndSelector(target, "")
	if !isLogicalTargetPrefix(targetBase) {
		return opts, nil
	}

	activeMu.RLock()
	drv := primaryDriver
	activeMu.RUnlock()
	if drv == nil {
		return opts, fmt.Errorf("cluster: logical target %q requires an active cluster driver", target)
	}

	selector := effectiveSelector
	if selector == "" && opts.Metadata != nil {
		selector = opts.Metadata["selector"]
	}
	rec, err := drv.ResolveTarget(targetBase, selector)
	if err != nil {
		slog.Warn("cluster target resolution failed", "component", "cluster", "target", targetBase, "selector", selector, "err", err)
		return opts, err
	}
	slog.Debug("cluster target resolved", "component", "cluster", "target", targetBase, "selector", selector, "peerId", rec.PeerID, "nodeName", rec.NodeName)

	resolved := opts
	resolved.Target = rec.PeerID
	if opts.Metadata != nil {
		resolved.Metadata = maps.Clone(opts.Metadata)
	} else {
		resolved.Metadata = map[string]string{}
	}
	resolved.Metadata["originalTarget"] = target
	resolved.Metadata["resolvedPeerId"] = rec.PeerID
	resolved.Metadata["resolvedNodeName"] = rec.NodeName
	resolved.Metadata["resolvedTier"] = string(rec.Tier)
	resolved.Metadata["resolvedReachability"] = rec.Reachability

	// Propagate matched export metadata (single-peer multi-outlet support for both egress and service,
	// including wildcard and prefix glob patterns such as egress:*, service:*, egress:hk*, service:nas*).
	if exp := matchExportForTarget(rec, targetBase); exp != nil {
		resolved.Metadata["resolvedExportKind"] = string(exp.Kind)
		if exp.Kind == model.ClusterExportService {
			resolved.Metadata["resolvedService"] = exp.Name
			if exp.Address != "" {
				resolved.Metadata["resolvedServiceAddr"] = exp.Address
			}
			if exp.Port > 0 {
				resolved.Metadata["resolvedServicePort"] = fmt.Sprintf("%d", exp.Port)
			}
		} else {
			resolved.Metadata["resolvedExport"] = exp.Name
		}
		if epKey := concreteEndpointFromExport(exp); epKey != "" {
			resolved.Metadata["targetEndpoint"] = epKey
		}
	}

	if err := attachLeafGrantMetadata(drv, &resolved); err != nil {
		return opts, err
	}

	// Adapt data-plane transport mode for legacy nxrpc-only targets when mode is auto.
	// Cluster-backed targets stay in ModeAuto so Signal/DataBus can negotiate direct -> p2p -> relay.
	if resolved.Mode == nxtransport.ModeAuto {
		if rec.Reachability == "outbound_only" {
			if !hasEndpointTransport(rec.DataEndpoints, "cluster") && hasEndpointTransport(rec.DataEndpoints, "nxrpc_reverse") {
				resolved.Mode = nxtransport.ModeNxRPCReverse
			}
		} else if ep := findEndpointTransport(rec.DataEndpoints, "nxrpc"); ep != nil && !hasEndpointTransport(rec.DataEndpoints, "cluster") {
			resolved.Mode = nxtransport.ModeNxRPC
			if ep.Addr != "" {
				resolved.Target = ep.Addr
			}
		}
	}
	return resolved, nil
}

func attachLeafGrantMetadata(drv Driver, resolved *nxtransport.DialOptions) error {
	if drv == nil || drv.Tier() != model.ClusterTierLeaf {
		return nil
	}
	grant := drv.ActiveGrant()
	if grant == nil {
		return fmt.Errorf("%w: leaf peer has no active seed-signed grant", ErrGrantInvalid)
	}
	tok, err := EncodeGrant(grant)
	if err != nil {
		return err
	}
	if resolved.Metadata == nil {
		resolved.Metadata = map[string]string{}
	} else {
		resolved.Metadata = maps.Clone(resolved.Metadata)
	}
	resolved.Metadata["clusterGrant"] = tok
	if grant.Quota != "" {
		resolved.Metadata["clusterQuota"] = grant.Quota
	}
	return nil
}

// splitTargetAndSelector extracts optional inline selector syntax from a logical target, e.g.:
//
//	"egress:*?selector=weighted&rtt_weight=0.8&prefer_tag=hk" -> ("egress:*", "weighted?rtt_weight=0.8&prefer_tag=hk")
func splitTargetAndSelector(raw, fallbackSelector string) (string, string) {
	base, query, hasQ := strings.Cut(strings.TrimSpace(raw), "?")
	base = strings.TrimSpace(base)
	if !hasQ || strings.TrimSpace(query) == "" {
		return base, fallbackSelector
	}
	parts := strings.Split(query, "&")
	selName := ""
	extra := make([]string, 0, len(parts))
	for _, kv := range parts {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "selector") {
			selName = strings.TrimSpace(v)
		} else if strings.TrimSpace(kv) != "" {
			extra = append(extra, strings.TrimSpace(kv))
		}
	}
	if selName == "" {
		selName = fallbackSelector
	}
	if selName == "" {
		selName = "lowest_rtt"
	}
	if len(extra) > 0 {
		if strings.Contains(selName, "?") {
			return base, selName + "&" + strings.Join(extra, "&")
		}
		return base, selName + "?" + strings.Join(extra, "&")
	}
	return base, selName
}

func isLogicalTargetPrefix(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(lower, "egress:") ||
		strings.HasPrefix(lower, "service:") ||
		strings.HasPrefix(lower, "hop:") ||
		strings.HasPrefix(lower, "signal:") ||
		strings.HasPrefix(lower, "relay:") ||
		strings.HasPrefix(lower, "tag:") ||
		strings.HasPrefix(lower, "peer:")
}

func hasEndpointTransport(eps []model.ClusterEndpoint, tr string) bool {
	return findEndpointTransport(eps, tr) != nil
}

func findEndpointTransport(eps []model.ClusterEndpoint, tr string) *model.ClusterEndpoint {
	for i := range eps {
		if strings.EqualFold(eps[i].Transport, tr) {
			return &eps[i]
		}
	}
	return nil
}
