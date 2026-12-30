package xrayadapter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	jsonreader "github.com/xtls/xray-core/infra/conf/json"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func init() {
	model.RegisterServiceValidator(model.EngineXray, func(instanceID, baseDir string, native map[string]any, keyMap map[string]string) error {
		return ValidateNativeConfigWithBaseDir(instanceID, baseDir, native, keyMap)
	})
}

// ValidateNativeConfig validates a native Xray configuration map (with optional
// streamSettings.network="nexxara" extensions) by compiling it into *core.Config
// without opening any sockets.
func ValidateNativeConfig(instanceID string, nativeMap map[string]any, keyMap map[string]string) error {
	return ValidateNativeConfigWithBaseDir(instanceID, "", nativeMap, keyMap)
}

// ValidateNativeConfigWithBaseDir validates a native Xray configuration map,
// resolving relative TLS certificate/key paths against baseDir (workspace root) in memory.
func ValidateNativeConfigWithBaseDir(instanceID, baseDir string, nativeMap map[string]any, keyMap map[string]string) error {
	_, _, _, err := BuildCoreConfigFromNativeWithBaseDir(instanceID, baseDir, nativeMap, keyMap)
	return err
}

// BuildCoreConfigFromNative compiles a full native Xray configuration map
// (JSON/YAML/TOML-decoded) into *core.Config using Xray's official infra/conf
// builder, while non-invasively bridging streamSettings.network="nexxara" +
// nexxaraSettings to Nexxara's registered transport plugin.
func BuildCoreConfigFromNative(instanceID string, nativeMap map[string]any, keyMap map[string]string) (*core.Config, []string, []string, error) {
	return BuildCoreConfigFromNativeWithBaseDir(instanceID, "", nativeMap, keyMap)
}

// BuildCoreConfigFromNativeWithBaseDir compiles a full native Xray configuration map
// into *core.Config, resolving relative TLS certificateFile/keyFile paths against baseDir
// inside the workspace os.Root sandbox without mutating the caller's map or on-disk YAML.
func BuildCoreConfigFromNativeWithBaseDir(instanceID, baseDir string, nativeMap map[string]any, keyMap map[string]string) (*core.Config, []string, []string, error) {
	return buildCoreConfigFromNativeWithBaseDir(instanceID, baseDir, nativeMap, keyMap, true)
}

func buildCoreConfigFromNativeWithBaseDir(instanceID, baseDir string, nativeMap map[string]any, keyMap map[string]string, manageGeoEnv bool) (*core.Config, []string, []string, error) {
	if len(nativeMap) == 0 {
		return nil, nil, nil, fmt.Errorf("xrayadapter: native xray config is empty")
	}
	if err := EnsureTransportRegistered(); err != nil {
		return nil, nil, nil, err
	}

	// 1. Normalize via JSON round-trip so YAML/TOML maps become standard map[string]any / []any.
	rawBytes, err := json.Marshal(nativeMap)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: normalize native xray config: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: decode normalized native xray config: %w", err)
	}

	// 1b. Resolve relative TLS certificateFile/keyFile paths against baseDir in memory.
	if err := resolveWorkspaceCertPaths(doc, baseDir); err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: resolve tls cert paths: %w", err)
	}

	// 2. Preprocess streamSettings.network=="nexxara" on inbounds and outbounds.
	inboundPatches, err := extractNexxaraStreamPatches(doc, "inbounds", true, keyMap)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: native inbounds: %w", err)
	}
	outboundPatches, err := extractNexxaraStreamPatches(doc, "outbounds", false, keyMap)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: native outbounds: %w", err)
	}
	if len(inboundPatches) > 0 {
		ensureNexxaraFreedomDefaultFinalRules(doc)
	}
	// Never allow native Xray configs to mutate process-wide os.Setenv during build/validation (case-insensitive).
	if hasFoldKeyNonNil(doc, "env") {
		return nil, nil, nil, fmt.Errorf("xrayadapter: native xray \"env\" block is disallowed for process isolation")
	}
	// Validate any geoip:/geosite:/ext: references strictly inside <baseDir>/geodata/ and
	// reject Xray's built-in external geodata downloader.
	hasGeoRefs, err := validateWorkspaceGeoRefs(doc, baseDir)
	if err != nil {
		return nil, nil, nil, err
	}

	// 3. Compile through official Xray-core infra/conf.Config.Build().
	patchedJSON, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: marshal preprocessed xray config: %w", err)
	}
	var xrayConf conf.Config
	dec := json.NewDecoder(&jsonreader.Reader{Reader: bytes.NewReader(patchedJSON)})
	if err := dec.Decode(&xrayConf); err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: parse native xray config: %w", err)
	}
	var coreCfg *core.Config
	buildFn := func() error {
		var berr error
		coreCfg, berr = xrayConf.Build()
		return berr
	}
	if manageGeoEnv {
		err = withWorkspaceGeoAssetEnv(baseDir, hasGeoRefs, buildFn)
	} else {
		err = buildFn()
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("xrayadapter: build native xray config: %w", err)
	}

	// 4. Patch nexxara StreamConfig back into the compiled protobuf handlers.
	for idx, spec := range inboundPatches {
		if idx < 0 || idx >= len(coreCfg.Inbound) {
			return nil, nil, nil, fmt.Errorf("xrayadapter: inbound patch index %d out of range (%d)", idx, len(coreCfg.Inbound))
		}
		if err := patchInboundNexxaraStream(instanceID, coreCfg.Inbound[idx], spec); err != nil {
			return nil, nil, nil, fmt.Errorf("xrayadapter: patch inbound[%d] %q: %w", idx, coreCfg.Inbound[idx].Tag, err)
		}
	}
	for idx, spec := range outboundPatches {
		if idx < 0 || idx >= len(coreCfg.Outbound) {
			return nil, nil, nil, fmt.Errorf("xrayadapter: outbound patch index %d out of range (%d)", idx, len(coreCfg.Outbound))
		}
		if err := patchOutboundNexxaraStream(instanceID, coreCfg.Outbound[idx], spec); err != nil {
			return nil, nil, nil, fmt.Errorf("xrayadapter: patch outbound[%d] %q: %w", idx, coreCfg.Outbound[idx].Tag, err)
		}
	}

	// 5. Ensure in-process stats + policy apps exist so Nexxara traffic counters always work.
	ensureStatsAndPolicyApps(coreCfg)

	inboundTags := make([]string, 0, len(coreCfg.Inbound))
	for _, in := range coreCfg.Inbound {
		if in != nil && in.Tag != "" {
			inboundTags = append(inboundTags, in.Tag)
		}
	}
	outboundTags := make([]string, 0, len(coreCfg.Outbound))
	for _, out := range coreCfg.Outbound {
		if out != nil && out.Tag != "" {
			outboundTags = append(outboundTags, out.Tag)
		}
	}
	return coreCfg, inboundTags, outboundTags, nil
}

func ensureNexxaraFreedomDefaultFinalRules(doc map[string]any) {
	items, ok := doc["outbounds"].([]any)
	if !ok {
		return
	}
	for _, rawItem := range items {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		proto, _ := item["protocol"].(string)
		if !strings.EqualFold(proto, "freedom") {
			continue
		}
		settings, ok := item["settings"].(map[string]any)
		if !ok || settings == nil {
			settings = map[string]any{}
			item["settings"] = settings
		}
		if _, hasRules := settings["finalRules"]; hasRules {
			continue
		}
		if _, hasBlocked := settings["ipsBlocked"]; hasBlocked {
			continue
		}
		settings["finalRules"] = []any{
			map[string]any{
				"action":  "allow",
				"network": "tcp,udp",
			},
		}
	}
}

func extractNexxaraStreamPatches(doc map[string]any, section string, isInbound bool, keyMap map[string]string) (map[int]*NexxaraTransportSpec, error) {
	rawList, ok := doc[section]
	if !ok || rawList == nil {
		return nil, nil
	}
	items, ok := rawList.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list", section)
	}
	patches := make(map[int]*NexxaraTransportSpec)
	for i, rawItem := range items {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		ssRaw, hasSS := item["streamSettings"]
		if !hasSS || ssRaw == nil {
			continue
		}
		ss, ok := ssRaw.(map[string]any)
		if !ok {
			continue
		}
		netName, _ := ss["network"].(string)
		if !strings.EqualFold(strings.TrimSpace(netName), ProtocolName) {
			continue
		}

		spec := &NexxaraTransportSpec{}
		rawNex := ss["nexxaraSettings"]
		if rawNex == nil {
			rawNex = ss["nexxara"]
		}
		if rawNex != nil {
			nexMap, ok := rawNex.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%d].streamSettings.nexxaraSettings must be an object", section, i)
			}
			spec.Backend = stringField(nexMap, "backend")
			spec.EndpointKey = stringField(nexMap, "endpoint")
			spec.Target = stringField(nexMap, "target")
			spec.Mode = nxtransport.Mode(stringField(nexMap, "mode"))
			spec.Selector = stringField(nexMap, "selector")
			if sc, ok := nexMap["shortcut"].(bool); ok {
				spec.Shortcut = &sc
			}
			if rawTP, hasTP := nexMap["transportPolicy"]; hasTP && rawTP != nil {
				tpMap, ok := rawTP.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%s[%d].streamSettings.nexxaraSettings.transportPolicy must be an object", section, i)
				}
				tp := &model.ClusterTransportPolicy{
					Direct: model.ClusterTransportRule(stringField(tpMap, "direct")),
					P2P:    model.ClusterTransportRule(stringField(tpMap, "p2p")),
					Relay:  model.ClusterTransportRule(stringField(tpMap, "relay")),
				}
				normTP, tpErr := tp.Normalize()
				if tpErr != nil {
					return nil, fmt.Errorf("%s[%d].streamSettings.nexxaraSettings: %w", section, i, tpErr)
				}
				spec.TransportPolicy = normTP
			}
		}
		if keyMap != nil {
			if spec.Backend != "" {
				if mapped, ok := keyMap[spec.Backend]; ok {
					spec.Backend = mapped
				}
			} else if spec.EndpointKey != "" {
				if mapped, ok := keyMap[spec.EndpointKey]; ok {
					spec.Backend = mapped
					spec.EndpointKey = ""
				}
			}
		}

		// Replace with placeholder "tcp" so Xray's TransportProtocol.Build() succeeds.
		ss["network"] = "tcp"
		delete(ss, "nexxaraSettings")
		delete(ss, "nexxara")

		// Xray InboundDetourConfig requires a port when listening on IP/AnyIP,
		// even though nexxaraListen ignores OS addr/port.
		if isInbound {
			if _, hasListen := item["listen"]; !hasListen {
				item["listen"] = "127.0.0.1"
			}
			if portVal, hasPort := item["port"]; !hasPort || portVal == nil || isZeroPort(portVal) {
				item["port"] = 1
			}
		}

		patches[i] = spec
	}
	return patches, nil
}

func isZeroPort(v any) bool {
	switch p := v.(type) {
	case float64:
		return p == 0
	case int:
		return p == 0
	case string:
		return strings.TrimSpace(p) == "" || strings.TrimSpace(p) == "0"
	default:
		return false
	}
}

func patchInboundNexxaraStream(instanceID string, inCfg *core.InboundHandlerConfig, spec *NexxaraTransportSpec) error {
	if inCfg == nil {
		return fmt.Errorf("inbound handler config is nil")
	}
	var rc *proxyman.ReceiverConfig
	if inCfg.ReceiverSettings != nil {
		inst, err := inCfg.ReceiverSettings.GetInstance()
		if err != nil {
			return fmt.Errorf("decode receiver settings: %w", err)
		}
		var ok bool
		rc, ok = inst.(*proxyman.ReceiverConfig)
		if !ok {
			return fmt.Errorf("unexpected receiver settings type %T", inst)
		}
	} else {
		rc = &proxyman.ReceiverConfig{}
	}
	nexStream, err := buildNexxaraStreamConfig(instanceID, spec)
	if err != nil {
		return err
	}
	if err := mergeExistingStreamExtras(nexStream, rc.StreamSettings); err != nil {
		return err
	}
	rc.StreamSettings = nexStream
	inCfg.ReceiverSettings = serial.ToTypedMessage(rc)
	return nil
}

func patchOutboundNexxaraStream(instanceID string, outCfg *core.OutboundHandlerConfig, spec *NexxaraTransportSpec) error {
	if outCfg == nil {
		return fmt.Errorf("outbound handler config is nil")
	}
	var sc *proxyman.SenderConfig
	if outCfg.SenderSettings != nil {
		inst, err := outCfg.SenderSettings.GetInstance()
		if err != nil {
			return fmt.Errorf("decode sender settings: %w", err)
		}
		var ok bool
		sc, ok = inst.(*proxyman.SenderConfig)
		if !ok {
			return fmt.Errorf("unexpected sender settings type %T", inst)
		}
	} else {
		sc = &proxyman.SenderConfig{}
	}
	nexStream, err := buildNexxaraStreamConfig(instanceID, spec)
	if err != nil {
		return err
	}
	if err := mergeExistingStreamExtras(nexStream, sc.StreamSettings); err != nil {
		return err
	}
	sc.StreamSettings = nexStream
	outCfg.SenderSettings = serial.ToTypedMessage(sc)
	return nil
}

func mergeExistingStreamExtras(dst, prev *internet.StreamConfig) error {
	if dst == nil || prev == nil {
		return nil
	}
	if prev.SecurityType != "" {
		return fmt.Errorf("xrayadapter: streamSettings.network \"nexxara\" does not support inner security %q (transport-layer encryption is already provided by cluster mTLS/QUIC or nxrpc AEAD)", prev.SecurityType)
	}
	if prev.SocketSettings != nil {
		dst.SocketSettings = prev.SocketSettings
	}
	if prev.Address != nil {
		dst.Address = prev.Address
	}
	if prev.Port != 0 {
		dst.Port = prev.Port
	}
	return nil
}

func ensureStatsAndPolicyApps(coreCfg *core.Config) {
	statsType := serial.GetMessageType(&appstats.Config{})
	policyType := serial.GetMessageType(&policy.Config{})

	var hasStats, hasPolicy bool
	for _, app := range coreCfg.App {
		if app == nil {
			continue
		}
		switch app.Type {
		case statsType:
			hasStats = true
		case policyType:
			hasPolicy = true
			// Ensure system stats counters are enabled on existing policy config if unset.
			if inst, err := app.GetInstance(); err == nil {
				if p, ok := inst.(*policy.Config); ok {
					if p.System == nil {
						p.System = &policy.SystemPolicy{}
					}
					if p.System.Stats == nil {
						p.System.Stats = &policy.SystemPolicy_Stats{
							InboundUplink:    true,
							InboundDownlink:  true,
							OutboundUplink:   true,
							OutboundDownlink: true,
						}
						*app = *serial.ToTypedMessage(p)
					}
				}
			}
		}
	}
	if !hasStats {
		coreCfg.App = append(coreCfg.App, serial.ToTypedMessage(&appstats.Config{}))
	}
	if !hasPolicy {
		coreCfg.App = append(coreCfg.App, serial.ToTypedMessage(&policy.Config{
			System: &policy.SystemPolicy{
				Stats: &policy.SystemPolicy_Stats{
					InboundUplink:    true,
					InboundDownlink:  true,
					OutboundUplink:   true,
					OutboundDownlink: true,
				},
			},
		}))
	}
}

// resolveWorkspaceCertPaths rewrites relative TLS certificateFile/keyFile entries in doc
// against baseDir (workspace root) strictly in memory while enforcing os.Root workspace
// containment against traversal and symlink escapes.
func resolveWorkspaceCertPaths(doc map[string]any, baseDir string) error {
	baseDir = strings.TrimSpace(baseDir)
	if baseDir == "" || len(doc) == 0 {
		return nil
	}
	for _, section := range []string{"inbounds", "outbounds"} {
		items, ok := doc[section].([]any)
		if !ok {
			continue
		}
		for i, rawItem := range items {
			item, ok := rawItem.(map[string]any)
			if !ok {
				continue
			}
			ss, ok := item["streamSettings"].(map[string]any)
			if !ok {
				continue
			}
			if err := resolveStreamTLSCerts(ss, baseDir, fmt.Sprintf("%s[%d]", section, i)); err != nil {
				return err
			}
		}
	}
	if tr, ok := doc["transport"].(map[string]any); ok {
		if err := resolveStreamTLSCerts(tr, baseDir, "transport"); err != nil {
			return err
		}
	}
	return nil
}

func resolveStreamTLSCerts(streamMap map[string]any, baseDir, loc string) error {
	tlsMap, ok := streamMap["tlsSettings"].(map[string]any)
	if !ok {
		return nil
	}
	certs, ok := tlsMap["certificates"].([]any)
	if !ok {
		return nil
	}
	for i, rawCert := range certs {
		certMap, ok := rawCert.(map[string]any)
		if !ok {
			continue
		}
		for _, field := range []string{"certificateFile", "keyFile"} {
			rawVal, ok := certMap[field].(string)
			if !ok {
				continue
			}
			trimmed := strings.TrimSpace(rawVal)
			if trimmed == "" || filepath.IsAbs(trimmed) {
				continue
			}
			resolved, err := model.ResolvePathInWorkspace(baseDir, trimmed)
			if err != nil {
				return fmt.Errorf("%s.tlsSettings.certificates[%d].%s %q: %w", loc, i, field, trimmed, err)
			}
			// Always anchor relative TLS certificate/key paths strictly inside baseDir;
			// never fall back to the process CWD outside the workspace sandbox.
			certMap[field] = resolved
		}
	}
	return nil
}
