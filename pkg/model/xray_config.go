package model

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v4"
)

const (
	EngineXray = "xray"
)

// ServiceValidator compiles and validates an engine-specific service payload without
// importing engine packages inside pkg/model. Extensions register their validator by engine name.
type ServiceValidator func(instanceID, baseDir string, payload map[string]any, keyMap map[string]string) error

var (
	serviceValidatorMu sync.RWMutex
	serviceValidators  = map[string]ServiceValidator{}
)

// RegisterServiceValidator registers the runtime validator for a named service engine (e.g. "xray").
func RegisterServiceValidator(engine string, fn ServiceValidator) {
	key := strings.ToLower(strings.TrimSpace(engine))
	if key == "" || fn == nil {
		return
	}
	serviceValidatorMu.Lock()
	serviceValidators[key] = fn
	serviceValidatorMu.Unlock()
}

func lookupServiceValidator(engine string) ServiceValidator {
	key := strings.ToLower(strings.TrimSpace(engine))
	serviceValidatorMu.RLock()
	fn := serviceValidators[key]
	serviceValidatorMu.RUnlock()
	return fn
}

// XrayTransportBackendConfig declares a "nexxara" network layer plugin backend owned by the instance.
type XrayTransportBackendConfig struct {
	Name string `json:"name" yaml:"name" toml:"name"`                               // endpointKey referenced by inbounds/outbounds
	Type string `json:"type" yaml:"type" toml:"type"`                               // "nxrpc_forward" | "nxrpc_reverse_server" | "nxrpc_reverse_client" | "ssh_forward" | "ssh_reverse_server" | "ssh_reverse_client"
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"` // "nxrpc" | "nxrpc_reverse" | "ssh" | "ssh_reverse"

	// nxrpc / nxrpc_reverse fields
	Networks []*NetworkConfig `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	Cryptos  []*CryptoConfig  `json:"cryptos,omitempty" yaml:"cryptos,omitempty" toml:"cryptos,omitempty"`
	Key      string           `json:"key,omitempty" yaml:"key,omitempty" toml:"key,omitempty"`
	NodeName string           `json:"nodeName,omitempty" yaml:"nodeName,omitempty" toml:"nodeName,omitempty"`

	// ssh_forward / ssh_reverse_server / ssh_reverse_client fields
	SSH *SSHTransportConfig `json:"ssh,omitempty" yaml:"ssh,omitempty" toml:"ssh,omitempty"`
}

// IsXray reports whether this service config targets the Xray-core runtime engine.
func (sc *ServiceConfig) IsXray() bool {
	return sc != nil && sc.EffectiveEngine() == EngineXray
}

// EffectiveEngine returns the resolved runtime engine name ("xray", "forward", or "proxy").
func (sc *ServiceConfig) EffectiveEngine() string {
	if sc == nil {
		return EngineXray
	}
	eng := strings.ToLower(strings.TrimSpace(sc.Engine))
	if eng != "" {
		return eng
	}
	return EngineXray
}

// EffectiveInstanceID returns the resolved instance identifier.
func (sc *ServiceConfig) EffectiveInstanceID() string {
	if sc == nil {
		return ""
	}
	return strings.TrimSpace(sc.InstanceID)
}

// EffectiveTransports returns the service's declared transport backends (deduplicated by name).
func (sc *ServiceConfig) EffectiveTransports() []XrayTransportBackendConfig {
	if sc == nil || len(sc.Transports) == 0 {
		return nil
	}
	out := make([]XrayTransportBackendConfig, 0, len(sc.Transports))
	seen := make(map[string]struct{}, len(sc.Transports))
	for _, tr := range sc.Transports {
		if tr.Name != "" {
			if _, dup := seen[tr.Name]; dup {
				continue
			}
			seen[tr.Name] = struct{}{}
		}
		out = append(out, tr)
	}
	return out
}

// HasNativeXray reports whether this Xray service has compiled/inline inbounds/outbounds or extensions.
func (sc *ServiceConfig) HasNativeXray() bool {
	return len(sc.EffectiveNativeXray()) > 0
}

// EffectiveNativeXray assembles the complete native Xray-core JSON/YAML map from
// optional `xray:` engine extensions plus unified top-level `inbounds`, `outbounds`, and `routing`.
func (sc *ServiceConfig) EffectiveNativeXray() map[string]any {
	if sc == nil || sc.EffectiveEngine() != EngineXray {
		return nil
	}
	if len(sc.Inbounds) == 0 && len(sc.Outbounds) == 0 && len(sc.Routing) == 0 && len(sc.Xray) == 0 {
		return nil
	}
	out := make(map[string]any, len(sc.Xray)+3)
	maps.Copy(out, sc.Xray)
	if len(sc.Inbounds) > 0 {
		ins := make([]any, len(sc.Inbounds))
		for i, m := range sc.Inbounds {
			ins[i] = m
		}
		out["inbounds"] = ins
	}
	if len(sc.Outbounds) > 0 {
		outs := make([]any, len(sc.Outbounds))
		for i, m := range sc.Outbounds {
			outs[i] = m
		}
		out["outbounds"] = outs
	}
	if len(sc.Routing) > 0 {
		out["routing"] = sc.Routing
	}
	return out
}

// checkoutXray expands any external xrayFile inside os.Root and validates the unified Xray service spec.
func (sc *ServiceConfig) checkoutXray(ctx context.Context) error {
	if sc == nil {
		return fmt.Errorf("service config is nil")
	}

	// Reject placing pipeline sections inside `xray:` so the unified top-level schema stays unambiguous.
	for _, forbidden := range []string{"inbounds", "outbounds", "routing"} {
		if _, exists := sc.Xray[forbidden]; exists {
			return fmt.Errorf("xray.%s is not allowed: declare %s at the top level of service config", forbidden, forbidden)
		}
	}

	// Load external native Xray config file strictly inside workspace os.Root when xrayFile is set.
	if xf := strings.TrimSpace(sc.XrayFile); xf != "" {
		bs, err := ReadFileInWorkspace(GetBaseDirContext(ctx), xf)
		if err != nil {
			return fmt.Errorf("load xrayFile %q: %w", xf, err)
		}
		rawMap, err := decodeRawConfigMap(bs)
		if err != nil {
			return fmt.Errorf("decode xrayFile %q: %w", xf, err)
		}
		if len(sc.Inbounds) == 0 {
			if list, ok := extractMapSlice(rawMap["inbounds"]); ok {
				sc.Inbounds = list
			}
		}
		if len(sc.Outbounds) == 0 {
			if list, ok := extractMapSlice(rawMap["outbounds"]); ok {
				sc.Outbounds = list
			}
		}
		if len(sc.Routing) == 0 {
			if rt, ok := rawMap["routing"].(map[string]any); ok && len(rt) > 0 {
				sc.Routing = rt
			}
		}
		extras := make(map[string]any, len(rawMap))
		for k, v := range rawMap {
			if k == "inbounds" || k == "outbounds" || k == "routing" {
				continue
			}
			extras[k] = v
		}
		for k, v := range sc.Xray {
			extras[k] = v
		}
		if len(extras) > 0 {
			sc.Xray = extras
		}
	}

	if len(sc.Inbounds) == 0 {
		return fmt.Errorf("xray config requires at least one inbound")
	}
	if len(sc.Outbounds) == 0 {
		return fmt.Errorf("xray config requires at least one outbound")
	}

	native := sc.EffectiveNativeXray()
	if fn := lookupServiceValidator(sc.EffectiveEngine()); fn != nil {
		transports := sc.EffectiveTransports()
		keyMap := make(map[string]string, len(transports))
		for _, tr := range transports {
			keyMap[tr.Name] = tr.Name
		}
		if err := fn(sc.EffectiveInstanceID(), GetBaseDirContext(ctx), native, keyMap); err != nil {
			return err
		}
	}
	return nil
}

func validateTransports(transports []XrayTransportBackendConfig) error {
	transportNames := make(map[string]struct{}, len(transports))
	for i, tr := range transports {
		if strings.TrimSpace(tr.Name) == "" {
			return fmt.Errorf("transport[%d] name is required", i)
		}
		if _, dup := transportNames[tr.Name]; dup {
			return fmt.Errorf("transport[%d] duplicate name %q", i, tr.Name)
		}
		transportNames[tr.Name] = struct{}{}

		switch strings.ToLower(strings.TrimSpace(tr.Type)) {
		case "nxrpc_forward", "nxrpc_reverse_server", "nxrpc_reverse_client":
			if len(tr.Networks) == 0 {
				return fmt.Errorf("transport %q (%s) requires at least one network", tr.Name, tr.Type)
			}
		case "ssh_forward", "ssh_reverse_server", "ssh_reverse_client":
			if err := tr.SSH.Validate(tr.Type); err != nil {
				return fmt.Errorf("transport %q (%s): %w", tr.Name, tr.Type, err)
			}
		default:
			return fmt.Errorf("transport %q unsupported type %q", tr.Name, tr.Type)
		}
	}
	return nil
}

func decodeRawConfigMap(bs []byte) (map[string]any, error) {
	var raw map[string]any
	if json.Valid(bs) {
		if err := json.Unmarshal(bs, &raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
	if err := yaml.Unmarshal(bs, &raw); err == nil {
		return raw, nil
	}
	if err := toml.Unmarshal(bs, &raw); err == nil {
		return raw, nil
	}
	return nil, fmt.Errorf("unsupported config format, expected json/yaml/toml")
}

func decodeStrictMap(src map[string]any, dst any) error {
	bs, err := json.Marshal(src)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(bs))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func encodePipelineMaps(inbounds, outbounds, routing any) ([]map[string]any, []map[string]any, map[string]any, error) {
	var (
		ins  []map[string]any
		outs []map[string]any
		rt   map[string]any
	)
	if inbounds != nil {
		bs, err := json.Marshal(inbounds)
		if err != nil {
			return nil, nil, nil, err
		}
		if err := json.Unmarshal(bs, &ins); err != nil {
			return nil, nil, nil, err
		}
	}
	if outbounds != nil {
		bs, err := json.Marshal(outbounds)
		if err != nil {
			return nil, nil, nil, err
		}
		if err := json.Unmarshal(bs, &outs); err != nil {
			return nil, nil, nil, err
		}
	}
	if routing != nil {
		bs, err := json.Marshal(routing)
		if err != nil {
			return nil, nil, nil, err
		}
		if string(bs) != "null" {
			if err := json.Unmarshal(bs, &rt); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	return ins, outs, rt, nil
}

func extractMapSlice(v any) ([]map[string]any, bool) {
	switch sl := v.(type) {
	case []map[string]any:
		return sl, len(sl) > 0
	case []any:
		out := make([]map[string]any, 0, len(sl))
		for _, item := range sl {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out, len(out) > 0
	default:
		return nil, false
	}
}
