package graph

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	stduuid "uuid"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// CompileInstanceLink compiles a paired cross-instance connection between two local service configs,
// generating synchronized credentials, transport definitions, and VLESS inbound/outbound bindings,
// then validating both patched ServiceConfigs via Checkout (including native Xray validation).
func CompileInstanceLink(
	ctx context.Context,
	baseDir string,
	req model.InstanceLinkRequest,
	fromOrig *model.ServiceConfig,
	toOrig *model.ServiceConfig,
) model.InstanceLinkResult {
	linkType := strings.ToLower(strings.TrimSpace(req.LinkType))
	res := model.InstanceLinkResult{
		Valid:    true,
		LinkType: linkType,
		From:     model.InstanceLinkNodePatch{Path: req.FromPath},
		To:       model.InstanceLinkNodePatch{Path: req.ToPath},
	}

	addIssue := func(p, field, msg string) {
		res.Valid = false
		res.Issues = append(res.Issues, model.ValidateIssue{
			Level: "error", Path: p, Field: field, Message: msg,
		})
	}

	if err := validateServiceRelPath(req.FromPath); err != nil {
		addIssue(req.FromPath, "fromPath", err.Error())
	}
	if err := validateServiceRelPath(req.ToPath); err != nil {
		addIssue(req.ToPath, "toPath", err.Error())
	}
	if req.FromPath == req.ToPath && req.FromPath != "" {
		addIssue(req.FromPath, "toPath", "fromPath and toPath must refer to two distinct service instances")
	}
	switch linkType {
	case "nxrpc_reverse", "nxrpc_forward", "local_port":
	default:
		addIssue("link", "linkType", fmt.Sprintf("invalid linkType %q (allowed: nxrpc_reverse, nxrpc_forward, local_port)", req.LinkType))
	}

	network := strings.ToLower(strings.TrimSpace(req.Network))
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "tcp", "quic", "tls", "ws", "wss":
	default:
		addIssue("link", "network", fmt.Sprintf("invalid network %q (allowed: tcp, quic, tls, ws, wss)", req.Network))
	}

	listenAddr := strings.TrimSpace(req.ListenAddr)
	if listenAddr == "" {
		if linkType == "local_port" {
			listenAddr = "127.0.0.1:18443"
		} else {
			listenAddr = "127.0.0.1:19443"
		}
	}
	var listenHost string
	var listenPort int
	h, pStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		addIssue("link", "listenAddr", fmt.Sprintf("invalid listenAddr %q: %v", listenAddr, err))
	} else {
		pNum, perr := strconv.Atoi(pStr)
		if perr != nil || pNum < 1 || pNum > 65535 {
			addIssue("link", "listenAddr", fmt.Sprintf("invalid port in listenAddr %q", listenAddr))
		} else {
			listenHost = h
			listenPort = pNum
		}
	}

	if fromOrig == nil {
		addIssue(req.FromPath, "fromPath", "source service config not found")
	}
	if toOrig == nil {
		addIssue(req.ToPath, "toPath", "target service config not found")
	}
	if !res.Valid {
		return res
	}

	nodeName := strings.TrimSpace(req.NodeName)
	if nodeName == "" {
		nodeName = toOrig.InstanceID
		if !isSafeMeshIdent(nodeName) {
			nodeName = "linked-peer"
		}
	}
	if !isSafeMeshIdent(nodeName) {
		addIssue("link", "nodeName", fmt.Sprintf("invalid nodeName %q (must be 1-64 chars of [A-Za-z0-9._-])", nodeName))
		return res
	}

	fromCfg, err := cloneServiceConfig(fromOrig)
	if err != nil {
		addIssue(req.FromPath, "fromPath", err.Error())
		return res
	}
	toCfg, err := cloneServiceConfig(toOrig)
	if err != nil {
		addIssue(req.ToPath, "toPath", err.Error())
		return res
	}

	ensureXrayPipeline := func(sc *model.ServiceConfig) {
		if sc.Engine == "" {
			sc.Engine = model.EngineXray
		}
		if len(sc.Xray) == 0 && sc.EffectiveEngine() == model.EngineXray {
			sc.Xray = map[string]any{"log": map[string]any{"loglevel": "warning"}}
		}
		if len(sc.Outbounds) == 0 {
			sc.Outbounds = []map[string]any{{"tag": "direct", "protocol": "freedom"}}
		}
	}

	linkUUID := stduuid.NewV4().String()
	res.UUID = linkUUID
	authKey := randomHexSecret(16) // 32 hex chars
	epKey := "link-" + nodeName
	ensureXrayPipeline(fromCfg)
	ensureXrayPipeline(toCfg)

	switch linkType {
	case "nxrpc_reverse":
		fromCfg.Transports = upsertTransport(fromCfg.Transports, model.XrayTransportBackendConfig{
			Name:     epKey,
			Type:     "nxrpc_reverse_server",
			Networks: []*model.NetworkConfig{{Network: network, Address: listenAddr}},
			Key:      authKey,
		})
		toCfg.Transports = upsertTransport(toCfg.Transports, model.XrayTransportBackendConfig{
			Name:     epKey,
			Type:     "nxrpc_reverse_client",
			Networks: []*model.NetworkConfig{{Network: network, Address: listenAddr}},
			Key:      authKey,
			NodeName: nodeName,
		})
		fromCfg.Outbounds = append(fromCfg.Outbounds, buildNexxaraVLESSOutbound("link-to-"+nodeName, epKey, nodeName, linkUUID, ""))
		toCfg.Inbounds = append(toCfg.Inbounds, buildNexxaraVLESSInbound("link-from-"+nodeName, epKey, linkUUID))

	case "nxrpc_forward":
		toCfg.Transports = upsertTransport(toCfg.Transports, model.XrayTransportBackendConfig{
			Name:     epKey,
			Type:     "nxrpc_forward",
			Networks: []*model.NetworkConfig{{Network: network, Address: listenAddr}},
			Key:      authKey,
		})
		fromCfg.Transports = upsertTransport(fromCfg.Transports, model.XrayTransportBackendConfig{
			Name:     epKey,
			Type:     "nxrpc_forward",
			Networks: []*model.NetworkConfig{{Network: network, Address: listenAddr}},
			Key:      authKey,
		})
		fromCfg.Outbounds = append(fromCfg.Outbounds, buildNexxaraVLESSOutbound("link-to-"+nodeName, epKey, listenAddr, linkUUID, ""))
		toCfg.Inbounds = append(toCfg.Inbounds, buildNexxaraVLESSInbound("link-from-"+nodeName, epKey, linkUUID))

	case "local_port":
		dialHost := listenHost
		if dialHost == "" || dialHost == "0.0.0.0" || dialHost == "::" {
			dialHost = "127.0.0.1"
		}
		toCfg.Inbounds = append(toCfg.Inbounds, map[string]any{
			"tag":      "link-in-" + nodeName,
			"protocol": "vless",
			"listen":   listenHost,
			"port":     listenPort,
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": linkUUID}},
				"decryption": "none",
			},
		})
		fromCfg.Outbounds = append(fromCfg.Outbounds, map[string]any{
			"tag":      "link-out-" + nodeName,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": dialHost,
						"port":    listenPort,
						"users":   []any{map[string]any{"id": linkUUID, "encryption": "none"}},
					},
				},
			},
		})
	}

	validateSide := func(relPath string, sc *model.ServiceConfig) string {
		cctx := ctx
		if baseDir != "" {
			cctx = model.SetBaseDirContext(ctx, baseDir)
		}
		if err := sc.Checkout(cctx); err != nil {
			addIssue(relPath, "config", err.Error())
			return ""
		}
		yml, err := yaml.Marshal(sc)
		if err != nil {
			addIssue(relPath, "yaml", err.Error())
			return ""
		}
		return string(yml)
	}

	res.From.ServiceYAML = validateSide(req.FromPath, fromCfg)
	res.To.ServiceYAML = validateSide(req.ToPath, toCfg)
	return res
}

func validateServiceRelPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("service path is required")
	}
	if strings.ContainsAny(p, "\\\r\n\x00") || strings.Contains(p, "..") {
		return fmt.Errorf("unsafe service path %q", p)
	}
	cleaned := path.Clean(p)
	if cleaned != p || !strings.HasPrefix(cleaned, "service/") {
		return fmt.Errorf("service path %q must be a clean relative path under service/", p)
	}
	ext := strings.ToLower(path.Ext(cleaned))
	switch ext {
	case ".yaml", ".yml", ".json", ".toml":
		return nil
	default:
		return fmt.Errorf("unsupported service config extension %q", ext)
	}
}

func cloneServiceConfig(sc *model.ServiceConfig) (*model.ServiceConfig, error) {
	bs, err := yaml.Marshal(sc)
	if err != nil {
		return nil, err
	}
	var out model.ServiceConfig
	if err := model.LoadConfigOnly(bs, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func upsertTransport(list []model.XrayTransportBackendConfig, item model.XrayTransportBackendConfig) []model.XrayTransportBackendConfig {
	for i := range list {
		if list[i].Name == item.Name {
			list[i] = item
			return list
		}
	}
	return append(list, item)
}

func buildNexxaraVLESSOutbound(tag, epKey, target, uuid, mode string) map[string]any {
	nex := map[string]any{
		"endpoint": epKey,
		"target":   target,
	}
	if mode != "" {
		nex["mode"] = mode
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": target,
					"port":    443,
					"users":   []any{map[string]any{"id": uuid, "encryption": "none"}},
				},
			},
		},
		"streamSettings": map[string]any{
			"network":         "nexxara",
			"nexxaraSettings": nex,
		},
	}
}

func buildNexxaraVLESSInbound(tag, epKey, uuid string) map[string]any {
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    []any{map[string]any{"id": uuid}},
			"decryption": "none",
		},
		"streamSettings": map[string]any{
			"network":         "nexxara",
			"nexxaraSettings": map[string]any{"endpoint": epKey},
		},
	}
}

func randomHexSecret(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
