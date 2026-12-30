package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func checkClusterPKIAuthorization(rep *managerCheckReport, wsDir string, effID *model.IdentityConfig, cfgTier string, derivedInfra []string) {
	if rep == nil || effID == nil {
		return
	}
	resolveInWS := func(raw string) (string, bool) {
		p := strings.TrimSpace(raw)
		if p == "" {
			return "", false
		}
		if wsDir != "" {
			r, err := model.ResolvePathInWorkspace(wsDir, p)
			if err != nil {
				return "", false
			}
			return r, true
		}
		return filepath.Clean(p), true
	}

	caAbs, okCA := resolveInWS(effID.CACertPath)
	certAbs, okCert := resolveInWS(effID.CertPath)
	if !okCA || !okCert {
		return
	}
	if _, err := os.Stat(caAbs); err != nil {
		return
	}
	if _, err := os.Stat(certAbs); err != nil {
		return
	}

	caCert, err := identity.LoadCACert(caAbs)
	if err != nil {
		rep.addErr("CLUSTER_CA_CERT_INVALID", "identity.caCertPath", fmt.Sprintf("failed to parse CA certificate %q: %v", effID.CACertPath, err))
		return
	}

	var crl *identity.SignedCRL
	if crlAbs, okCRL := resolveInWS(effID.CRLPath); okCRL {
		if _, statErr := os.Stat(crlAbs); statErr == nil {
			loadedCRL, crlErr := identity.LoadSignedCRL(crlAbs, caCert)
			if crlErr != nil {
				rep.addErr("CLUSTER_CRL_INVALID", "identity.crlPath", fmt.Sprintf("failed to verify CRL %q against CA: %v", effID.CRLPath, crlErr))
			} else {
				crl = loadedCRL
			}
		}
	}

	certBytes, err := os.ReadFile(certAbs)
	if err != nil {
		rep.addErr("CLUSTER_CERT_INVALID", "identity.certPath", fmt.Sprintf("failed to read node certificate %q: %v", effID.CertPath, err))
		return
	}
	claims, err := identity.VerifyNodeCert(certBytes, caCert, crl)
	if err != nil {
		rep.addErr("CLUSTER_CERT_INVALID", "identity.certPath", fmt.Sprintf("node certificate %q failed CA verification: %v", effID.CertPath, err))
		return
	}

	if keyAbs, okKey := resolveInWS(effID.KeyPath); okKey {
		if _, statErr := os.Stat(keyAbs); statErr == nil {
			nodeID, kerr := identity.Load(keyAbs)
			if kerr != nil {
				rep.addErr("CLUSTER_KEY_INVALID", "identity.keyPath", fmt.Sprintf("invalid Ed25519 node key %q (expected 64-char hex seed): %v", effID.KeyPath, kerr))
			} else if nodeID.PeerID != claims.PeerID {
				rep.addErr("CLUSTER_KEY_CERT_MISMATCH", "identity.keyPath", fmt.Sprintf("node key PeerID %s does not match certificate PeerID %s", nodeID.PeerID, claims.PeerID))
			}
		}
	}

	if claims.Tier != "" && !strings.EqualFold(claims.Tier, cfgTier) {
		rep.addErr("CLUSTER_CERT_TIER_MISMATCH", "cluster.tier", fmt.Sprintf("configured cluster.tier %q does not match CA certificate tier %q (PeerID %s)", cfgTier, claims.Tier, claims.PeerID))
	}

	var missing []string
	for _, capName := range derivedInfra {
		if !claims.HasInfra(capName) {
			missing = append(missing, capName)
		}
	}
	if len(missing) > 0 {
		field := "cluster.capabilities"
		var disableHints []string
		for _, m := range missing {
			if m == model.ClusterInfraHop {
				disableHints = append(disableHints, "set hop.enable: false in runtime/cluster.yaml")
			} else {
				disableHints = append(disableHints, fmt.Sprintf("set cluster.capabilities.%s.enable: false in manager.yaml", m))
			}
		}
		if len(missing) == 1 && missing[0] == model.ClusterInfraHop {
			field = "runtime/cluster.yaml:hop.enable"
		}
		rep.addErr(
			"CLUSTER_CERT_INFRA_UNAUTHORIZED",
			field,
			fmt.Sprintf(
				"node certificate (PeerID %s, cert infra=%v) does not authorize configured infra %v; either re-sign the certificate with --infra %s, or %s",
				claims.PeerID, claims.Infra, missing, strings.Join(derivedInfra, ","), strings.Join(disableHints, " and "),
			),
		)
	}
}

func checkManagerAdmissionSection(rep *managerCheckReport, mc *model.ManagerConfig, wsDir string, extSet map[string]bool, checkDisk bool) {
	ad := mc.Admission
	if ad == nil || !ad.Enable {
		return
	}
	if !extSet["admission"] {
		rep.addErr("EXT_NOT_COMPILED", "admission.enable", "admission.enable is true, but this binary was compiled without the 'admission' extension")
	}
	mode := strings.ToLower(strings.TrimSpace(string(ad.Mode)))
	if mode == "" {
		mode = string(model.AdmissionModeDenylist)
	}
	if mode != string(model.AdmissionModeDenylist) && mode != string(model.AdmissionModeAllowlist) {
		rep.addErr("ADMISSION_INVALID_MODE", "admission.mode", fmt.Sprintf("invalid admission.mode %q (expected denylist or allowlist)", ad.Mode))
	}
	if mode == string(model.AdmissionModeAllowlist) && len(ad.Whitelist) == 0 {
		fileExists := false
		if checkDisk && wsDir != "" {
			fp := strings.TrimSpace(ad.FilePath)
			if fp == "" {
				fp = model.RuntimeRelPath("admission.json")
			}
			if resolved, err := model.ResolvePathInWorkspace(wsDir, fp); err == nil {
				if _, sErr := os.Stat(resolved); sErr == nil {
					fileExists = true
				}
			}
		}
		if !fileExists {
			rep.addWarn("ADMISSION_EMPTY_ALLOWLIST", "admission.whitelist", "admission.mode is allowlist with an empty whitelist; scoped peers will be denied until whitelisted")
		}
	}
	rep.Summary.Modules["admission"] = fmt.Sprintf("on (mode=%s)", mode)
}

func checkWorkspaceServices(ctx context.Context, rep *managerCheckReport, wsDir string, extSet map[string]bool) {
	svcDir := filepath.Join(wsDir, "service")
	st, statErr := os.Stat(svcDir)
	if statErr != nil || !st.IsDir() {
		return
	}
	ed := editor.Init(wsDir)
	valRes := ed.Validate(ctx, "", "")
	if valRes != nil && !valRes.OK {
		for _, iss := range valRes.Issues {
			rep.addErr("SERVICE_INVALID", iss.Path, iss.Message)
		}
	}

	entries, err := os.ReadDir(svcDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" && ext != ".toml" {
			continue
		}
		relPath := filepath.ToSlash(filepath.Join("service", entry.Name()))
		bs, rErr := os.ReadFile(filepath.Join(svcDir, entry.Name()))
		if rErr != nil {
			continue
		}
		var sc model.ServiceConfig
		if lErr := model.LoadConfigOnly(bs, &sc); lErr != nil {
			continue
		}
		rep.Summary.ServicesTotal++
		if sc.Enable {
			rep.Summary.ServicesEnabled++
		}
		eng := sc.EffectiveEngine()
		if sc.Enable && eng == "xray" && !extSet["xray"] {
			rep.addWarn("SERVICE_XRAY_NOT_COMPILED", relPath, "service is enabled with engine=xray, but this binary was compiled without the 'xray' extension")
		}
		if sc.Enable && eng == "proxy" && !extSet["proxy"] {
			rep.addWarn("SERVICE_PROXY_NOT_COMPILED", relPath, "service is enabled with engine=proxy, but this binary was compiled without the 'proxy' extension")
		}
		if sc.Enable && eng == "forward" && !extSet["forward"] {
			rep.addWarn("SERVICE_FORWARD_NOT_COMPILED", relPath, "service is enabled with engine=forward, but this binary was compiled without the 'forward' extension")
		}
		if sc.Enable && rep.Summary.Modules["cluster"] == "off" && serviceUsesClusterBus(&sc) {
			rep.addWarn("SERVICE_CLUSTER_DISABLED", relPath, "service references the cluster data bus (network=nexxara / backend=cluster), but cluster is disabled in manager.yaml")
		}
		var inbounds []string
		for _, ib := range sc.Inbounds {
			proto, _ := ib["protocol"].(string)
			tag, _ := ib["tag"].(string)
			listen, _ := ib["listen"].(string)
			addr := ""
			if portNum, ok := extractCheckInboundPort(ib["port"]); ok && portNum > 0 {
				host := nonEmptyOr(strings.TrimSpace(listen), "0.0.0.0")
				addr = net.JoinHostPort(host, fmt.Sprintf("%d", portNum))
			} else if strings.Contains(listen, ":") {
				addr = strings.TrimSpace(listen)
			}
			if addr != "" {
				inbounds = append(inbounds, fmt.Sprintf("%s %s", proto, addr))
				if sc.Enable {
					rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{
						Component: relPath + ":" + nonEmptyOr(tag, proto),
						Protocol:  "tcp",
						Addr:      addr,
					})
				}
			}
		}
		rep.Summary.Services = append(rep.Summary.Services, checkServiceEntry{
			Path:       relPath,
			InstanceID: sc.InstanceID,
			Enable:     sc.Enable,
			Engine:     eng,
			Inbounds:   inbounds,
		})
	}
}

func extractCheckInboundPort(v any) (int, bool) {
	var n int
	_, err := fmt.Sscanf(fmt.Sprintf("%v", v), "%d", &n)
	return n, err == nil && n > 0
}

func checkListenerCollisions(rep *managerCheckReport) {
	seen := make(map[string]string, len(rep.Summary.Listeners))
	for _, l := range rep.Summary.Listeners {
		host, port, err := net.SplitHostPort(l.Addr)
		if err != nil || port == "" || port == "0" {
			continue
		}
		normHost := strings.TrimSpace(host)
		if normHost == "" || normHost == "*" || normHost == "::" {
			normHost = "0.0.0.0"
		}
		key := l.Protocol + "|" + normHost + ":" + port
		if prev, ok := seen[key]; ok {
			rep.addErr("PORT_COLLISION", l.Component, fmt.Sprintf("listen address %s (%s) collides with %s", l.Addr, l.Protocol, prev))
		} else {
			seen[key] = l.Component
		}
	}
}

func checkOptionalFileExists(rep *managerCheckReport, wsDir, field, rawPath string, requireWorkspace bool) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return
	}
	var resolved string
	if requireWorkspace && wsDir != "" {
		r, err := model.ResolvePathInWorkspace(wsDir, p)
		if err != nil {
			rep.addErr("PATH_OUTSIDE_WORKSPACE", field, fmt.Sprintf("path %q escapes workspace %q: %v", p, wsDir, err))
			return
		}
		resolved = r
	} else if filepath.IsAbs(p) || wsDir == "" {
		resolved = p
	} else {
		resolved = filepath.Clean(filepath.Join(wsDir, p))
	}
	if _, err := os.Stat(resolved); err != nil {
		rep.addErr("FILE_NOT_FOUND", field, fmt.Sprintf("referenced file %q not found (%s)", p, resolved))
	}
}

func deriveNodeRoleLabel(mc *model.ManagerConfig) string {
	if mc.Cluster != nil && mc.Cluster.Enable {
		tier := strings.ToLower(strings.TrimSpace(string(mc.Cluster.Tier)))
		if tier == "" {
			tier = "member"
		}
		return fmt.Sprintf("cluster:%s", tier)
	}
	return "standalone"
}

func isLoopbackAddrStr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func nonEmptyOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func renderManagerCheckReport(w io.Writer, rep *managerCheckReport) {
	zh := i18n.Current() == i18n.LangZH
	tr := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}

	s := rep.Summary
	fmt.Fprintf(w, "\n=== %s (%s) ===\n", tr("Effective Configuration Preview", "配置生效预览"), s.ConfigPath)
	if s.WorkspaceDir != "" {
		fmt.Fprintf(w, "  %s %s\n", tr("Workspace:      ", "工作区目录："), s.WorkspaceDir)
	}
	if s.NodeRole != "" {
		fmt.Fprintf(w, "  %s %s\n", tr("Node Role:      ", "节点定位：  "), s.NodeRole)
	}
	if s.APIURL != "" {
		idleInfo := tr("off", "关闭")
		if s.SessionIdleMin > 0 {
			idleInfo = fmt.Sprintf("%dm", s.SessionIdleMin)
		}
		fmt.Fprintf(w, "  %s %s (%s, auth=%s, ttl=%dm, idle=%s, metricsPublic=%v)\n",
			tr("Management API: ", "管理 API：  "),
			s.APIURL, s.APIScope, strings.Join(s.APIAuth, "+"), s.SessionTTLMin, idleInfo, s.MetricsPublic)
	}
	if s.LinkMode != "" {
		fmt.Fprintf(w, "  %s %s\n", tr("Runtime Mode:   ", "运行模式：  "), s.LinkMode)
	}
	if len(s.Modules) > 0 {
		keys := make([]string, 0, len(s.Modules))
		for k := range s.Modules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, s.Modules[k]))
		}
		fmt.Fprintf(w, "  %s %s\n", tr("Modules:        ", "扩展模块：  "), strings.Join(parts, " | "))
	}
	if s.ServicesTotal > 0 || len(s.Services) > 0 {
		if zh {
			fmt.Fprintf(w, "  %s 共 %d 个（已启用 %d / 未启用 %d）\n",
				"业务实例：  ",
				s.ServicesTotal, s.ServicesEnabled, s.ServicesTotal-s.ServicesEnabled)
		} else {
			fmt.Fprintf(w, "  %s %d total (%d enabled / %d disabled)\n",
				"Services:       ",
				s.ServicesTotal, s.ServicesEnabled, s.ServicesTotal-s.ServicesEnabled)
		}
		for _, sv := range s.Services {
			state := tr("disabled", "未启用")
			if sv.Enable {
				state = tr("enabled", "已启用")
			}
			extra := ""
			if len(sv.Inbounds) > 0 {
				extra = " -> " + strings.Join(sv.Inbounds, ", ")
			}
			fmt.Fprintf(w, "    - %s [%s, engine=%s]%s\n", sv.Path, state, sv.Engine, extra)
		}
	}

	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "\n%s (%d):\n", tr("Errors", "错误"), len(rep.Errors))
		for _, d := range rep.Errors {
			if d.Field != "" {
				fmt.Fprintf(w, "  [ERR]  %-24s (%s): %s\n", d.Code, d.Field, d.Message)
			} else {
				fmt.Fprintf(w, "  [ERR]  %-24s: %s\n", d.Code, d.Message)
			}
		}
	}
	if len(rep.Warnings) > 0 {
		fmt.Fprintf(w, "\n%s (%d):\n", tr("Warnings", "警告"), len(rep.Warnings))
		for _, d := range rep.Warnings {
			fmt.Fprintf(w, "  [WARN] %-24s (%s): %s\n", d.Code, d.Field, d.Message)
		}
	}
	if len(rep.Suggestions) > 0 {
		fmt.Fprintf(w, "\n%s (%d):\n", tr("Suggestions", "建议"), len(rep.Suggestions))
		for _, d := range rep.Suggestions {
			fmt.Fprintf(w, "  [TIP]  %-24s (%s): %s\n", d.Code, d.Field, d.Message)
		}
	}
	if rep.OK {
		if zh {
			fmt.Fprintf(w, "\nOK: 配置检查通过（%d 条警告，%d 条建议）\n",
				len(rep.Warnings), len(rep.Suggestions))
		} else {
			fmt.Fprintf(w, "\nOK: manager configuration passed all checks (%d warnings, %d suggestions)\n",
				len(rep.Warnings), len(rep.Suggestions))
		}
	} else {
		if zh {
			fmt.Fprintf(w, "\nFAIL: 配置存在错误，请修正后再启动（%d 个错误，%d 条警告）\n",
				len(rep.Errors), len(rep.Warnings))
		} else {
			fmt.Fprintf(w, "\nFAIL: manager configuration has errors (%d errors, %d warnings)\n",
				len(rep.Errors), len(rep.Warnings))
		}
	}
}

func serviceUsesClusterBus(sc *model.ServiceConfig) bool {
	if sc == nil {
		return false
	}
	checkItems := func(items []map[string]any) bool {
		for _, item := range items {
			ss, ok := item["streamSettings"].(map[string]any)
			if !ok {
				continue
			}
			netName, _ := ss["network"].(string)
			if !strings.EqualFold(strings.TrimSpace(netName), "nexxara") {
				continue
			}
			ns, _ := ss["nexxaraSettings"].(map[string]any)
			backend, _ := ns["backend"].(string)
			b := strings.ToLower(strings.TrimSpace(backend))
			if b == "" || b == "cluster" {
				return true
			}
		}
		return false
	}
	if checkItems(sc.Inbounds) || checkItems(sc.Outbounds) {
		return true
	}
	for _, ob := range sc.Outbounds {
		proto, _ := ob["protocol"].(string)
		if strings.EqualFold(strings.TrimSpace(proto), "cluster") {
			return true
		}
	}
	for _, ib := range sc.Inbounds {
		proto, _ := ib["protocol"].(string)
		if strings.EqualFold(strings.TrimSpace(proto), "cluster") {
			return true
		}
	}
	return false
}
