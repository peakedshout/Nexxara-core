package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type checkDiagnostic struct {
	Level   string `json:"level" yaml:"level"`
	Code    string `json:"code" yaml:"code"`
	Field   string `json:"field,omitempty" yaml:"field,omitempty"`
	Message string `json:"message" yaml:"message"`
}

type checkListenerEntry struct {
	Component string `json:"component" yaml:"component"`
	Protocol  string `json:"protocol" yaml:"protocol"`
	Addr      string `json:"addr" yaml:"addr"`
}

type checkServiceEntry struct {
	Path       string   `json:"path" yaml:"path"`
	InstanceID string   `json:"instanceId,omitempty" yaml:"instanceId,omitempty"`
	Enable     bool     `json:"enable" yaml:"enable"`
	Engine     string   `json:"engine" yaml:"engine"`
	Inbounds   []string `json:"inbounds,omitempty" yaml:"inbounds,omitempty"`
}

type managerCheckSummary struct {
	ConfigPath      string               `json:"configPath" yaml:"configPath"`
	WorkspaceDir    string               `json:"workspaceDir" yaml:"workspaceDir"`
	NodeRole        string               `json:"nodeRole" yaml:"nodeRole"`
	LinkMode        string               `json:"linkMode" yaml:"linkMode"`
	APIURL          string               `json:"apiUrl" yaml:"apiUrl"`
	APIScope        string               `json:"apiScope" yaml:"apiScope"`
	APIAuth         []string             `json:"apiAuth" yaml:"apiAuth"`
	SessionTTLMin   int                  `json:"sessionTtlMinutes,omitempty" yaml:"sessionTtlMinutes,omitempty"`
	SessionIdleMin  int                  `json:"sessionIdleMinutes,omitempty" yaml:"sessionIdleMinutes,omitempty"`
	MetricsPublic   bool                 `json:"metricsPublic" yaml:"metricsPublic"`
	Modules         map[string]string    `json:"modules" yaml:"modules"`
	Listeners       []checkListenerEntry `json:"listeners,omitempty" yaml:"listeners,omitempty"`
	ServicesTotal   int                  `json:"servicesTotal" yaml:"servicesTotal"`
	ServicesEnabled int                  `json:"servicesEnabled" yaml:"servicesEnabled"`
	Services        []checkServiceEntry  `json:"services,omitempty" yaml:"services,omitempty"`
}

type managerCheckReport struct {
	OK          bool                `json:"ok" yaml:"ok"`
	Summary     managerCheckSummary `json:"summary" yaml:"summary"`
	Errors      []checkDiagnostic   `json:"errors,omitempty" yaml:"errors,omitempty"`
	Warnings    []checkDiagnostic   `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	Suggestions []checkDiagnostic   `json:"suggestions,omitempty" yaml:"suggestions,omitempty"`
}

func (r *managerCheckReport) addErr(code, field, msg string) {
	r.OK = false
	r.Errors = append(r.Errors, checkDiagnostic{Level: "error", Code: code, Field: field, Message: msg})
}

func (r *managerCheckReport) addWarn(code, field, msg string) {
	r.Warnings = append(r.Warnings, checkDiagnostic{Level: "warning", Code: code, Field: field, Message: msg})
}

func (r *managerCheckReport) addSuggest(code, field, msg string) {
	r.Suggestions = append(r.Suggestions, checkDiagnostic{Level: "suggestion", Code: code, Field: field, Message: msg})
}

func decodeManagerConfigStrict(bs []byte, ext string) (*model.ManagerConfig, error) {
	var mc model.ManagerConfig
	ext = strings.ToLower(strings.TrimSpace(ext))
	trimmed := bytes.TrimSpace(bs)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("config file is empty")
	}
	if ext == "" {
		if trimmed[0] == '{' {
			ext = ".json"
		} else {
			ext = ".yaml"
		}
	}
	switch ext {
	case ".json":
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&mc); err != nil {
			return nil, fmt.Errorf("strict JSON decode failed: %w", err)
		}
	case ".toml":
		dec := toml.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&mc); err != nil {
			return nil, fmt.Errorf("strict TOML decode failed: %w", err)
		}
	default:
		dec := yaml.NewDecoder(bytes.NewReader(trimmed))
		dec.KnownFields(true)
		if err := dec.Decode(&mc); err != nil {
			return nil, fmt.Errorf("strict YAML decode failed: %w", err)
		}
	}
	if mc.ConfigTag != model.ConfigTagManager {
		return nil, fmt.Errorf("invalid _nexxara tag: expected %q, got %q", model.ConfigTagManager, mc.ConfigTag)
	}
	return &mc, nil
}

func checkManagerConfigFile(ctx context.Context, cfgPath string) *managerCheckReport {
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		absCfg = cfgPath
	}
	bs, err := os.ReadFile(absCfg)
	if err != nil {
		rep := &managerCheckReport{
			OK:      false,
			Summary: managerCheckSummary{ConfigPath: absCfg, Modules: map[string]string{}},
		}
		rep.addErr("FILE_READ_FAILED", "", err.Error())
		return rep
	}
	rep := checkManagerConfigBytes(ctx, absCfg, filepath.Dir(absCfg), bs, true)
	if runtime.GOOS != "windows" {
		if st, sErr := os.Stat(absCfg); sErr == nil {
			hasSecrets := bytes.Contains(bs, []byte("password:")) || bytes.Contains(bs, []byte("bearerToken:")) || bytes.Contains(bs, []byte("key:"))
			if hasSecrets && st.Mode().Perm()&0o077 != 0 {
				rep.addWarn("FILE_PERMS_WIDE", absCfg, fmt.Sprintf("manager config permissions %04o are readable by group/others; recommend chmod 0600 %s", st.Mode().Perm(), absCfg))
			}
		}
	}
	return rep
}

func checkManagerConfigBytes(ctx context.Context, cfgPath, cfgDir string, bs []byte, checkDisk bool) *managerCheckReport {
	rep := &managerCheckReport{
		OK: true,
		Summary: managerCheckSummary{
			ConfigPath: cfgPath,
			Modules: map[string]string{
				"cluster":   "off",
				"admission": "off",
			},
		},
	}

	mc, err := decodeManagerConfigStrict(bs, filepath.Ext(cfgPath))
	if err != nil {
		rep.addErr("SCHEMA_INVALID", "", err.Error())
		return rep
	}

	wsDir := strings.TrimSpace(mc.LocalDir)
	if wsDir == "" {
		wsDir = cfgDir
	} else if !filepath.IsAbs(wsDir) && cfgDir != "" {
		wsDir = filepath.Clean(filepath.Join(cfgDir, wsDir))
	}
	rep.Summary.WorkspaceDir = wsDir

	extSet := compiledExtensionSet()

	// LinkMode and internal RPC listener.
	switch mc.LinkMode {
	case 0:
		rep.Summary.LinkMode = "builtin (in-process, zero internal TCP sockets)"
	case 1:
		addr := strings.TrimSpace(mc.Addr)
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		rep.Summary.LinkMode = fmt.Sprintf("process (subprocess servants via %s)", addr)
		rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{Component: "manager.addr", Protocol: "tcp", Addr: addr})
	default:
		rep.Summary.LinkMode = fmt.Sprintf("unknown (%d)", mc.LinkMode)
		rep.addErr("INVALID_LINK_MODE", "linkMode", fmt.Sprintf("unsupported linkMode %d (expected 0=builtin or 1=process)", mc.LinkMode))
	}

	checkManagerAPISection(rep, mc, wsDir, checkDisk)
	checkManagerClusterSection(rep, mc, wsDir, extSet, checkDisk)
	checkManagerAdmissionSection(rep, mc, wsDir, extSet, checkDisk)

	// Determine effective node role label.
	rep.Summary.NodeRole = deriveNodeRoleLabel(mc)

	// Validate service/*.yaml files inside workspace when checking on disk.
	if checkDisk && wsDir != "" {
		if st, sErr := os.Stat(wsDir); sErr == nil && st.IsDir() {
			checkWorkspaceServices(ctx, rep, wsDir, extSet)
		} else {
			rep.addWarn("WORKSPACE_MISSING", "localDir", fmt.Sprintf("workspace directory does not exist yet: %s", wsDir))
		}
	}

	checkListenerCollisions(rep)
	return rep
}

func compiledExtensionSet() map[string]bool {
	exts := kernel.DefaultRegistry().Extensions()
	set := make(map[string]bool, len(exts))
	for _, e := range exts {
		if e.Name != "" {
			set[e.Name] = true
		}
	}
	return set
}

func checkManagerAPISection(rep *managerCheckReport, mc *model.ManagerConfig, wsDir string, checkDisk bool) {
	api := mc.API
	listenAddr := model.DefaultAPIListenAddr
	if api != nil && strings.TrimSpace(api.ListenAddr) != "" {
		listenAddr = strings.TrimSpace(api.ListenAddr)
	}
	if _, _, err := net.SplitHostPort(listenAddr); err != nil {
		rep.addErr("API_INVALID_LISTEN_ADDR", "api.listenAddr", fmt.Sprintf("invalid host:port %q: %v", listenAddr, err))
	}

	useTLS := api != nil && (api.TLS || strings.TrimSpace(api.CertFile) != "" || strings.TrimSpace(api.KeyFile) != "")
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	rep.Summary.APIURL = scheme + "://" + listenAddr
	rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{Component: "api.listenAddr", Protocol: "tcp", Addr: listenAddr})

	isLoopback := isLoopbackAddrStr(listenAddr)
	if isLoopback {
		rep.Summary.APIScope = "loopback"
	} else {
		rep.Summary.APIScope = "non-loopback"
	}

	var authMethods []string
	if api != nil {
		u := strings.TrimSpace(api.Username)
		p := strings.TrimSpace(api.Password)
		if (u != "" && p == "") || (u == "" && p != "") {
			rep.addErr("API_INCOMPLETE_AUTH", "api.username/password", "api.username and api.password must both be set together")
		} else if u != "" && p != "" {
			algo, hErr := pcrypto.ValidateSecretFormat(p)
			if hErr != nil {
				rep.addErr("API_INVALID_SECRET_HASH", "api.password", hErr.Error())
			} else {
				authMethods = append(authMethods, "login/basic("+algo+")")
				if algo == pcrypto.SecretAlgoPlain || algo == pcrypto.SecretAlgoSHA256 {
					rep.addSuggest("API_PASSWORD_HASH_RECOMMENDED", "api.password", "consider hashing api.password with 'nexxara config hash --algo argon2id' to avoid storing plaintext/weak hashes on disk")
				}
			}
		}
		if bt := strings.TrimSpace(api.BearerToken); bt != "" {
			algo, hErr := pcrypto.ValidateSecretFormat(bt)
			if hErr != nil {
				rep.addErr("API_INVALID_SECRET_HASH", "api.bearerToken", hErr.Error())
			} else {
				authMethods = append(authMethods, "bearerToken("+algo+")")
				if !isLoopback && algo == pcrypto.SecretAlgoPlain {
					rep.addSuggest("API_TOKEN_HASH_RECOMMENDED", "api.bearerToken", "consider hashing api.bearerToken with 'nexxara config hash --algo sha256'")
				}
			}
		}
		rep.Summary.MetricsPublic = api.MetricsPublic
		if api.SessionTTLMinutes > 0 {
			rep.Summary.SessionTTLMin = api.SessionTTLMinutes
		} else if len(authMethods) > 0 {
			rep.Summary.SessionTTLMin = 720
		}
		rep.Summary.SessionIdleMin = api.SessionIdleMinutes
	}
	if len(authMethods) == 0 {
		authMethods = []string{"none"}
	}
	rep.Summary.APIAuth = authMethods

	hasAuth := len(authMethods) > 0 && authMethods[0] != "none"
	allowNoAuth := api != nil && api.AllowInsecureNoAuth
	if !isLoopback && !hasAuth && !allowNoAuth {
		rep.addErr("API_NON_LOOPBACK_NO_AUTH", "api.listenAddr", fmt.Sprintf("non-loopback listenAddr %q refuses to start without api.username/password or api.bearerToken", listenAddr))
	} else if !hasAuth && allowNoAuth {
		rep.addWarn("API_ALLOW_INSECURE_NO_AUTH", "api.allowInsecureNoAuth", "unauthenticated API access is explicitly enabled (allowInsecureNoAuth: true)")
	} else if !hasAuth {
		rep.addSuggest("API_NO_AUTH_LOOPBACK", "api", "no API auth configured (allowed on loopback only); consider setting api.username/password or api.bearerToken")
	}
	if !isLoopback && hasAuth && !useTLS {
		rep.addSuggest("API_NON_LOOPBACK_PLAIN_HTTP", "api.tls", "management API listens on non-loopback without TLS; enable api.tls or put behind an HTTPS reverse proxy")
	}
	if !isLoopback && hasAuth && (api == nil || api.SessionIdleMinutes <= 0) {
		rep.addSuggest("API_SUGGEST_IDLE_TIMEOUT", "api.sessionIdleMinutes", "consider setting api.sessionIdleMinutes (e.g. 60) to revoke idle sessions automatically")
	}

	if useTLS {
		certFile := strings.TrimSpace(api.CertFile)
		keyFile := strings.TrimSpace(api.KeyFile)
		if certFile == "" || keyFile == "" {
			rep.addErr("API_TLS_MISSING_FILES", "api.certFile/keyFile", "api.tls is enabled but api.certFile or api.keyFile is empty")
		} else if checkDisk {
			checkOptionalFileExists(rep, wsDir, "api.certFile", certFile, false)
			checkOptionalFileExists(rep, wsDir, "api.keyFile", keyFile, false)
		}
	}
}

func checkManagerClusterSection(rep *managerCheckReport, mc *model.ManagerConfig, wsDir string, extSet map[string]bool, checkDisk bool) {
	cl := mc.Cluster
	if cl == nil || !cl.Enable {
		return
	}
	if !extSet["cluster"] {
		rep.addErr("EXT_NOT_COMPILED", "cluster.enable", "cluster.enable is true, but this binary was compiled without the 'cluster' extension")
	}
	tier := strings.ToLower(strings.TrimSpace(string(cl.Tier)))
	if tier == "" {
		tier = string(model.ClusterTierMember)
	}
	switch model.ClusterTier(tier) {
	case model.ClusterTierSeed, model.ClusterTierMember, model.ClusterTierLeaf:
	default:
		rep.addErr("CLUSTER_INVALID_TIER", "cluster.tier", fmt.Sprintf("invalid cluster.tier %q (expected seed, member, or leaf)", cl.Tier))
	}
	if strings.TrimSpace(cl.ClusterName) == "" {
		rep.addErr("CLUSTER_NAME_REQUIRED", "cluster.clusterName", "cluster.clusterName is required when cluster.enable is true")
	}

	// Load mutable runtime/cluster.yaml when present so check validates effective runtime values.
	var effRT model.ClusterRuntimeConfig
	if checkDisk && wsDir != "" {
		rtRel := model.RuntimeRelPath("cluster.yaml")
		if raw, exists, rerr := model.ReadWorkspaceFile(wsDir, rtRel); rerr != nil {
			rep.addErr("CLUSTER_RUNTIME_READ", rtRel, rerr.Error())
		} else if exists && len(bytes.TrimSpace(raw)) > 0 {
			var diskRT model.ClusterRuntimeConfig
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if derr := dec.Decode(&diskRT); derr != nil {
				rep.addErr("CLUSTER_RUNTIME_INVALID", rtRel, derr.Error())
			} else {
				effRT = diskRT
			}
		}
	}

	reach := strings.ToLower(strings.TrimSpace(effRT.Reachability))
	if reach != "" && reach != "public" && reach != "nat" && reach != "outbound_only" {
		rep.addErr("CLUSTER_INVALID_REACHABILITY", "runtime/cluster.yaml:reachability", fmt.Sprintf("invalid runtime/cluster.yaml reachability %q (expected public, nat, or outbound_only)", effRT.Reachability))
	}
	vis := strings.ToLower(strings.TrimSpace(effRT.Visibility))
	if vis != "" && vis != "none" && vis != "summary" && vis != "instances" {
		rep.addErr("CLUSTER_INVALID_VISIBILITY", "runtime/cluster.yaml:visibility", fmt.Sprintf("invalid runtime/cluster.yaml visibility %q (expected none, summary, or instances)", effRT.Visibility))
	}
	if tier == string(model.ClusterTierLeaf) {
		if (cl.Capabilities != nil && ((cl.Capabilities.Signal != nil && cl.Capabilities.Signal.Enable) ||
			(cl.Capabilities.Relay != nil && cl.Capabilities.Relay.Enable))) ||
			(effRT.Hop != nil && effRT.Hop.Enable) {
			rep.addErr("CLUSTER_LEAF_FORBIDDEN_CAPABILITIES", "cluster.capabilities", "leaf tier peers cannot enable infrastructure capabilities")
		}
		if len(cl.Listen) > 0 {
			rep.addWarn("CLUSTER_LEAF_LISTEN_ADDR", "cluster.listen", "leaf tier peers normally leave cluster.listen empty")
		}
	}
	if tier == string(model.ClusterTierSeed) && len(cl.Listen) == 0 {
		rep.addWarn("CLUSTER_SEED_NO_LISTEN", "cluster.listen", "seed tier peer has no cluster.listen; other peers will not be able to dial it")
	}
	if (tier == string(model.ClusterTierMember) || tier == string(model.ClusterTierLeaf)) && len(effRT.Seeds) == 0 {
		rep.addWarn("CLUSTER_NO_SEEDS", "runtime/cluster.yaml:seeds", fmt.Sprintf("%s peer has no seeds configured in runtime/cluster.yaml", tier))
	}

	var inheritedHost string
	if len(cl.Listen) > 0 {
		resolved, lastHost, rerr := model.ResolveListenEndpoints(cl.Listen, "")
		if rerr != nil {
			rep.addErr("CLUSTER_INVALID_LISTEN", "cluster.listen", rerr.Error())
		} else {
			inheritedHost = lastHost
			for i, item := range resolved {
				proto := item.Listen.Scheme
				if proto == "ws" || proto == "wss" {
					proto = "tcp"
				}
				rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{
					Component: fmt.Sprintf("cluster.listen[%d]", i),
					Protocol:  proto,
					Addr:      item.Listen.HostPort(),
				})
				if item.WildcardNoAdvertise {
					rep.addWarn("CLUSTER_WILDCARD_NO_ADVERTISE", fmt.Sprintf("cluster.listen[%d].advertise", i),
						fmt.Sprintf("wildcard bind %q has no advertise host; peers cannot reach this endpoint remotely", item.Listen.String()))
				}
			}
		}
	}
	if cl.Capabilities != nil {
		if cl.Capabilities.Signal != nil && len(cl.Capabilities.Signal.AuxProbe) > 0 {
			auxRes, _, aerr := model.ResolveListenEndpoints(cl.Capabilities.Signal.AuxProbe, inheritedHost)
			if aerr != nil {
				rep.addErr("CLUSTER_INVALID_AUX_PROBE", "cluster.capabilities.signal.auxProbe", aerr.Error())
			} else {
				for i, item := range auxRes {
					rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{
						Component: fmt.Sprintf("cluster.auxProbe[%d]", i),
						Protocol:  item.Listen.Scheme,
						Addr:      item.Listen.HostPort(),
					})
				}
			}
		}
		if cl.Capabilities.Relay != nil && len(cl.Capabilities.Relay.Listen) > 0 {
			relRes, _, rerr := model.ResolveListenEndpoints(cl.Capabilities.Relay.Listen, inheritedHost)
			if rerr != nil {
				rep.addErr("CLUSTER_INVALID_RELAY_LISTEN", "cluster.capabilities.relay.listen", rerr.Error())
			} else {
				for i, item := range relRes {
					rep.Summary.Listeners = append(rep.Summary.Listeners, checkListenerEntry{
						Component: fmt.Sprintf("cluster.relay.listen[%d]", i),
						Protocol:  item.Listen.Scheme,
						Addr:      item.Listen.HostPort(),
					})
				}
			}
		}
	}
	if effRT.TrustAdminCert != nil && *effRT.TrustAdminCert {
		rep.addWarn("CLUSTER_TRUST_ADMIN_CERT", "runtime/cluster.yaml:trustAdminCert", "Tier-3 trustAdminCert is enabled in runtime/cluster.yaml (Cluster CA admin certs bypass per-node Step-Up credentials)")
	}

	effID := mc.EffectiveIdentity()
	hasPKI := effID != nil && strings.TrimSpace(effID.CACertPath) != "" && strings.TrimSpace(effID.CertPath) != ""
	hasToken := effID != nil && strings.TrimSpace(effID.ClusterToken) != ""
	if !hasPKI && !hasToken {
		rep.addWarn("CLUSTER_NO_AUTH", "cluster", "neither Cluster CA PKI (caCertPath+certPath) nor dev clusterToken is configured")
	}
	var derivedInfra []string
	if cl.Capabilities != nil {
		if cl.Capabilities.Signal != nil && cl.Capabilities.Signal.Enable {
			derivedInfra = append(derivedInfra, model.ClusterInfraSignal)
		}
		if cl.Capabilities.Relay != nil && cl.Capabilities.Relay.Enable {
			derivedInfra = append(derivedInfra, model.ClusterInfraRelay)
		}
	}
	if effRT.Hop != nil && effRT.Hop.Enable {
		derivedInfra = append(derivedInfra, model.ClusterInfraHop)
	}

	if checkDisk && effID != nil {
		if strings.TrimSpace(effID.CACertPath) != "" {
			checkOptionalFileExists(rep, wsDir, "identity.caCertPath", effID.CACertPath, true)
		}
		if strings.TrimSpace(effID.CertPath) != "" {
			checkOptionalFileExists(rep, wsDir, "identity.certPath", effID.CertPath, true)
			if strings.TrimSpace(effID.KeyPath) != "" {
				checkOptionalFileExists(rep, wsDir, "identity.keyPath", effID.KeyPath, true)
			}
		}
		if strings.TrimSpace(effID.CRLPath) != "" && wsDir != "" {
			if _, err := model.ResolvePathInWorkspace(wsDir, effID.CRLPath); err != nil {
				rep.addErr("PATH_OUTSIDE_WORKSPACE", "identity.crlPath", fmt.Sprintf("path %q escapes workspace %q: %v", effID.CRLPath, wsDir, err))
			}
		}
		if strings.TrimSpace(effID.CAKeyPath) != "" {
			checkOptionalFileExists(rep, wsDir, "identity.caKeyPath", effID.CAKeyPath, true)
		}
		if hasPKI {
			checkClusterPKIAuthorization(rep, wsDir, effID, tier, derivedInfra)
		}
	}

	parts := []string{fmt.Sprintf("tier=%s", tier)}
	if cl.ClusterName != "" {
		parts = append(parts, "name="+cl.ClusterName)
	}
	if len(derivedInfra) > 0 {
		parts = append(parts, "infra="+strings.Join(derivedInfra, ","))
	}
	if len(effRT.Exports) > 0 {
		ex := make([]string, 0, len(effRT.Exports))
		for _, e := range effRT.Exports {
			ex = append(ex, string(e.Kind)+":"+e.Name)
		}
		parts = append(parts, "exports="+strings.Join(ex, ","))
	}
	if len(cl.Listen) > 0 {
		parts = append(parts, "listen="+cl.Listen[0].Addr)
	}
	rep.Summary.Modules["cluster"] = "on (" + strings.Join(parts, ", ") + ")"
}
