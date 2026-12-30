package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestConfigCheck_ValidStandaloneAndStructuredJSON(t *testing.T) {
	wsDir := t.TempDir()
	if out, err := runCLI(t, i18n.LangEN, "init", wsDir, "--listen", "127.0.0.1:15202"); err != nil {
		t.Fatalf("init failed: %v\n%s", err, out)
	}

	// Pass directory directly (auto-resolves manager.yaml).
	zhOut, err := runCLI(t, i18n.LangZH, "config", "check", wsDir)
	if err != nil {
		t.Fatalf("config check (ZH) failed: %v\n%s", err, zhOut)
	}
	for _, want := range []string{"配置生效预览", "standalone", "http://127.0.0.1:15202", "配置检查通过"} {
		if !strings.Contains(zhOut, want) {
			t.Fatalf("expected ZH check output to contain %q, got:\n%s", want, zhOut)
		}
	}

	// Structured JSON output for automation / external TUI and CLI clients.
	jsonOut, err := runCLI(t, i18n.LangEN, "-o", "json", "config", "check", "-c", filepath.Join(wsDir, "manager.yaml"))
	if err != nil {
		t.Fatalf("config check -o json failed: %v\n%s", err, jsonOut)
	}
	var rep managerCheckReport
	if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
		t.Fatalf("unmarshal check JSON: %v\n%s", err, jsonOut)
	}
	if !rep.OK || rep.Summary.NodeRole != "standalone" || rep.Summary.APIURL != "http://127.0.0.1:15202" {
		t.Fatalf("unexpected check report: %+v", rep)
	}
}

func TestConfigCheck_RejectsUnknownFieldsAndWrongTag(t *testing.T) {
	dir := t.TempDir()

	// Typo: listen_addr instead of listenAddr must be rejected strictly.
	typoPath := filepath.Join(dir, "typo.yaml")
	typoYAML := `_nexxara: manager
localDir: .
linkMode: 0
api:
  listen_addr: 127.0.0.1:5202
`
	if err := os.WriteFile(typoPath, []byte(typoYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, i18n.LangEN, "config", "check", "-c", typoPath)
	if err == nil {
		t.Fatalf("expected unknown field listen_addr to fail, got:\n%s", out)
	}
	if !strings.Contains(out, "SCHEMA_INVALID") || !strings.Contains(out, "listen_addr") {
		t.Fatalf("expected SCHEMA_INVALID mentioning listen_addr, got:\n%s", out)
	}

	// Wrong _nexxara tag.
	badTagPath := filepath.Join(dir, "badtag.yaml")
	if err := os.WriteFile(badTagPath, []byte("_nexxara: service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, i18n.LangEN, "config", "check", "-c", badTagPath); err == nil {
		t.Fatal("expected wrong _nexxara tag to fail")
	}
}

func TestConfigCheck_SecurityTLSAndPortCollision(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "manager.yaml")
	badYAML := `_nexxara: manager
localDir: .
linkMode: 0
api:
  listenAddr: 0.0.0.0:18080
  tls: true
cluster:
  enable: true
  clusterName: prod
  tier: seed
  listen:
    - addr: tcp://0.0.0.0:18080
      advertise: seed.example.com:18080
`
	if err := os.WriteFile(cfgPath, []byte(badYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := checkManagerConfigFile(context.Background(), cfgPath)
	if rep.OK {
		t.Fatal("expected check to fail on non-loopback no-auth + missing TLS files + port collision")
	}
	hasCode := func(list []checkDiagnostic, code string) bool {
		for _, d := range list {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	for _, wantErr := range []string{"API_NON_LOOPBACK_NO_AUTH", "API_TLS_MISSING_FILES", "PORT_COLLISION"} {
		if !hasCode(rep.Errors, wantErr) {
			t.Fatalf("expected error %q, got errors=%+v", wantErr, rep.Errors)
		}
	}

	// Also verify wide-permission warning when secrets are present on Unix.
	if runtime.GOOS != "windows" {
		secPath := filepath.Join(dir, "wide-perms.yaml")
		if err := os.WriteFile(secPath, []byte("_nexxara: manager\nlocalDir: .\napi:\n  bearerToken: secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		secRep := checkManagerConfigFile(context.Background(), secPath)
		if !hasCode(secRep.Warnings, "FILE_PERMS_WIDE") {
			t.Fatalf("expected FILE_PERMS_WIDE warning for 0644 secret config, got warnings=%+v", secRep.Warnings)
		}
	}
}

func TestConfigCheck_ClusterAndAdmissionRules(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "manager.yaml")
	badYAML := `_nexxara: manager
localDir: .
linkMode: 0
api:
  listenAddr: 127.0.0.1:5202
  bearerToken: tok
identity:
  caCertPath: ../../etc/passwd
cluster:
  enable: true
  tier: leaf
  capabilities:
    signal:
      enable: true
admission:
  enable: true
  mode: allowlist
`
	if err := os.WriteFile(cfgPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := checkManagerConfigFile(context.Background(), cfgPath)
	if rep.OK {
		t.Fatal("expected check to fail on invalid cluster/identity config")
	}
	hasCode := func(list []checkDiagnostic, code string) bool {
		for _, d := range list {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	for _, wantErr := range []string{
		"CLUSTER_NAME_REQUIRED",
		"CLUSTER_LEAF_FORBIDDEN_CAPABILITIES",
		"PATH_OUTSIDE_WORKSPACE",
	} {
		if !hasCode(rep.Errors, wantErr) {
			t.Fatalf("expected error %q, got errors=%+v", wantErr, rep.Errors)
		}
	}
	if !hasCode(rep.Warnings, "ADMISSION_EMPTY_ALLOWLIST") {
		t.Fatalf("expected ADMISSION_EMPTY_ALLOWLIST warning, got warnings=%+v", rep.Warnings)
	}

	// Verify immutable manager.yaml strictly rejects mutable runtime cluster fields (e.g. seeds/acls/infra).
	legacyPath := filepath.Join(t.TempDir(), "manager.yaml")
	if err := os.WriteFile(legacyPath, []byte("_nexxara: manager\ncluster:\n  enable: true\n  clusterName: x\n  seeds: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyRep := checkManagerConfigFile(context.Background(), legacyPath)
	if legacyRep.OK || !hasCode(legacyRep.Errors, "SCHEMA_INVALID") {
		t.Fatalf("expected strict manager.yaml check to reject mutable cluster.seeds with SCHEMA_INVALID, got %+v", legacyRep.Errors)
	}
}

func TestConfigTemplate_AllRolesStrictlyValid(t *testing.T) {
	for _, role := range []string{"standalone", "seed", "member", "leaf", "full"} {
		t.Run(role, func(t *testing.T) {
			out, err := runCLI(t, i18n.LangEN, "config", "template", role)
			if err != nil {
				t.Fatalf("config template %s failed: %v\n%s", role, err, out)
			}
			mc, err := decodeManagerConfigStrict([]byte(out), ".yaml")
			if err != nil {
				t.Fatalf("template %s failed strict decode: %v\n%s", role, err, out)
			}
			if mc.API == nil || mc.API.ListenAddr == "" {
				t.Fatalf("template %s missing api.listenAddr", role)
			}
		})
	}
}

func TestInitInteractiveWizardAndRoles(t *testing.T) {
	// 1. Non-interactive --role seed
	seedDir := t.TempDir()
	if out, err := runCLI(t, i18n.LangEN, "init", seedDir, "--role", "seed", "--listen", "127.0.0.1:5202"); err != nil {
		t.Fatalf("init --role seed failed: %v\n%s", err, out)
	}
	seedBytes, err := os.ReadFile(filepath.Join(seedDir, "manager.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	seedCfg, err := decodeManagerConfigStrict(seedBytes, ".yaml")
	if err != nil {
		t.Fatalf("seed manager.yaml failed strict decode: %v", err)
	}
	if seedCfg.Cluster == nil || !seedCfg.Cluster.Enable || seedCfg.Cluster.Tier != "seed" ||
		seedCfg.Identity == nil || seedCfg.Identity.CACertPath == "" ||
		len(seedCfg.Cluster.Listen) == 0 ||
		seedCfg.Cluster.Capabilities == nil || seedCfg.Cluster.Capabilities.Signal == nil || !seedCfg.Cluster.Capabilities.Signal.Enable {
		t.Fatalf("unexpected seed manager config: %+v", seedCfg)
	}

	// 1b. Non-interactive --role member defaults hop.enable to false.
	memberDir := t.TempDir()
	if out, err := runCLI(t, i18n.LangEN, "init", memberDir, "--role", "member", "--listen", "127.0.0.1:5202"); err != nil {
		t.Fatalf("init --role member failed: %v\n%s", err, out)
	}
	memberRT, err := os.ReadFile(filepath.Join(memberDir, "runtime", "cluster.yaml"))
	if err != nil {
		t.Fatalf("read member runtime/cluster.yaml: %v", err)
	}
	if !strings.Contains(string(memberRT), "hop:\n  enable: false") {
		t.Fatalf("expected non-interactive member init to default hop.enable=false, got:\n%s", string(memberRT))
	}

	// 2. Interactive wizard (-i) in ZH creating a member node with hashed password & preview confirmation.
	wizDir := t.TempDir()
	answers := strings.Join([]string{
		"3",                  // member
		"127.0.0.1:15202",    // api.listenAddr
		"opsadmin",           // username
		"MyStr0ngPass!",      // custom password
		"MyStr0ngPass!",      // confirm password
		"1",                  // store as argon2id hash
		"",                   // auto-generate bearerToken
		"mesh-hk",            // clusterName
		"hk-exit-01",         // nodeName
		"seed.hk.local:8443", // seedAddr
		"outbound_only",      // reachability
		"",                   // hop (default false)
		"hk-bgp",             // export egress
		"none",               // preset
		"y",                  // confirm write
	}, "\n") + "\n"

	i18n.Set(i18n.LangZH)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(answers))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "zh", "init", wizDir, "-i"})
	if err := root.Execute(); err != nil {
		t.Fatalf("init -i failed: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{"Nexxara 工作区配置向导", "配置生效预览", "cluster:member", "http://127.0.0.1:15202", "argon2id"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected interactive init output to contain %q, got:\n%s", want, got)
		}
	}
	mgrBytes, err := os.ReadFile(filepath.Join(wizDir, "manager.yaml"))
	if err != nil {
		t.Fatalf("expected manager.yaml to be written: %v", err)
	}
	mc, err := decodeManagerConfigStrict(mgrBytes, ".yaml")
	if err != nil {
		t.Fatalf("wizard-generated manager.yaml failed strict decode: %v\n%s", err, string(mgrBytes))
	}
	if mc.API.Username != "opsadmin" || !strings.HasPrefix(mc.API.Password, "argon2id:$argon2id$") || mc.Cluster.ClusterName != "mesh-hk" || mc.Cluster.NodeName != "hk-exit-01" {
		t.Fatalf("unexpected wizard manager config: %+v", mc)
	}
	wizRT, err := os.ReadFile(filepath.Join(wizDir, "runtime", "cluster.yaml"))
	if err != nil {
		t.Fatalf("read wizard runtime/cluster.yaml: %v", err)
	}
	if !strings.Contains(string(wizRT), "hop:\n  enable: false") {
		t.Fatalf("expected interactive member init default hop.enable=false, got:\n%s", string(wizRT))
	}

	// 3. Interactive wizard opting into hop prints --infra hop reminder and writes hop.enable: true.
	hopDir := t.TempDir()
	hopAnswers := strings.Join([]string{
		"3",               // member
		"127.0.0.1:15203", // api.listenAddr
		"opsadmin",        // username
		"",                // auto password
		"",                // auto bearerToken
		"mesh-hk",         // clusterName
		"hk-hop-01",       // nodeName
		"seed.hk.local:5203",
		"outbound_only",
		"y", // opt-in hop
		"hk-bgp",
		"none",
		"y",
	}, "\n") + "\n"
	i18n.Set(i18n.LangEN)
	hopRoot := newRootCmd()
	var hopOut strings.Builder
	hopRoot.SetIn(strings.NewReader(hopAnswers))
	hopRoot.SetOut(&hopOut)
	hopRoot.SetErr(&hopOut)
	hopRoot.SetArgs([]string{"--lang", "en", "init", hopDir, "-i"})
	if err := hopRoot.Execute(); err != nil {
		t.Fatalf("init -i (hop=y) failed: %v\n%s", err, hopOut.String())
	}
	if !strings.Contains(hopOut.String(), "--infra hop") {
		t.Fatalf("expected --infra hop hint in output, got:\n%s", hopOut.String())
	}
	hopRT, err := os.ReadFile(filepath.Join(hopDir, "runtime", "cluster.yaml"))
	if err != nil {
		t.Fatalf("read hop runtime/cluster.yaml: %v", err)
	}
	if !strings.Contains(string(hopRT), "hop:\n  enable: true") {
		t.Fatalf("expected hop.enable=true when opted in, got:\n%s", string(hopRT))
	}
}

func TestConfigCheck_ClusterPKIAuthorization(t *testing.T) {
	hasCode := func(list []checkDiagnostic, code string) bool {
		for _, d := range list {
			if d.Code == code {
				return true
			}
		}
		return false
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "runtime"), 0o750); err != nil {
		t.Fatal(err)
	}

	ca, err := identity.GenerateCA("check-mesh", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.SaveCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")); err != nil {
		t.Fatal(err)
	}
	nodeID, err := identity.LoadOrCreate(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	// Sign a member cert WITHOUT hop authorization.
	certPEM, _, err := ca.SignNodeCert(nodeID.PublicKey, "edge-1", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := `_nexxara: manager
localDir: .
linkMode: 0
api:
  listenAddr: 127.0.0.1:5202
  bearerToken: secret
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
cluster:
  enable: true
  clusterName: check-mesh
  nodeName: edge-1
  tier: member
`
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	rtPath := filepath.Join(dir, "runtime", "cluster.yaml")
	if err := os.WriteFile(rtPath, []byte("reachability: outbound_only\nhop:\n  enable: true\nseeds:\n  - name: seed-1\n    addrs:\n      - tcp://127.0.0.1:5203\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Unauthorized hop.enable in runtime/cluster.yaml must fail preflight with CLUSTER_CERT_INFRA_UNAUTHORIZED.
	out, cliErr := runCLI(t, i18n.LangEN, "config", "check", "-c", mgrPath)
	if cliErr == nil {
		t.Fatalf("expected config check CLI to exit non-zero on unauthorized hop, got:\n%s", out)
	}
	if !strings.Contains(out, "CLUSTER_CERT_INFRA_UNAUTHORIZED") {
		t.Fatalf("expected CLUSTER_CERT_INFRA_UNAUTHORIZED in CLI output, got:\n%s", out)
	}

	// 2. Disabling hop.enable makes preflight pass cleanly.
	if err := os.WriteFile(rtPath, []byte("reachability: outbound_only\nhop:\n  enable: false\nseeds:\n  - name: seed-1\n    addrs:\n      - tcp://127.0.0.1:5203\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := checkManagerConfigFile(context.Background(), mgrPath); !rep.OK {
		t.Fatalf("expected config check to pass when hop.enable=false, got errors=%+v", rep.Errors)
	}

	// 3. Mismatched node.key must fail with CLUSTER_KEY_CERT_MISMATCH.
	otherID, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := otherID.Save(filepath.Join(dir, "node.key")); err != nil {
		t.Fatal(err)
	}
	if rep := checkManagerConfigFile(context.Background(), mgrPath); rep.OK || !hasCode(rep.Errors, "CLUSTER_KEY_CERT_MISMATCH") {
		t.Fatalf("expected CLUSTER_KEY_CERT_MISMATCH, got ok=%v errors=%+v", rep.OK, rep.Errors)
	}

	// 4. Invalid PEM in node.key must fail with CLUSTER_KEY_INVALID.
	if err := os.WriteFile(filepath.Join(dir, "node.key"), []byte("-----BEGIN PRIVATE KEY-----\nnot-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := checkManagerConfigFile(context.Background(), mgrPath); rep.OK || !hasCode(rep.Errors, "CLUSTER_KEY_INVALID") {
		t.Fatalf("expected CLUSTER_KEY_INVALID, got ok=%v errors=%+v", rep.OK, rep.Errors)
	}
	// Restore matching node.key.
	if err := nodeID.Save(filepath.Join(dir, "node.key")); err != nil {
		t.Fatal(err)
	}

	// 5. Tier mismatch (cert is leaf, manager.yaml says member) must fail with CLUSTER_CERT_TIER_MISMATCH.
	leafCertPEM, _, err := ca.SignNodeCert(nodeID.PublicKey, "edge-1", identity.TierLeaf, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := checkManagerConfigFile(context.Background(), mgrPath); rep.OK || !hasCode(rep.Errors, "CLUSTER_CERT_TIER_MISMATCH") {
		t.Fatalf("expected CLUSTER_CERT_TIER_MISMATCH, got ok=%v errors=%+v", rep.OK, rep.Errors)
	}

	// 6. Cert signed by a different CA must fail with CLUSTER_CERT_INVALID.
	otherCA, err := identity.GenerateCA("other-mesh", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	untrustedCert, _, err := otherCA.SignNodeCert(nodeID.PublicKey, "edge-1", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), untrustedCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := checkManagerConfigFile(context.Background(), mgrPath); rep.OK || !hasCode(rep.Errors, "CLUSTER_CERT_INVALID") {
		t.Fatalf("expected CLUSTER_CERT_INVALID, got ok=%v errors=%+v", rep.OK, rep.Errors)
	}
}

func TestConfigValidateLocalIncludesManagerYAML(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manager.yaml"), []byte("_nexxara: manager\napi:\n  bad_typo_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, i18n.LangEN, "config", "validate", "--local", dir)
	if err == nil {
		t.Fatalf("expected config validate --local to catch manager.yaml typo, got:\n%s", out)
	}
	if !strings.Contains(out, "bad_typo_key") {
		t.Fatalf("expected bad_typo_key in validate output, got:\n%s", out)
	}
}
