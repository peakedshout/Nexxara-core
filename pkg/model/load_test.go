package model

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSaveConfigTBytesWithoutExtKeepsYamlDefault verifies extension inference
// for extension-less saves stays aligned with the YAML default used by edit flow.
func TestSaveConfigTBytesWithoutExtKeepsYamlDefault(t *testing.T) {
	dir := t.TempDir()
	pathNoExt := filepath.Join(dir, "service", "demo")
	err := os.MkdirAll(filepath.Dir(pathNoExt), os.ModePerm)
	if err != nil {
		t.Fatal(err)
	}
	bs := []byte("_nexxara: service\nenable: false\n")
	err = SaveConfigTBytes[ServiceConfig](pathNoExt, bs)
	if err != nil {
		t.Fatalf("SaveConfigTBytes error = %v", err)
	}
	if _, err = os.Stat(pathNoExt + ".yaml"); err != nil {
		t.Fatalf("expected yaml output file, stat error = %v", err)
	}
	if _, err = os.Stat(pathNoExt + ".json"); err == nil {
		t.Fatal("unexpected json output file for default yaml save")
	}
}

// TestLoadConfigReportsTagMismatch verifies tag mismatch errors carry expected context.
func TestLoadConfigReportsTagMismatch(t *testing.T) {
	var cfg ServiceConfig
	err := LoadConfig(context.Background(), []byte("_nexxara: inbound\nenable: false\n"), &cfg)
	if err == nil {
		t.Fatal("LoadConfig unexpectedly succeeded")
	}
	msg := err.Error()
	if !strings.Contains(msg, "expected \"service\"") || !strings.Contains(msg, "got inbound") {
		t.Fatalf("LoadConfig error = %q, want expected/got tag context", msg)
	}
}

// TestOutputReportsSupportedFormats verifies output errors mention supported formats.
func TestOutputReportsSupportedFormats(t *testing.T) {
	_, err := Output(&ServiceConfig{}, "ini")
	if err == nil {
		t.Fatal("Output unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "json/yaml/toml") {
		t.Fatalf("Output error = %q, want supported formats", err.Error())
	}
}

// TestServiceCheckoutRejectsNestedXrayPipelineAndMissingBounds verifies unified top-level validation.
func TestServiceCheckoutRejectsNestedXrayPipelineAndMissingBounds(t *testing.T) {
	nested := &ServiceConfig{
		Engine: EngineXray,
		Xray: map[string]any{
			"inbounds": []any{map[string]any{"tag": "socks-in", "protocol": "socks"}},
		},
	}
	if err := nested.Checkout(context.Background()); err == nil || !strings.Contains(err.Error(), "top level") {
		t.Fatalf("expected error rejecting xray.inbounds, got %v", err)
	}

	missingOut := &ServiceConfig{
		Engine: EngineXray,
		Inbounds: []map[string]any{
			{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 10808},
		},
	}
	if err := missingOut.Checkout(context.Background()); err == nil || !strings.Contains(err.Error(), "outbound") {
		t.Fatalf("expected missing outbound error, got %v", err)
	}
}

// TestLoadConfigJSONYAMLTOML verifies direct encoding/json, yaml/v4, and go-toml/v2 decoding.
func TestLoadConfigJSONYAMLTOML(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "json", raw: `{"_nexxara":"service","enable":false,"instanceId":"id-json"}`},
		{name: "yaml", raw: "_nexxara: service\nenable: false\ninstanceId: id-yaml\n"},
		{name: "toml", raw: "_nexxara = \"service\"\nenable = false\ninstanceId = \"id-toml\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg ServiceConfig
			if err := LoadConfigOnly([]byte(tc.raw), &cfg); err != nil {
				t.Fatalf("LoadConfigOnly(%s) error = %v", tc.name, err)
			}
			if cfg.InstanceID != "id-"+tc.name {
				t.Fatalf("InstanceID = %q, want %q", cfg.InstanceID, "id-"+tc.name)
			}
			out, err := Output(&cfg, tc.name)
			if err != nil {
				t.Fatalf("Output(%s) error = %v", tc.name, err)
			}
			var roundTrip ServiceConfig
			if err := LoadConfigOnly(out, &roundTrip); err != nil {
				t.Fatalf("roundTrip LoadConfigOnly(%s) error = %v\nout:\n%s", tc.name, err, string(out))
			}
			if roundTrip.InstanceID != cfg.InstanceID {
				t.Fatalf("roundTrip InstanceID = %q, want %q", roundTrip.InstanceID, cfg.InstanceID)
			}
		})
	}
}

func TestServiceConfigCheckout_RejectsLogFileOutsideWorkspace(t *testing.T) {
	wsDir := t.TempDir()
	ctx := SetBaseDirContext(context.Background(), wsDir)

	for _, badPath := range []string{"../escape.log", "/tmp/outside-nexxara.log", "service/../../etc/passwd"} {
		cfg := &ServiceConfig{
			ConfigTag: ConfigTagService,
			Enable:    true,
			Engine:    EngineForward,
			Inbounds:  []map[string]any{{"tag": "in1", "protocol": "listen", "listen": "127.0.0.1:18080"}},
			Outbounds: []map[string]any{{"tag": "out1", "protocol": "cluster", "target": "peer:demo"}},
			Logger:    &LoggerConfig{LogFile: badPath, Clear: true},
		}
		if err := cfg.Checkout(ctx); err == nil {
			t.Fatalf("expected Checkout to reject out-of-workspace logger.logFile %q", badPath)
		}
	}

	okCfg := &ServiceConfig{
		ConfigTag: ConfigTagService,
		Enable:    true,
		Engine:    EngineForward,
		Inbounds:  []map[string]any{{"tag": "in1", "protocol": "listen", "listen": "127.0.0.1:18080"}},
		Outbounds: []map[string]any{{"tag": "out1", "protocol": "cluster", "target": "peer:demo"}},
		Logger:    &LoggerConfig{LogFile: "logs/service.log"},
	}
	if err := okCfg.Checkout(ctx); err != nil {
		t.Fatalf("expected in-workspace logger.logFile to pass Checkout, got %v", err)
	}
}

func TestClusterMuxConfig_ProfilesNegotiationAndDisable(t *testing.T) {
	// 1. Nil defaults to low-overhead "balanced".
	def := ResolveClusterMuxConfig(nil)
	if def.Disabled || def.SmuxMaxStreams != 8 || def.QuicMaxStreams != 32 || def.StreamBufferKB != 1024 || def.SessionBufferKB != 4096 {
		t.Fatalf("unexpected balanced default: %+v", def)
	}

	low := ResolveClusterMuxConfig(&ClusterMuxConfig{Profile: "low"})
	high := ResolveClusterMuxConfig(&ClusterMuxConfig{Profile: "high"})
	disabledFalse := false
	dis := ResolveClusterMuxConfig(&ClusterMuxConfig{Enable: &disabledFalse, Profile: "high"})
	if !dis.Disabled || dis.SmuxMaxStreams != 1 || dis.QuicMaxStreams != 1 {
		t.Fatalf("expected enable:false to disable mux regardless of profile, got %+v", dis)
	}

	// 2. 2-party Direct/P2P negotiation: high + high stays high; high + low yields low.
	p2pHigh := NegotiateClusterMux(&high, &high)
	if p2pHigh.Disabled || p2pHigh.SmuxMaxStreams != 32 || p2pHigh.QuicMaxStreams != 128 || p2pHigh.StreamBufferKB != 4096 || p2pHigh.SessionBufferKB != 16384 {
		t.Fatalf("expected 2-party high+high to stay high, got %+v", p2pHigh)
	}
	p2pMixed := NegotiateClusterMux(&high, &low)
	if p2pMixed.Disabled || p2pMixed.SmuxMaxStreams != 4 || p2pMixed.QuicMaxStreams != 16 || p2pMixed.StreamBufferKB != 512 || p2pMixed.SessionBufferKB != 2048 {
		t.Fatalf("expected 2-party high+low to take min (low), got %+v", p2pMixed)
	}

	// 3. 3-party Relay negotiation: A(high) + Relay(low) + C(high) -> capped to Relay(low).
	relayCapped := NegotiateClusterMux(&high, &low, &high)
	if relayCapped.Disabled || relayCapped.SmuxMaxStreams != 4 || relayCapped.SessionBufferKB != 2048 {
		t.Fatalf("expected 3-party relay to cap at Relay's low limit, got %+v", relayCapped)
	}

	// 4. Any party disabling mux disables mux for that path (e.g. Relay disables mux while A & C stay high).
	relayDisabled := NegotiateClusterMux(&high, &dis, &high)
	if !relayDisabled.Disabled || relayDisabled.SmuxMaxStreams != 1 || relayDisabled.QuicMaxStreams != 1 {
		t.Fatalf("expected any disabled participant to disable mux, got %+v", relayDisabled)
	}
}
