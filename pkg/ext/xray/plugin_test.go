package xray_test

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"

	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
)

func freeTCPPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

// TestXrayEngine_ConcurrentServeMonitorTransportStatusAndClose directly exercises the
// xrayEngine lifecycle under -race to ensure Serve, Monitor, TransportStatus, and Close
// can execute concurrently without data races or panics.
func TestXrayEngine_ConcurrentServeMonitorTransportStatusAndClose(t *testing.T) {
	reg := kernel.DefaultRegistry()
	port := freeTCPPort(t)
	cfg := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: "xray-race-unit",
		Engine:     model.EngineXray,
		Inbounds: []map[string]any{{
			"tag":      "socks-in",
			"protocol": "socks",
			"listen":   "127.0.0.1",
			"port":     port,
			"settings": map[string]any{"udp": true},
		}},
		Outbounds: []map[string]any{{
			"tag":      "direct",
			"protocol": "freedom",
		}},
	}

	for round := range 15 {
		ctx, cancel := context.WithCancel(context.Background())
		eng, err := reg.NewEngine(ctx, fmt.Sprintf("xray-race-%d", round), cfg)
		if err != nil {
			cancel()
			t.Fatalf("round %d NewEngine: %v", round, err)
		}

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_ = eng.Serve()
		}()
		go func() {
			defer wg.Done()
			for range 5 {
				_, _ = eng.Monitor()
				time.Sleep(time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			for range 5 {
				_ = eng.TransportStatus()
				time.Sleep(time.Millisecond)
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(2 * time.Millisecond)
			_ = eng.Close()
			cancel()
		}()
		wg.Wait()
	}
}

func TestXrayExtensionRegistrations(t *testing.T) {
	reg := kernel.DefaultRegistry()
	if !reg.HasExtension("xray") {
		t.Fatalf("expected xray extension registered")
	}
	for _, kind := range []string{"reality_x25519", "wireguard"} {
		res, ok, err := reg.GenerateKey(kind, model.KeygenRequest{Type: kind})
		if err != nil || !ok || res == nil || res.PrivateKey == "" || res.PublicKey == "" {
			t.Fatalf("GenerateKey(%q) failed: ok=%v res=%+v err=%v", kind, ok, res, err)
		}
	}
	if len(reg.Templates()) == 0 {
		t.Fatalf("expected xray templates registered")
	}
}
