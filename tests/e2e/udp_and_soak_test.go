package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func startUDPEchoServer(t *testing.T, prefix string) (int, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP([]byte(prefix+string(buf[:n])), addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, func() { _ = conn.Close() }
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

// TestE2E_UDP_OverNexxaraTransport validates live UDP datagram forwarding
// (e.g. DNS / game / QUIC workloads) through Xray dokodemo-door(UDP) -> VLESS -> nexxara.
func TestE2E_UDP_OverNexxaraTransport(t *testing.T) {
	const userID = "99999999-aaaa-bbbb-cccc-dddddddddddd"
	udpEchoPort, stopUDPEcho := startUDPEchoServer(t, "UDP-OK:")
	defer stopUDPEcho()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("udp-c1", mesh)
	_ = reg.Replace("udp-c2", mesh)
	defer reg.Unregister("udp-c1")
	defer reg.Unregister("udp-c2")

	// Exit C2: VLESS over nexxara -> freedom (handles both TCP and UDP).
	startNativeXray(t, "udp-exit-c2", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "vless-in",
			"protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": userID}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":         "nexxara",
				"nexxaraSettings": map[string]any{"endpoint": "mesh"},
			},
		}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}, map[string]string{"mesh": "udp-c2"})

	entryUDPPort := freeUDPPort(t)
	startNativeXray(t, "udp-entry-direct", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "udp-in",
			"protocol": "dokodemo-door",
			"listen":   "127.0.0.1",
			"port":     entryUDPPort,
			"settings": map[string]any{
				"address": "127.0.0.1",
				"port":    udpEchoPort,
				"network": "udp",
			},
		}},
		"outbounds": []any{map[string]any{
			"tag":      "to-c2",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": "udp.exit.internal",
					"port":    443,
					"users":   []any{map[string]any{"id": userID, "encryption": "none"}},
				}},
			},
			"streamSettings": map[string]any{
				"network": "nexxara",
				"nexxaraSettings": map[string]any{
					"endpoint": "mesh",
					"target":   "udp-c2",
					"mode":     "hybrid",
				},
			},
		}},
	}, map[string]string{"mesh": "udp-c1"})

	uconn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: entryUDPPort})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer uconn.Close()
	_ = uconn.SetDeadline(time.Now().Add(8 * time.Second))

	buf := make([]byte, 1024)
	for i := 0; i < 8; i++ {
		msg := fmt.Sprintf("udp-direct-pkt-%d", i)
		if _, err := uconn.Write([]byte(msg)); err != nil {
			t.Fatalf("udp write %d: %v", i, err)
		}
		n, err := uconn.Read(buf)
		if err != nil {
			t.Fatalf("udp read %d: %v", i, err)
		}
		if string(buf[:n]) != "UDP-OK:"+msg {
			t.Fatalf("udp reply %d mismatch: got %q", i, string(buf[:n]))
		}
	}
}

// TestE2E_SDK_NetworkChangeHook_And_API verifies Wi-Fi <-> 4G/5G roaming notifications across
// Go SDK (Node.NotifyNetworkChange), JSON bridge (NotifyNetworkChangeJSON), and REST API
// (POST /api/v1/node/network-change).
func TestE2E_SDK_NetworkChangeHook_And_API(t *testing.T) {
	var hookCalls atomic.Int32
	unreg := kernel.DefaultRegistry().RegisterNetworkChangeHook("e2e-roam-probe", func() {
		hookCalls.Add(1)
	})
	defer unreg()

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	opts := sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "roam-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	}
	optsRaw, _ := json.Marshal(opts)
	startRespRaw, err := sdk.StartNodeJSON(string(optsRaw))
	if err != nil {
		t.Fatalf("StartNodeJSON: %v", err)
	}
	var startResp sdk.StartResponseJSON
	if err := json.Unmarshal([]byte(startRespRaw), &startResp); err != nil {
		t.Fatal(err)
	}
	defer sdk.StopNode(startResp.HandleID)

	// 1. JSON bridge notification.
	resJSON, err := sdk.NotifyNetworkChangeJSON(startResp.HandleID)
	if err != nil {
		t.Fatalf("NotifyNetworkChangeJSON: %v", err)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(resJSON), &res); err != nil || res["ok"] != true {
		t.Fatalf("unexpected NotifyNetworkChangeJSON response: %s", resJSON)
	}

	// 2. REST API POST /api/v1/node/network-change.
	req, _ := http.NewRequest(http.MethodPost, "http://"+startResp.Info.Addr+"/api/v1/node/network-change", nil)
	req.Header.Set("Authorization", "Bearer roam-tok")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/node/network-change: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
	}

	if hookCalls.Load() < 2 {
		t.Fatalf("expected at least 2 network-change hook invocations, got %d", hookCalls.Load())
	}
}

// TestE2E_FastSoak_ReloadAndConcurrentLeakGuard runs an accelerated soak test (default 2s, or
// configurable via NEXXARA_SOAK_DURATION=24h for long-haul runs) exercising concurrent streams
// and repeated instance hot-reloads while asserting zero leaks and bounded memory/goroutines.
//
// Optional environment controls for long-haul runs:
//   - NEXXARA_SOAK_DURATION: total duration (default "2s", e.g. "24h")
//   - NEXXARA_SOAK_REPORT_INTERVAL: periodic progress log interval (defaults to "1m" when duration >= 1m)
//   - NEXXARA_SOAK_RELOAD_INTERVAL: periodic live reload interval (defaults to "30m" when duration >= 1h, else 2 reloads)
//   - NEXXARA_SOAK_MAX_HEAP_MB: optional memory safety circuit breaker (aborts early if post-GC HeapAlloc exceeds threshold)
func TestE2E_FastSoak_ReloadAndConcurrentLeakGuard(t *testing.T) {
	soakDur := 2 * time.Second
	if raw := os.Getenv("NEXXARA_SOAK_DURATION"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			soakDur = d
		}
	}
	var reportInterval time.Duration
	if raw := os.Getenv("NEXXARA_SOAK_REPORT_INTERVAL"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			reportInterval = d
		}
	} else if soakDur >= time.Minute {
		reportInterval = time.Minute
	}
	var reloadInterval time.Duration
	if raw := os.Getenv("NEXXARA_SOAK_RELOAD_INTERVAL"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			reloadInterval = d
		}
	} else if soakDur >= time.Hour {
		reloadInterval = 30 * time.Minute
	}
	var maxHeapMB uint64
	if raw := os.Getenv("NEXXARA_SOAK_MAX_HEAP_MB"); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil && v > 0 {
			maxHeapMB = v
		}
	}

	echoPort, stopEcho := startTaggedEchoTCP(t, "SOAK:")
	defer stopEcho()

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	socksPort := freePort(t)

	svcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: soak-node
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: %d
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: error
    access: none
  policy:
    levels:
      "0":
        uplinkOnly: 1
        downlinkOnly: 1
`, socksPort)
	if err := os.WriteFile(filepath.Join(dir, "service", "soak.yaml"), []byte(svcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer node.Stop()

	// Wait until SOCKS5 listener is up, then snapshot baseline goroutines & memory.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()
	var baseMS runtime.MemStats
	runtime.ReadMemStats(&baseMS)

	startedAt := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), soakDur)
	defer cancel()

	var (
		okStreams   atomic.Int64
		errStreams  atomic.Int64
		reloadCount atomic.Int64
		peakHeapB   atomic.Uint64
		heapTripped atomic.Bool
		tripMsg     atomic.Value
	)
	peakHeapB.Store(baseMS.HeapAlloc)

	if reportInterval > 0 {
		t.Logf("[soak start] duration=%s reportInterval=%s reloadInterval=%s maxHeapMB=%d baseGoroutines=%d baseHeap=%.1fMB",
			soakDur, reportInterval, reloadInterval, maxHeapMB, baseGoroutines, float64(baseMS.HeapAlloc)/(1024*1024))
	}

	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
			if err != nil {
				return
			}
			for ctx.Err() == nil {
				c, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
				if err != nil {
					errStreams.Add(1)
					time.Sleep(20 * time.Millisecond)
					continue
				}
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				msg := fmt.Sprintf("w%d-%d", id, okStreams.Load())
				_, werr := c.Write([]byte(msg))
				buf := make([]byte, 128)
				n, rerr := c.Read(buf)
				_ = c.Close()
				if werr == nil && rerr == nil && string(buf[:n]) == "SOAK:"+msg {
					okStreams.Add(1)
				} else {
					errStreams.Add(1)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}(w)
	}

	// Periodic progress heartbeat + optional memory circuit breaker for long-haul safety.
	if reportInterval > 0 || maxHeapMB > 0 {
		tickDur := reportInterval
		if tickDur <= 0 {
			tickDur = 15 * time.Second
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(tickDur)
			defer ticker.Stop()
			prevStreams := int64(0)
			prevTime := startedAt
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					if ms.HeapAlloc > peakHeapB.Load() {
						peakHeapB.Store(ms.HeapAlloc)
					}
					curStreams := okStreams.Load()
					dt := now.Sub(prevTime).Seconds()
					rate := 0.0
					if dt > 0 {
						rate = float64(curStreams-prevStreams) / dt
					}
					prevStreams = curStreams
					prevTime = now
					g := runtime.NumGoroutine()
					heapMB := float64(ms.HeapAlloc) / (1024 * 1024)
					inuseMB := float64(ms.HeapInuse) / (1024 * 1024)
					sysMB := float64(ms.Sys) / (1024 * 1024)
					if reportInterval > 0 {
						t.Logf("[soak %s] elapsed=%s streams=%d (%.1f/s) errs=%d reloads=%d goroutines=%d (delta=%+d) heapAlloc=%.1fMB heapInuse=%.1fMB sys=%.1fMB",
							now.Format("15:04:05"), now.Sub(startedAt).Truncate(time.Second),
							curStreams, rate, errStreams.Load(), reloadCount.Load(),
							g, g-baseGoroutines, heapMB, inuseMB, sysMB)
					}
					if maxHeapMB > 0 && ms.HeapAlloc > maxHeapMB*1024*1024 {
						// Confirm retained heap after GC before tripping the circuit breaker.
						runtime.GC()
						runtime.ReadMemStats(&ms)
						if ms.HeapAlloc > maxHeapMB*1024*1024 {
							tripMsg.Store(fmt.Sprintf("memory circuit breaker tripped: post-GC heapAlloc=%.1fMB exceeds limit=%dMB",
								float64(ms.HeapAlloc)/(1024*1024), maxHeapMB))
							heapTripped.Store(true)
							cancel()
							return
						}
					}
				}
			}
		}()
	}

	// Trigger live reloads during soak to ensure reload leaves no leaked goroutines.
	if reloadInterval > 0 {
		reloadTicker := time.NewTicker(reloadInterval)
		defer reloadTicker.Stop()
	reloadLoop:
		for {
			select {
			case <-ctx.Done():
				break reloadLoop
			case <-reloadTicker.C:
				_ = node.Reload()
				reloadCount.Add(1)
			}
		}
	} else {
		for i := 0; i < 2 && ctx.Err() == nil; i++ {
			timer := time.NewTimer(soakDur / 3)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
				_ = node.Reload()
				reloadCount.Add(1)
			}
		}
	}
	wg.Wait()

	if heapTripped.Load() {
		t.Fatalf("%v", tripMsg.Load())
	}

	if okStreams.Load() < 50 {
		t.Fatalf("expected >=50 successful soak streams during %s, got %d", soakDur, okStreams.Load())
	}

	// Wait up to 3s for Xray's 1s uplinkOnly/downlinkOnly connection timers to reap cleanly.
	var afterGoroutines, delta int
	var endMS runtime.MemStats
	settleDeadline := time.Now().Add(3 * time.Second)
	for {
		runtime.GC()
		afterGoroutines = runtime.NumGoroutine()
		delta = afterGoroutines - baseGoroutines
		runtime.ReadMemStats(&endMS)
		if delta <= 25 || time.Now().After(settleDeadline) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Logf("Soak complete (%s): streams=%d errs=%d reloads=%d goroutines=%d->%d (delta=%+d) heapAlloc=%.1fMB peakHeap=%.1fMB",
		soakDur, okStreams.Load(), errStreams.Load(), reloadCount.Load(),
		baseGoroutines, afterGoroutines, delta,
		float64(endMS.HeapAlloc)/(1024*1024), float64(peakHeapB.Load())/(1024*1024))
	if delta > 25 {
		t.Fatalf("potential goroutine leak detected: base=%d after=%d delta=%d", baseGoroutines, afterGoroutines, delta)
	}
}
