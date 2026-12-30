package control

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	_ "github.com/peakedshout/Nexxara-core/pkg/ext/nxrpc"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func init() {
	pcrypto.RegisterAll()
}

func freeTCPPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func startTaggedEchoServer(t *testing.T, prefix string) (uint32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startTaggedEchoServer: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, rErr := c.Read(buf)
				if rErr != nil || n == 0 {
					return
				}
				_, _ = c.Write([]byte(prefix))
				_, _ = c.Write(buf[:n])
			}(conn)
		}
	}()
	return uint32(ln.Addr().(*net.TCPAddr).Port), func() { _ = ln.Close() }
}

func writeServiceYAML(t *testing.T, root, name, content string) string {
	t.Helper()
	dir := filepath.Join(root, "service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return "service/" + name
}

func waitLinksReady(t *testing.T, m *Manager, expectedReady int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		ll := m.ViewLinkList()
		ready := 0
		for _, v := range ll {
			if v.State == "ready" {
				ready++
			}
		}
		if ready >= expectedReady {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d ready links, current=%+v", expectedReady, ll)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func checkDokodemoEcho(t *testing.T, port uint32, msg, wantPrefix string) {
	t.Helper()
	var conn net.Conn
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial dokodemo 127.0.0.1:%d: %v", port, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	want := []byte(wantPrefix + msg)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("readFull: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %q want %q", string(got), string(want))
	}
}

func TestManagerV2XrayBuiltinMultiInstanceHotReloadAndRollback(t *testing.T) {
	root := t.TempDir()
	echoA1, stopA1 := startTaggedEchoServer(t, "A1:")
	defer stopA1()
	echoA2, stopA2 := startTaggedEchoServer(t, "A2:")
	defer stopA2()
	echoB, stopB := startTaggedEchoServer(t, "B:")
	defer stopB()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	portA := freeTCPPort(t)
	portB := freeTCPPort(t)
	socksB := freeTCPPort(t)
	nxrpcPort := freeTCPPort(t)

	svcAYAML := func(targetPort uint32) string {
		return fmt.Sprintf(`_nexxara: service
enable: true
instanceId: inst-a
engine: xray
inbounds:
  - tag: doko-a
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: direct
    protocol: freedom
`, portA, targetPort)
	}

	svcBYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: inst-b
engine: xray
transports:
  - name: link-nxrpc
    type: nxrpc_forward
    key: 0123456789abcdef0123456789abcdef
    networks:
      - network: tcp
        address: 127.0.0.1:%d
inbounds:
  - tag: doko-b
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
  - tag: socks-b
    protocol: socks
    listen: 127.0.0.1
    port: %d
outbounds:
  - tag: direct
    protocol: freedom
`, nxrpcPort, portB, echoB, socksB)

	pathA := writeServiceYAML(t, root, "a.yaml", svcAYAML(echoA1))
	pathB := writeServiceYAML(t, root, "b.yaml", svcBYAML)

	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir: root,
		Key:      "0123456789abcdef0123456789abcdef",
		Addr:     "127.0.0.1:0",
		LinkMode: uint8(linkTypeBuiltin),
		Timeout:  5000,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- mgr.Serve()
	}()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	waitLinksReady(t, mgr, 2)

	// Verify both embedded Xray instances forward live traffic concurrently.
	checkDokodemoEcho(t, portA, "hello-a1", "A1:")
	checkDokodemoEcho(t, portB, "hello-b1", "B:")

	// Also verify multi-inbound Socks5 on instance B.
	sd, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksB), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("SOCKS5: %v", err)
	}
	sc, err := sd.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoB))
	if err != nil {
		t.Fatalf("SOCKS5 dial: %v", err)
	}
	_, _ = sc.Write([]byte("via-socks"))
	got := make([]byte, len("B:via-socks"))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("SOCKS5 read: %v", err)
	}
	_ = sc.Close()
	if string(got) != "B:via-socks" {
		t.Fatalf("SOCKS5 mismatch: %q", string(got))
	}

	// Wait one sync tick so Manager aggregates Xray traffic stats & transport status.
	deadline := time.Now().Add(4 * time.Second)
	var sawTraffic, sawTransport bool
	for time.Now().Before(deadline) {
		ll := mgr.ViewLinkList()
		for _, v := range ll {
			if v.Engine != model.EngineXray {
				t.Fatalf("expected engine=xray for %s, got %q", v.Path, v.Engine)
			}
			if v.InMonitor != nil && (v.InMonitor.RCount > 0 || v.InMonitor.WCount > 0) {
				sawTraffic = true
			}
			if v.Path == pathB && len(v.Transports) == 1 && v.Transports[0].Name == "link-nxrpc" {
				sawTransport = true
			}
		}
		if sawTraffic && sawTransport {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawTraffic {
		t.Fatalf("expected non-zero Xray traffic counters in ViewLinkList")
	}
	if !sawTransport {
		t.Fatalf("expected tunnel transport status snapshot for %s", pathB)
	}

	mview, err := mgr.ManageView()
	if err != nil {
		t.Fatalf("ManageView: %v", err)
	}
	if mview.EngineCount[model.EngineXray] != 2 {
		t.Fatalf("expected EngineCount[xray]=2, got %+v", mview.EngineCount)
	}

	// Hot-reload ONLY instance A to point to echoA2; verify diff and live switch.
	writeServiceYAML(t, root, "a.yaml", svcAYAML(echoA2))
	if err := mgr.Editor.Reload(); err != nil {
		t.Fatalf("Editor.Reload: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Manager.Reload: %v", err)
	}
	waitLinksReady(t, mgr, 2)

	rview := mgr.ReloadView()
	var sawReloadA, sawUnchangedB bool
	for _, act := range rview.Actions {
		if act.Path == pathA && act.Action == "reload" && act.OK {
			sawReloadA = true
		}
		if act.Path == pathB && act.Action == "unchanged" && act.OK {
			sawUnchangedB = true
		}
	}
	if !sawReloadA || !sawUnchangedB {
		t.Fatalf("unexpected reload diff actions: %+v", rview.Actions)
	}
	checkDokodemoEcho(t, portA, "hello-a2", "A2:")

	// Rollback test: write invalid config to a.yaml and invoke LinkReload -> must fail AND keep old A2 running!
	badYAML := `_nexxara: service
enable: true
engine: xray
inbounds:
  - tag: broken
    protocol: nonexistent-proto
    listen: 127.0.0.1
    port: 1080
outbounds:
  - tag: direct
    protocol: freedom
`
	writeServiceYAML(t, root, "a.yaml", badYAML)
	if err := mgr.CallLinkReload(pathA); err == nil {
		t.Fatalf("expected CallLinkReload to fail on invalid config")
	}
	// Previous instance A2 must still be serving traffic untouched!
	checkDokodemoEcho(t, portA, "still-alive-after-bad-reload", "A2:")
}

func TestManagerV2XraySubprocessServantLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess binary build in -short mode")
	}

	// Build real naxxara binary into temp dir so subprocess servant mode runs genuine child processes.
	binPath := filepath.Join(t.TempDir(), "nexxara-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../../cmd/nexxara")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/nexxara failed: %v\n%s", err, string(out))
	}

	root := t.TempDir()
	echo1, stop1 := startTaggedEchoServer(t, "SUB1:")
	defer stop1()
	echo2, stop2 := startTaggedEchoServer(t, "SUB2:")
	defer stop2()

	port1 := freeTCPPort(t)
	port2 := freeTCPPort(t)

	path1 := writeServiceYAML(t, root, "sub1.yaml", fmt.Sprintf(`_nexxara: service
enable: true
instanceId: sub-1
engine: xray
inbounds:
  - tag: doko-1
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: direct
    protocol: freedom
`, port1, echo1))

	writeServiceYAML(t, root, "sub2.yaml", fmt.Sprintf(`_nexxara: service
enable: true
instanceId: sub-2
engine: xray
inbounds:
  - tag: doko-2
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: direct
    protocol: freedom
`, port2, echo2))

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir:   root,
		Key:        "fedcba9876543210fedcba9876543210",
		Addr:       "127.0.0.1:0",
		LinkMode:   uint8(linkTypeProcess),
		ServantBin: binPath,
		Timeout:    10000,
	})
	if err != nil {
		t.Fatalf("NewManager subprocess: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- mgr.Serve()
	}()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	waitLinksReady(t, mgr, 2)

	// Verify both isolated child Xray processes forward traffic cleanly.
	checkDokodemoEcho(t, port1, "ping-1", "SUB1:")
	checkDokodemoEcho(t, port2, "ping-2", "SUB2:")

	// Verify Manager sees subprocess command strings and xray engine metadata.
	ll := mgr.ViewLinkList()
	for _, v := range ll {
		if v.Cmd == "" {
			t.Fatalf("expected non-empty subprocess Cmd for %s", v.Path)
		}
		if v.Engine != model.EngineXray {
			t.Fatalf("expected engine=xray for subprocess %s, got %q", v.Path, v.Engine)
		}
	}

	// Verify single-instance stop & restart in subprocess mode without affecting instance 2.
	if err := mgr.CallLinkStop(path1); err != nil {
		t.Fatalf("CallLinkStop(%s): %v", path1, err)
	}
	checkDokodemoEcho(t, port2, "sub2-unaffected", "SUB2:")

	if err := mgr.CallLinkStart(path1); err != nil {
		t.Fatalf("CallLinkStart(%s): %v", path1, err)
	}
	waitLinksReady(t, mgr, 2)
	checkDokodemoEcho(t, port1, "restarted-1", "SUB1:")
}
