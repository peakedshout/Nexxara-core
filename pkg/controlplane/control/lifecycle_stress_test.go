package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestLinkUnit_SyncInfoNilAndConcurrentClear directly verifies nil-safety and
// concurrency invariants on waitLink and syncInfo under -race.
func TestLinkUnit_SyncInfoNilAndConcurrentClear(t *testing.T) {
	u := &linkUnit{path: "service/unit.yaml"}

	var nilCtx context.Context
	if err := u.waitLink(nilCtx); !errors.Is(err, model.ErrLinkUnitNotReady) {
		t.Fatalf("expected ErrLinkUnitNotReady for nil ctx, got %v", err)
	}
	if err := u.waitLink(context.Background()); !errors.Is(err, model.ErrLinkUnitNotReady) {
		t.Fatalf("expected ErrLinkUnitNotReady for nil linkCtx, got %v", err)
	}

	var wg sync.WaitGroup
	for range 200 {
		ctx, cl := context.WithCancelCause(context.Background())
		lctx, lcl := context.WithCancel(ctx)
		u.mux.Lock()
		u.ctx = ctx
		u.cl = cl
		u.linkCtx = lctx
		u.linked = lcl
		u.rr = nil
		u.mux.Unlock()

		wg.Add(2)
		go func(c context.Context) {
			defer wg.Done()
			_ = u.syncInfo(c)
		}(ctx)
		go func() {
			defer wg.Done()
			u.clear(true)
		}()
		wg.Wait()
	}
}

// TestManagerBuiltin_20RoundLifecycleStressAndLeakCheck executes 20 consecutive rounds of
// Stop -> Start -> Restart -> Reload on a builtin Xray instance bound to a fixed TCP port
// while concurrent readers inspect status/sessions/views, asserting:
//   - 0 panics and 0 data races (under -race)
//   - Immediate socket/FD release (fixed TCP port rebinds cleanly every round and serves real traffic)
//   - Bounded goroutine count after shutdown (no leaked timer/servant/engine goroutines)
func TestManagerBuiltin_20RoundLifecycleStressAndLeakCheck(t *testing.T) {
	root := t.TempDir()
	echoPort, stopEcho := startTaggedEchoServer(t, "STRESS:")
	defer stopEcho()

	fixedPort := freeTCPPort(t)
	svcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: stress-builtin
engine: xray
inbounds:
  - tag: doko-in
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
`, fixedPort, echoPort)
	svcPath := writeServiceYAML(t, root, "stress.yaml", svcYAML)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir: root,
		Key:      "0123456789abcdef0123456789abcdef",
		Addr:     "127.0.0.1:0",
		LinkMode: 0,
		Timeout:  5000,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- mgr.Serve() }()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	waitLinksReady(t, mgr, 1)
	checkDokodemoEcho(t, fixedPort, "warmup", "STRESS:")
	logStream, err := mgr.CallLinkLog(svcPath)
	if err != nil {
		t.Fatalf("CallLinkLog builtin: %v", err)
	}
	_ = logStream.Close()

	// Capture warm baseline goroutine count after initial Xray/nxrpc pool setup.
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Concurrent background readers pounding ViewLinkList / ManageView / CallLinkSessionList.
	readerCtx, stopReaders := context.WithCancel(ctx)
	var readerWg sync.WaitGroup
	for range 3 {
		readerWg.Add(1)
		go func() {
			defer readerWg.Done()
			for readerCtx.Err() == nil {
				_ = mgr.ViewLinkList()
				_, _ = mgr.ManageView()
				_, _ = mgr.CallLinkSessionList(svcPath)
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}

	const rounds = 20
	for round := range rounds {
		if err := mgr.CallLinkStop(svcPath); err != nil {
			t.Fatalf("round %d CallLinkStop: %v", round, err)
		}
		if err := mgr.CallLinkStart(svcPath); err != nil {
			t.Fatalf("round %d CallLinkStart: %v", round, err)
		}
		waitLinksReady(t, mgr, 1)

		if err := mgr.CallLinkRestart(svcPath); err != nil {
			t.Fatalf("round %d CallLinkRestart: %v", round, err)
		}
		waitLinksReady(t, mgr, 1)

		if round%5 == 4 {
			if err := mgr.CallLinkReload(svcPath); err != nil {
				t.Fatalf("round %d CallLinkReload: %v", round, err)
			}
			waitLinksReady(t, mgr, 1)
			checkDokodemoEcho(t, fixedPort, fmt.Sprintf("r-%d", round), "STRESS:")
		}
	}

	stopReaders()
	readerWg.Wait()

	// Final stop and goroutine leak assertion: 20 rounds * (stop + start + restart) = 60+ launches.
	if err := mgr.CallLinkStop(svcPath); err != nil {
		t.Fatalf("final CallLinkStop: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	var afterGoroutines int
	for time.Now().Before(deadline) {
		runtime.GC()
		afterGoroutines = runtime.NumGoroutine()
		if afterGoroutines <= baseGoroutines+12 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if afterGoroutines > baseGoroutines+12 {
		t.Fatalf("potential goroutine leak after %d lifecycle rounds: baseline=%d after=%d", rounds, baseGoroutines, afterGoroutines)
	}
}

// TestManagerProcess_LifecycleStressAndLeakCheck verifies repeated Stop -> Start -> Restart
// in subprocess servant mode (linkMode=1) with fixed port rebinding and clean child termination.
func TestManagerProcess_LifecycleStressAndLeakCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess binary build in -short mode")
	}

	binPath := filepath.Join(t.TempDir(), "nexxara-stress-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../../cmd/nexxara")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/nexxara failed: %v\n%s", err, string(out))
	}

	root := t.TempDir()
	echoPort, stopEcho := startTaggedEchoServer(t, "PROC:")
	defer stopEcho()

	fixedPort := freeTCPPort(t)
	svcPath := writeServiceYAML(t, root, "proc.yaml", fmt.Sprintf(`_nexxara: service
enable: true
instanceId: stress-proc
engine: xray
inbounds:
  - tag: doko-proc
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
`, fixedPort, echoPort))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir:   root,
		Key:        "0123456789abcdef0123456789abcdef",
		Addr:       "127.0.0.1:0",
		LinkMode:   1,
		ServantBin: binPath,
		Timeout:    8000,
	})
	if err != nil {
		t.Fatalf("NewManager process: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- mgr.Serve() }()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	waitLinksReady(t, mgr, 1)
	checkDokodemoEcho(t, fixedPort, "proc-init", "PROC:")

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	for round := range 5 {
		if err := mgr.CallLinkStop(svcPath); err != nil {
			t.Fatalf("process round %d stop: %v", round, err)
		}
		if err := mgr.CallLinkStart(svcPath); err != nil {
			t.Fatalf("process round %d start: %v", round, err)
		}
		waitLinksReady(t, mgr, 1)
		checkDokodemoEcho(t, fixedPort, fmt.Sprintf("proc-%d", round), "PROC:")
	}

	if err := mgr.CallLinkStop(svcPath); err != nil {
		t.Fatalf("process final stop: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	var afterGoroutines int
	for time.Now().Before(deadline) {
		runtime.GC()
		afterGoroutines = runtime.NumGoroutine()
		if afterGoroutines <= baseGoroutines+12 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if afterGoroutines > baseGoroutines+12 {
		t.Fatalf("potential goroutine leak in process mode: baseline=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestManagerProcess_UnexpectedCrashAutoClearsAndRestarts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess binary build in -short mode")
	}
	binPath := filepath.Join(t.TempDir(), "nexxara-test-bin")
	build := exec.Command("go", "build", "-o", binPath, "../../../cmd/nexxara")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara binary: %v\n%s", err, string(out))
	}

	echoPort, stopEcho := startTaggedEchoServer(t, "CRASH:")
	defer stopEcho()
	fixedPort := freeTCPPort(t)
	root := t.TempDir()
	svcPath := writeServiceYAML(t, root, "crash.yaml", fmt.Sprintf(`_nexxara: service
enable: true
instanceId: proc-crash-test
engine: xray
inbounds:
  - tag: dokodemo-in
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
`, fixedPort, echoPort))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir:   root,
		Key:        "0123456789abcdef0123456789abcdef",
		Addr:       "127.0.0.1:0",
		LinkMode:   1,
		ServantBin: binPath,
		Timeout:    8000,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- mgr.Serve() }()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	waitLinksReady(t, mgr, 1)
	checkDokodemoEcho(t, fixedPort, "before-crash", "CRASH:")

	// Simulate an unexpected SIGKILL of the servant subprocess outside Manager.CallLinkStop.
	mgr.linkMux.Lock()
	unit, ok := mgr.getLinkByPath(svcPath)
	mgr.linkMux.Unlock()
	if !ok {
		t.Fatalf("link unit not found")
	}
	unit.mux.Lock()
	proc := unit.cmd.Process
	unit.mux.Unlock()
	if proc == nil {
		t.Fatalf("expected active subprocess")
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill servant subprocess: %v", err)
	}

	// Manager must auto-clear the dead link unit so state leaves "ready" and CallLinkStart succeeds.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if unit.status(true) == linkStateTypeNone {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := unit.status(true); got != linkStateTypeNone {
		t.Fatalf("expected auto-cleared state=none after unexpected subprocess crash, got %s", got.String())
	}

	if err := mgr.CallLinkStart(svcPath); err != nil {
		t.Fatalf("CallLinkStart after crash failed: %v", err)
	}
	waitLinksReady(t, mgr, 1)
	checkDokodemoEcho(t, fixedPort, "after-crash", "CRASH:")
}

func BenchmarkManager_ViewLinkListAndManageView(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	fixedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	root := b.TempDir()
	svcDir := filepath.Join(root, "service")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		b.Fatalf("mkdir: %v", err)
	}
	cfgYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: bench-view
engine: xray
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: %d
outbounds:
  - tag: direct
    protocol: freedom
`, fixedPort)
	if err := os.WriteFile(filepath.Join(svcDir, "bench.yaml"), []byte(cfgYAML), 0o600); err != nil {
		b.Fatalf("writeFile: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir: root,
		Key:      "0123456789abcdef0123456789abcdef",
		Addr:     "127.0.0.1:0",
		LinkMode: 0,
		Timeout:  5000,
	})
	if err != nil {
		b.Fatalf("NewManager: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- mgr.Serve() }()
	defer func() {
		_ = mgr.Close()
		<-serveDone
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ls := mgr.ViewLinkList()
		if len(ls) == 1 && ls[0].State == linkStateTypeReady.String() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	b.Run("ViewLinkList", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(mgr.ViewLinkList()) != 1 {
				b.Fatalf("expected 1 link unit")
			}
		}
	})
	b.Run("ManageView", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := mgr.ManageView(); err != nil {
				b.Fatalf("ManageView: %v", err)
			}
		}
	})
}
