package control

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

type fakeManagerRPCServer struct {
	ctx     context.Context
	started chan struct{}
}

// Serve simulates the blocking serve loop of a manager RPC server.
func (f *fakeManagerRPCServer) Serve(net.Listener) error {
	close(f.started)
	<-f.ctx.Done()
	return nil
}

// AddReverseRpcHandler records a mock reverse RPC handler registration.
func (f *fakeManagerRPCServer) AddReverseRpcHandler(string, rpcutil.ReverseRpcHandler) error {
	return nil
}

// AddRpcHandler records a mock RPC handler registration.
func (f *fakeManagerRPCServer) AddRpcHandler(string, rpcutil.RpcHandler) error {
	return nil
}

// AddStreamHandler records a mock stream handler registration.
func (f *fakeManagerRPCServer) AddStreamHandler(string, rpcutil.StreamHandler) error {
	return nil
}

// Close simulates shutting down the mock RPC server.
func (f *fakeManagerRPCServer) Close() error {
	return nil
}

// TestManagerServeLoadsWithoutFixedDelay verifies that manager startup loads immediately without fixed sleeps.
func TestManagerServeLoadsWithoutFixedDelay(t *testing.T) {
	root := t.TempDir()
	ed := editor.Init(root)
	err := ed.Reload()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cl := context.WithCancelCause(context.Background())
	defer cl(model.ErrManagerClosed)
	rpcServer := &fakeManagerRPCServer{
		ctx:     ctx,
		started: make(chan struct{}),
	}
	m := &Manager{
		ctx:          ctx,
		cl:           cl,
		localDir:     root,
		linkMode:     linkTypeProcess,
		xAddr:        netutil.NewNetAddr("tcp", "127.0.0.1:0"),
		rpcServer:    rpcServer,
		l:            logger.Init(model.Project + "_Manager"),
		Editor:       ed,
		sessionCount: map[string]uint64{},
		linkCount:    map[string]uint64{},
	}
	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		errCh <- m.Serve()
	}()

	select {
	case <-rpcServer.started:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("manager rpc server did not start in time")
	}

	loaded := false
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		m.linkMux.Lock()
		loaded = m.linkList != nil
		m.linkMux.Unlock()
		if loaded {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !loaded {
		t.Fatalf("manager load did not finish quickly, elapsed=%s", time.Since(start))
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("manager startup took too long: %s", elapsed)
	}

	_ = m.Close()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve error = %v, want %v", err, context.Canceled)
		}
	case <-time.After(time.Second):
		t.Fatal("manager Serve did not return after close")
	}
}

// TestManagerServeBuiltinSkipsInternalTCPListener verifies that linkMode=0 (builtin)
// never binds an internal TCP listener even if ManagerConfig.Addr points to an occupied port.
func TestManagerServeBuiltinSkipsInternalTCPListener(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupied.Close()

	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir: root,
		Addr:     occupied.Addr().String(),
		Key:      "0123456789abcdef0123456789abcdef",
		LinkMode: uint8(linkTypeBuiltin),
	})
	if err != nil {
		t.Fatalf("NewManager builtin: %v", err)
	}
	if m.rpcServer != nil {
		t.Fatal("expected nil internal rpcServer in builtin linkMode=0")
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- m.Serve()
	}()

	var view *model.ManagerView
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		v, vErr := m.ManageView()
		if vErr == nil {
			view = v
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if view == nil {
		t.Fatal("builtin manager did not become ready in time")
	}
	if view.WorkAddress != "in-process" {
		t.Fatalf("WorkAddress = %q, want %q", view.WorkAddress, "in-process")
	}

	_ = m.Close()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, model.ErrManagerClosed) {
			t.Fatalf("unexpected builtin Serve exit error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("builtin Serve did not exit after Close")
	}
}

// TestManagerServeProcessModeBindsLoopback verifies that linkMode=1 (process) binds an ephemeral loopback RPC port by default.
func TestManagerServeProcessModeBindsLoopback(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m, err := NewManager(ctx, &model.ManagerConfig{
		LocalDir: root,
		Key:      "0123456789abcdef0123456789abcdef",
		LinkMode: uint8(linkTypeProcess),
	})
	if err != nil {
		t.Fatalf("NewManager process: %v", err)
	}
	if m.rpcServer == nil {
		t.Fatal("expected non-nil internal rpcServer in process linkMode=1")
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- m.Serve()
	}()

	var view *model.ManagerView
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		v, vErr := m.ManageView()
		if vErr == nil && v.WorkAddress != "" && v.WorkAddress != "127.0.0.1:0" {
			view = v
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if view == nil {
		t.Fatal("process manager did not bind internal RPC port in time")
	}
	if view.WorkAddress == "in-process" {
		t.Fatalf("process mode WorkAddress should be a TCP address, got %q", view.WorkAddress)
	}
	if _, _, splitErr := net.SplitHostPort(view.WorkAddress); splitErr != nil {
		t.Fatalf("expected valid host:port WorkAddress, got %q: %v", view.WorkAddress, splitErr)
	}

	_ = m.Close()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, model.ErrManagerClosed) {
			t.Fatalf("unexpected process Serve exit error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("process Serve did not exit after Close")
	}
}
