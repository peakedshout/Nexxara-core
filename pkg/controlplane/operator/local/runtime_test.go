package local

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator/remote"
)

// makeManagerConfig creates a minimal ManagerConfig for unit tests.
func makeManagerConfig(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"service", "inbound", "outbound", "router", "middleware"} {
		if err := os.MkdirAll(filepath.Join(root, dir), os.ModePerm); err != nil {
			t.Fatal(err)
		}
	}
	managerPath := filepath.Join(root, "manager.yaml")
	managerBS := []byte("_nexxara: manager\nlocalDir: " + root + "\naddr: 127.0.0.1:0\n")
	if err := os.WriteFile(managerPath, managerBS, 0666); err != nil {
		t.Fatal(err)
	}
	return root, managerPath
}

// TestLocalRuntimeManagerView verifies that local runtime starts and returns ManagerView.
func TestLocalRuntimeManagerView(t *testing.T) {
	root, managerPath := makeManagerConfig(t)
	b, err := New(context.Background(), managerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	time.Sleep(50 * time.Millisecond)
	view, err := b.ManagerView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.WorkDir != root {
		t.Fatalf("WorkDir = %q, want %q", view.WorkDir, root)
	}
}

// TestLocalRuntimeEndpoint verifies that local runtime exposes a reachable command endpoint.
func TestLocalRuntimeEndpoint(t *testing.T) {
	root, managerPath := makeManagerConfig(t)
	b, err := New(context.Background(), managerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ep, ok := b.Endpoint()
	if !ok {
		t.Fatal("Endpoint() reported unavailable")
	}
	if ep.Network == "" || ep.Address == "" {
		t.Fatalf("Endpoint() = %+v, want non-empty network/address", ep)
	}
	time.Sleep(50 * time.Millisecond)
	rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rctx = context.WithValue(rctx, command.Args, map[string]string{
		command.ArgNetwork: ep.Network,
		command.ArgAddress: ep.Address,
	})
	view, err := remote.New().ManagerView(rctx)
	if err != nil {
		t.Fatal(err)
	}
	if view.WorkDir != root {
		t.Fatalf("remote WorkDir = %q, want %q", view.WorkDir, root)
	}
}
