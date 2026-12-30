package kernel_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

type stubEngine struct{}

func (stubEngine) Serve() error { return nil }
func (stubEngine) Close() error { return nil }
func (stubEngine) Monitor() (nxcore.MonitorInfo, nxcore.MonitorInfo) {
	return nxcore.MonitorInfo{}, nxcore.MonitorInfo{}
}
func (stubEngine) SessionStatusCount() map[uint64]string        { return nil }
func (stubEngine) SessionView(uint64) *model.SessionView        { return nil }
func (stubEngine) TransportStatus() []model.TransportStatusView { return nil }

func TestKernelRegistryExtensionsAPIMountsMetricsGraphAndLifecycleRollback(t *testing.T) {
	reg := kernel.NewRegistry()

	// 1. Extensions & Features discovery.
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "zeta",
		Layer:        "ext",
		Capabilities: []string{"cap-z", "cap-shared"},
	})
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "alpha",
		Layer:        "layer3",
		Capabilities: []string{"cap-a", "cap-shared"},
	})
	exts := reg.Extensions()
	if len(exts) != 2 || exts[0].Name != "alpha" || exts[1].Name != "zeta" {
		t.Fatalf("expected sorted extensions [alpha, zeta], got %+v", exts)
	}
	if !reg.HasExtension("alpha") || reg.HasExtension("missing") {
		t.Fatalf("unexpected HasExtension result")
	}
	feats := strings.Join(reg.Features(), ",")
	for _, want := range []string{"rest-v1", "cap-a", "cap-z", "cap-shared"} {
		if !strings.Contains(feats, want) {
			t.Fatalf("expected feature %q in %q", want, feats)
		}
	}

	// 2. Engine & Transport registration + missing error messages.
	if _, err := reg.NewEngine(context.Background(), "id1", &model.ServiceConfig{Engine: "xray"}); err == nil {
		t.Fatalf("expected error for unregistered engine")
	}
	reg.RegisterEngine("xray", func(context.Context, string, *model.ServiceConfig) (kernel.Engine, error) {
		return stubEngine{}, nil
	})
	if eng, err := reg.NewEngine(context.Background(), "id1", &model.ServiceConfig{Engine: "xray"}); err != nil || eng == nil {
		t.Fatalf("expected registered xray engine, got eng=%v err=%v", eng, err)
	}
	if _, err := reg.BuildTransport(context.Background(), "id1", "", model.XrayTransportBackendConfig{Type: "tunnel"}); err == nil {
		t.Fatalf("expected error for unregistered transport")
	}
	reg.RegisterTransport("tunnel", func(context.Context, string, string, model.XrayTransportBackendConfig) (*kernel.ManagedTransport, error) {
		return &kernel.ManagedTransport{Name: "t1", Kind: "tunnel"}, nil
	})
	if mt, err := reg.BuildTransport(context.Background(), "id1", "", model.XrayTransportBackendConfig{Type: "tunnel"}); err != nil || mt.Kind != "tunnel" {
		t.Fatalf("expected registered tunnel transport, got mt=%+v err=%v", mt, err)
	}

	// 3. Longest-prefix + exact API mounts.
	noopHandler := func(kernel.HostContext, http.ResponseWriter, *http.Request, string) {}
	reg.RegisterAPIMount(kernel.APIMount{Extension: "base", Prefix: "/cluster", Handler: noopHandler})
	reg.RegisterAPIMount(kernel.APIMount{Extension: "sub", Prefix: "/cluster/special", Handler: noopHandler})
	reg.RegisterAPIMount(kernel.APIMount{Extension: "exact", Prefix: "/sessions", Exact: true, Handler: noopHandler})

	m, tail := reg.MatchAPIMount("/cluster/nodes/p1")
	if m == nil || m.Extension != "base" || tail != "/nodes/p1" {
		t.Fatalf("unexpected /cluster match: m=%+v tail=%q", m, tail)
	}
	m, tail = reg.MatchAPIMount("/cluster/special/item")
	if m == nil || m.Extension != "sub" || tail != "/item" {
		t.Fatalf("expected longest-prefix match 'sub', got m=%+v tail=%q", m, tail)
	}
	if m, _ = reg.MatchAPIMount("/sessions"); m == nil || m.Extension != "exact" {
		t.Fatalf("expected exact /sessions match, got %+v", m)
	}
	if m, _ = reg.MatchAPIMount("/sessions/extra"); m != nil {
		t.Fatalf("expected exact mount not to match /sessions/extra, got %+v", m)
	}

	// 4. Metrics providers & Graph contributors (deterministic order).
	reg.RegisterMetricsProvider("b_ext", func(kernel.HostContext) string { return "metric_b 2" })
	reg.RegisterMetricsProvider("a_ext", func(kernel.HostContext) string { return "metric_a 1\n" })
	gotMetrics := reg.RenderExtensionMetrics(nil)
	if gotMetrics != "metric_a 1\nmetric_b 2\n" {
		t.Fatalf("unexpected metrics output: %q", gotMetrics)
	}

	doc := &model.GraphDocument{}
	reg.RegisterGraphContributor("b", func(_ kernel.HostContext, d *model.GraphDocument) {
		d.Nodes = append(d.Nodes, model.GraphNode{ID: "n2"})
	})
	reg.RegisterGraphContributor("a", func(_ kernel.HostContext, d *model.GraphDocument) {
		d.Nodes = append(d.Nodes, model.GraphNode{ID: "n1"})
	})
	reg.ApplyGraphContributors(nil, doc)
	if len(doc.Nodes) != 2 || doc.Nodes[0].ID != "n1" || doc.Nodes[1].ID != "n2" {
		t.Fatalf("unexpected graph contributor order: %+v", doc.Nodes)
	}

	// 5. Lifecycle hooks: start in order and roll back previously started hooks on error.
	var events []string
	reg.RegisterLifecycleHook(kernel.HostLifecycleHook{
		Name:    "01_first",
		OnStart: func(context.Context, kernel.HostContext) error { events = append(events, "start:01"); return nil },
		OnStop:  func(kernel.HostContext) error { events = append(events, "stop:01"); return nil },
	})
	reg.RegisterLifecycleHook(kernel.HostLifecycleHook{
		Name: "02_fail",
		OnStart: func(context.Context, kernel.HostContext) error {
			events = append(events, "start:02")
			return errors.New("boom")
		},
		OnStop: func(kernel.HostContext) error { events = append(events, "stop:02"); return nil },
	})
	if err := reg.StartLifecycleHooks(context.Background(), nil); err == nil {
		t.Fatalf("expected lifecycle start error")
	}
	if strings.Join(events, ",") != "start:01,start:02,stop:01" {
		t.Fatalf("expected rollback sequence [start:01,start:02,stop:01], got %v", events)
	}

	// 6. Trusted Admin Cert context helper.
	if peer, ok := kernel.TrustedAdminCertPeer(context.Background()); ok || peer != "" {
		t.Fatalf("expected empty admin cert peer on plain ctx")
	}
	ctxWithAdmin := kernel.WithTrustedAdminCert(context.Background(), "peer-admin-1")
	if peer, ok := kernel.TrustedAdminCertPeer(ctxWithAdmin); !ok || peer != "peer-admin-1" {
		t.Fatalf("expected peer-admin-1, got ok=%v peer=%q", ok, peer)
	}
}
