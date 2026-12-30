package model

import (
	"encoding/json"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestParseEndpointURL(t *testing.T) {
	cases := []struct {
		raw      string
		want     string
		wantHost string
		wantPort uint16
		wantErr  bool
	}{
		{raw: "tcp://0.0.0.0:5203", want: "tcp://0.0.0.0:5203", wantHost: "0.0.0.0", wantPort: 5203},
		{raw: "UDP://[::]:5203", want: "udp://[::]:5203", wantHost: "::", wantPort: 5203},
		{raw: "tcp://seed.example.com:5203", want: "tcp://seed.example.com:5203", wantHost: "seed.example.com", wantPort: 5203},
		{raw: "wss://seed.example.com/cluster", want: "wss://seed.example.com:443/cluster", wantHost: "seed.example.com", wantPort: 443},
		{raw: "ws://127.0.0.1:8080/ws", want: "ws://127.0.0.1:8080/ws", wantHost: "127.0.0.1", wantPort: 8080},
		{raw: "seed.example.com:5203", wantErr: true},
		{raw: "http://seed.example.com:5203", wantErr: true},
		{raw: "tcp://seed.example.com", wantErr: true},
		{raw: "tcp://seed.example.com:5203/extra", wantErr: true},
		{raw: "tcp://seed.example.com:99999", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseEndpointURL(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseEndpointURL(%q): expected error, got %+v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseEndpointURL(%q) unexpected error: %v", tc.raw, err)
		}
		if got.String() != tc.want || got.Host != tc.wantHost || got.Port != tc.wantPort {
			t.Fatalf("ParseEndpointURL(%q) = %+v, want %q host=%q port=%d", tc.raw, got, tc.want, tc.wantHost, tc.wantPort)
		}
	}
}

func TestResolveListenEndpoints_PositionalInheritanceAndShorthand(t *testing.T) {
	items := []ListenEndpointConfig{
		{Addr: "tcp://0.0.0.0:5203", Advertise: "seed.example.com"},
		{Addr: "udp://0.0.0.0:5203"},                         // inherits seed.example.com + own scheme(udp) + own port(5203)
		{Addr: "tcp://0.0.0.0:5204", Advertise: ":15204"},    // inherits seed.example.com + explicit mapped port 15204
		{Addr: "udp://0.0.0.0:5205", Advertise: "hk.ex:999"}, // overrides host + port, fills scheme(udp)
		{Addr: "tcp://[::]:5206"},                            // inherits hk.ex + own scheme(tcp) + own port(5206)
		{Addr: "udp://[::]:5207", Advertise: "[2001:db8::1]"},
		{Addr: "tcp://[::]:5208"}, // inherits 2001:db8::1 with IPv6 bracketing
	}

	resolved, lastHost, err := ResolveListenEndpoints(items, "")
	if err != nil {
		t.Fatalf("ResolveListenEndpoints: %v", err)
	}
	wantAdv := []string{
		"tcp://seed.example.com:5203",
		"udp://seed.example.com:5203",
		"tcp://seed.example.com:15204",
		"udp://hk.ex:999",
		"tcp://hk.ex:5206",
		"udp://[2001:db8::1]:5207",
		"tcp://[2001:db8::1]:5208",
	}
	if len(resolved) != len(wantAdv) {
		t.Fatalf("len(resolved)=%d want %d", len(resolved), len(wantAdv))
	}
	for i, w := range wantAdv {
		if resolved[i].Advertise.String() != w {
			t.Fatalf("resolved[%d].Advertise = %q, want %q", i, resolved[i].Advertise.String(), w)
		}
		if resolved[i].WildcardNoAdvertise {
			t.Fatalf("resolved[%d] unexpectedly flagged WildcardNoAdvertise", i)
		}
	}
	if lastHost != "2001:db8::1" {
		t.Fatalf("lastHost = %q, want 2001:db8::1", lastHost)
	}

	// Verify auxProbe inherits lastHost seamlessly from primary listen resolution.
	aux, _, err := ResolveListenEndpoints([]ListenEndpointConfig{
		{Addr: "udp://0.0.0.0:5210"},
	}, "seed.example.com")
	if err != nil {
		t.Fatalf("ResolveListenEndpoints aux: %v", err)
	}
	if aux[0].Advertise.String() != "udp://seed.example.com:5210" {
		t.Fatalf("aux[0].Advertise = %q, want udp://seed.example.com:5210", aux[0].Advertise.String())
	}
}

func TestResolveListenEndpoints_WildcardAndConcreteFallback(t *testing.T) {
	res, lastHost, err := ResolveListenEndpoints([]ListenEndpointConfig{
		{Addr: "tcp://0.0.0.0:5203"},
		{Addr: "udp://192.168.1.10:5203"},
		{Addr: "tcp://0.0.0.0:5204"},
	}, "")
	if err != nil {
		t.Fatalf("ResolveListenEndpoints: %v", err)
	}
	if !res[0].WildcardNoAdvertise {
		t.Fatalf("expected item 0 wildcard bind with no advertise to flag WildcardNoAdvertise")
	}
	if res[1].WildcardNoAdvertise || res[1].Advertise.String() != "udp://192.168.1.10:5203" {
		t.Fatalf("unexpected concrete item 1: %+v", res[1])
	}
	if res[2].WildcardNoAdvertise || res[2].Advertise.String() != "tcp://192.168.1.10:5204" {
		t.Fatalf("expected item 2 to inherit 192.168.1.10, got %+v", res[2])
	}
	if lastHost != "192.168.1.10" {
		t.Fatalf("lastHost = %q, want 192.168.1.10", lastHost)
	}

	// Port-only advertise without any prior host must fail cleanly.
	_, _, err = ResolveListenEndpoints([]ListenEndpointConfig{
		{Addr: "tcp://0.0.0.0:5203", Advertise: ":15203"},
	}, "")
	if err == nil || !strings.Contains(err.Error(), "without a prior advertise host") {
		t.Fatalf("expected error for port-only advertise without prior host, got %v", err)
	}
}

func TestListenEndpointConfig_YAMLAndJSONShorthand(t *testing.T) {
	yamlDoc := `
listen:
  - addr: tcp://0.0.0.0:5203
    advertise: seed.example.com
  - udp://0.0.0.0:5203
`
	var yWrap struct {
		Listen []ListenEndpointConfig `yaml:"listen"`
	}
	if err := yaml.Unmarshal([]byte(yamlDoc), &yWrap); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if len(yWrap.Listen) != 2 || yWrap.Listen[0].Advertise != "seed.example.com" || yWrap.Listen[1].Addr != "udp://0.0.0.0:5203" {
		t.Fatalf("unexpected YAML decode: %+v", yWrap.Listen)
	}

	jsonDoc := `{"listen":[{"addr":"tcp://0.0.0.0:5203","advertise":"seed.example.com"},"udp://0.0.0.0:5203"]}`
	var jWrap struct {
		Listen []ListenEndpointConfig `json:"listen"`
	}
	if err := json.Unmarshal([]byte(jsonDoc), &jWrap); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(jWrap.Listen) != 2 || jWrap.Listen[0].Advertise != "seed.example.com" || jWrap.Listen[1].Addr != "udp://0.0.0.0:5203" {
		t.Fatalf("unexpected JSON decode: %+v", jWrap.Listen)
	}
}
