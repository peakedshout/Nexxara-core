package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterTemplateProvider("xray", xrayTemplates)
	reg.RegisterKeygenHandler("reality_x25519", generateRealityX25519)
	reg.RegisterKeygenHandler("wireguard", generateWireGuardKeypair)
}

func generateX25519Keypair() ([]byte, []byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, nil, err
	}
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, nil, err
	}
	return priv.Bytes(), priv.PublicKey().Bytes(), nil
}

func generateRealityX25519(_ model.KeygenRequest) (*model.KeygenResult, error) {
	privRaw, pubRaw, err := generateX25519Keypair()
	if err != nil {
		return nil, err
	}
	shortBytes := make([]byte, 8)
	if _, err := rand.Read(shortBytes); err != nil {
		return nil, err
	}
	return &model.KeygenResult{
		Type:       "reality_x25519",
		PrivateKey: base64.RawURLEncoding.EncodeToString(privRaw),
		PublicKey:  base64.RawURLEncoding.EncodeToString(pubRaw),
		ShortID:    hex.EncodeToString(shortBytes),
	}, nil
}

func generateWireGuardKeypair(_ model.KeygenRequest) (*model.KeygenResult, error) {
	privRaw, pubRaw, err := generateX25519Keypair()
	if err != nil {
		return nil, err
	}
	return &model.KeygenResult{
		Type:       "wireguard",
		PrivateKey: base64.StdEncoding.EncodeToString(privRaw),
		PublicKey:  base64.StdEncoding.EncodeToString(pubRaw),
	}, nil
}

func xrayTemplates() map[string]any {
	return map[string]any{
		"presets": map[string]any{
			"forward": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "forward-client",
				"engine":     model.EngineXray,
				"inbounds": []any{
					map[string]any{
						"tag":      "socks-in",
						"protocol": "socks",
						"listen":   "127.0.0.1",
						"port":     model.DefaultProxySocksPort,
						"settings": map[string]any{"udp": true},
						"sniffing": map[string]any{"enabled": true, "destOverride": []any{"http", "tls"}},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":      "to-exit",
						"protocol": "vless",
						"settings": map[string]any{
							"vnext": []any{
								map[string]any{
									"address": "egress.cluster.local",
									"port":    443,
									"users":   []any{map[string]any{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}},
								},
							},
						},
						"streamSettings": map[string]any{
							"network": "nexxara",
							"nexxaraSettings": map[string]any{
								"backend": "cluster",
								"target":  "egress:default",
								"mode":    "hybrid",
							},
						},
					},
				},
				"xray": map[string]any{
					"log": map[string]any{"loglevel": "warning"},
				},
			},
			"exit": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "exit-server",
				"engine":     model.EngineXray,
				"inbounds": []any{
					map[string]any{
						"tag":      "vless-in",
						"protocol": "vless",
						"settings": map[string]any{
							"clients":    []any{map[string]any{"id": "11111111-2222-3333-4444-555555555555"}},
							"decryption": "none",
						},
						"streamSettings": map[string]any{
							"network": "nexxara",
							"nexxaraSettings": map[string]any{
								"backend":  "cluster",
								"endpoint": "egress:default",
							},
						},
					},
				},
				"outbounds": []any{
					map[string]any{"tag": "direct", "protocol": "freedom"},
				},
				"xray": map[string]any{
					"log": map[string]any{"loglevel": "warning"},
				},
			},
		},
		"blocks": map[string]any{
			"inbound": map[string]any{
				"socks": map[string]any{
					"tag":      "socks-in",
					"protocol": "socks",
					"listen":   "127.0.0.1",
					"port":     model.DefaultProxySocksPort,
					"settings": map[string]any{"udp": true},
				},
				"http": map[string]any{
					"tag":      "http-in",
					"protocol": "http",
					"listen":   "127.0.0.1",
					"port":     model.DefaultProxyHTTPPort,
				},
				"dokodemo": map[string]any{
					"tag":      "doko-in",
					"protocol": "dokodemo-door",
					"listen":   "127.0.0.1",
					"port":     2222,
					"settings": map[string]any{
						"address": "192.168.1.10",
						"port":    22,
						"network": "tcp",
					},
				},
				"vless": map[string]any{
					"tag":      "vless-in",
					"protocol": "vless",
					"settings": map[string]any{
						"clients":    []any{map[string]any{"id": "00000000-0000-0000-0000-000000000000"}},
						"decryption": "none",
					},
					"streamSettings": map[string]any{
						"network": "nexxara",
						"nexxaraSettings": map[string]any{
							"backend":  "cluster",
							"endpoint": "egress:default",
						},
					},
				},
			},
			"outbound": map[string]any{
				"freedom": map[string]any{
					"tag":      "direct",
					"protocol": "freedom",
				},
				"blackhole": map[string]any{
					"tag":      "blackhole",
					"protocol": "blackhole",
				},
				"vless": map[string]any{
					"tag":      "to-peer",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{
							map[string]any{
								"address": "egress.cluster.local",
								"port":    443,
								"users":   []any{map[string]any{"id": "00000000-0000-0000-0000-000000000000", "encryption": "none"}},
							},
						},
					},
					"streamSettings": map[string]any{
						"network": "nexxara",
						"nexxaraSettings": map[string]any{
							"backend": "cluster",
							"target":  "egress:default",
							"mode":    "hybrid",
						},
					},
				},
			},
			"router": map[string]any{
				"xray_routing": map[string]any{
					"domainStrategy": "AsIs",
					"rules": []any{
						map[string]any{
							"type":        "field",
							"inboundTag":  []string{"vless-in"},
							"ip":          []string{"192.168.1.10"},
							"port":        "22,8080",
							"outboundTag": "direct",
						},
					},
				},
			},
			"transport": map[string]any{
				"nexxara_nxrpc": model.XrayTransportBackendConfig{
					Name: "nxrpc-link",
					Type: "nxrpc_forward",
					Mode: "nxrpc",
					Networks: []*model.NetworkConfig{
						{Network: "tcp", Address: model.DefaultNxRPCDemoAddr},
					},
				},
			},
		},
	}
}
