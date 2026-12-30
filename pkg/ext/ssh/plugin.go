package ssh

import (
	"context"
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "ssh",
		Layer:        "layer3",
		Version:      model.Version,
		Description:  "Forward and reverse SSH (direct-tcpip / tcpip-forward) data-plane transport backends compatible with OpenSSH and Nexxara engines",
		Capabilities: []string{"ssh-transport", "ssh-forward", "ssh-reverse"},
	})
	reg.RegisterTransport("ssh_forward", buildSSHTransport)
	reg.RegisterTransport("ssh_reverse_server", buildSSHTransport)
	reg.RegisterTransport("ssh_reverse_client", buildSSHTransport)
	reg.RegisterKeygenHandler("ssh_ed25519", generateSSHEd25519Keypair)
	reg.RegisterTemplateProvider("ssh", sshPresetTemplates)
}

func buildSSHTransport(ctx context.Context, instanceID, baseDir string, cfg model.XrayTransportBackendConfig) (*kernel.ManagedTransport, error) {
	regKey := instanceID + ":" + cfg.Name
	kind := strings.ToLower(strings.TrimSpace(cfg.Type))

	var (
		tr   nxtransport.Transport
		mode string
		err  error
	)
	switch kind {
	case "ssh_forward":
		tr, err = newForwardTransport(ctx, baseDir, cfg.SSH)
		mode = string(nxtransport.ModeSSH)
	case "ssh_reverse_server":
		tr, err = newReverseServerTransport(ctx, baseDir, cfg.SSH)
		mode = string(nxtransport.ModeSSHReverse)
	case "ssh_reverse_client":
		tr, err = newReverseClientTransport(ctx, baseDir, cfg.SSH)
		mode = string(nxtransport.ModeSSHReverse)
	default:
		return nil, fmt.Errorf("ext/ssh: unsupported transport kind %q", cfg.Type)
	}
	if err != nil {
		return nil, err
	}
	return &kernel.ManagedTransport{
		Name:      cfg.Name,
		RegKey:    regKey,
		Kind:      kind,
		Mode:      mode,
		Transport: tr,
	}, nil
}

func sshPresetTemplates() map[string]any {
	return map[string]any{
		"proxy_over_ssh_bastion": map[string]any{
			"_nexxara":   "service",
			"enable":     true,
			"instanceId": "ssh-bastion-proxy",
			"engine":     "proxy",
			"transports": []map[string]any{
				{
					"name": "bastion-ssh",
					"type": "ssh_forward",
					"ssh": map[string]any{
						"addr":               "bastion.example.com:22",
						"username":           "ops",
						"privateKeyPath":     "./ssh_ed25519.key",
						"hostKeyFingerprint": "SHA256:replace-with-server-fingerprint",
						"keepAliveSec":       20,
					},
				},
			},
			"inbounds": []map[string]any{
				{
					"tag":             "mixed-in",
					"protocol":        "mixed",
					"listen":          "127.0.0.1:1080",
					"defaultOutbound": "via-bastion",
				},
			},
			"outbounds": []map[string]any{
				{
					"tag":      "via-bastion",
					"protocol": "transport",
					"backend":  "bastion-ssh",
				},
			},
			"routing": map[string]any{
				"defaultOutbound": "via-bastion",
			},
		},
		"forward_over_ssh_reverse": map[string]any{
			"_nexxara":   "service",
			"enable":     true,
			"instanceId": "ssh-reverse-agent",
			"engine":     "forward",
			"transports": []map[string]any{
				{
					"name": "rev-ssh",
					"type": "ssh_reverse_client",
					"ssh": map[string]any{
						"addr":               "public-ingress.example.com:2222",
						"username":           "agent-1",
						"privateKeyPath":     "./ssh_ed25519.key",
						"hostKeyFingerprint": "SHA256:replace-with-server-fingerprint",
						"remoteBind":         "service-web:0",
					},
				},
			},
			"inbounds": []map[string]any{
				{
					"tag":      "web-in",
					"protocol": "transport",
					"endpoint": "service:web",
					"backend":  "rev-ssh",
				},
			},
			"outbounds": []map[string]any{
				{
					"tag":      "local-web",
					"protocol": "direct",
					"target":   "127.0.0.1:8080",
				},
			},
			"routing": map[string]any{
				"defaultOutbound": "local-web",
			},
		},
	}
}
