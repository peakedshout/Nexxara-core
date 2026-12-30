package nxrpc

import (
	"context"
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport/nxrpcbackend"
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "nxrpc",
		Layer:        "layer3",
		Version:      model.Version,
		Description:  "Forward and reverse nxrpc transport backends for nexxara data-plane streams",
		Capabilities: []string{"nxrpc-transport", "nxrpc-reverse"},
	})
	reg.RegisterTransport("nxrpc_forward", buildNxRPCTransport)
	reg.RegisterTransport("nxrpc_reverse_server", buildNxRPCTransport)
	reg.RegisterTransport("nxrpc_reverse_client", buildNxRPCTransport)
}

func buildNxRPCTransport(ctx context.Context, instanceID, _ string, cfg model.XrayTransportBackendConfig) (*kernel.ManagedTransport, error) {
	regKey := instanceID + ":" + cfg.Name
	kind := strings.ToLower(strings.TrimSpace(cfg.Type))

	netStacks := make([][]model.NetworkConfig, 0, len(cfg.Networks))
	for _, n := range cfg.Networks {
		if n != nil {
			netStacks = append(netStacks, []model.NetworkConfig{*n})
		}
	}
	cryptos := make([]model.CryptoConfig, 0, len(cfg.Cryptos))
	for _, c := range cfg.Cryptos {
		if c != nil {
			cryptos = append(cryptos, *c)
		}
	}
	ncfg := nxrpcbackend.Config{
		NetworkConfigs: netStacks,
		CryptoConfigs:  cryptos,
		RegisterKey:    cfg.NodeName,
	}
	var (
		tr  nxtransport.Transport
		err error
	)
	switch kind {
	case "nxrpc_forward":
		tr, err = nxrpcbackend.NewForwardBackend(ctx, ncfg)
	case "nxrpc_reverse_server":
		ncfg.ReverseRole = "server"
		tr, err = nxrpcbackend.NewReverseServerBackend(ctx, ncfg)
	case "nxrpc_reverse_client":
		ncfg.ReverseRole = "client"
		if ncfg.RegisterKey == "" {
			ncfg.RegisterKey = cfg.Name
		}
		tr, err = nxrpcbackend.NewReverseClientBackend(ctx, ncfg)
	default:
		return nil, fmt.Errorf("ext/nxrpc: unsupported transport kind %q", cfg.Type)
	}
	if err != nil {
		return nil, err
	}
	return &kernel.ManagedTransport{
		Name:      cfg.Name,
		RegKey:    regKey,
		Kind:      kind,
		Mode:      kind,
		Transport: tr,
	}, nil
}
