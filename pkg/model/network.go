package model

import (
	"crypto/tls"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxnet"
)

// MakeUpgrade builds a transport upgrader from network configs.
func MakeUpgrade(networks []NetworkConfig, ic bool) (netutil.Upgrader, error) {
	nsList := make([]string, 0, len(networks))
	for _, networkConfig := range networks {
		nsList = append(nsList, networkConfig.Network)
	}

	upgrader, err := nxnet.MakeNetworkUpgrader(func(index int, network string) (cfg *tls.Config, isClient bool, err error) {
		one := networks[index]
		if one.TLS != nil {
			cfg = &tls.Config{}
			if one.TLS.CertFile != "" || one.TLS.KeyFile != "" {
				cert, err := tls.LoadX509KeyPair(one.TLS.CertFile, one.TLS.KeyFile)
				if err != nil {
					return nil, false, err
				}
				cfg = &tls.Config{Certificates: []tls.Certificate{cert}}
			}
			if one.TLS.CertRaw != "" || one.TLS.KeyRaw != "" {
				cert, err := tls.X509KeyPair([]byte(one.TLS.CertRaw), []byte(one.TLS.KeyRaw))
				if err != nil {
					return nil, false, err
				}
				cfg = &tls.Config{Certificates: []tls.Certificate{cert}}
			}
			cfg.InsecureSkipVerify = one.TLS.InsecureSkipVerify
		}
		return cfg, ic, nil
	}, nsList...)
	if err != nil {
		return nil, err
	}
	return upgrader, nil
}
