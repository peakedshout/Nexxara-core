//go:build !no_cluster

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func init() {
	registerExtCmd(newKeyCmd)
	registerExtCmd(newCACmd)
	bootstrapSeedPKIFn = bootstrapSeedPKI
}

func bootstrapSeedPKI(absDir, clusterName, nodeName string, infra []string) (string, error) {
	caCertPath := filepath.Join(absDir, "ca.crt")
	caKeyPath := filepath.Join(absDir, "ca.key")
	nodeKeyPath := filepath.Join(absDir, "node.key")
	nodeCertPath := filepath.Join(absDir, "node.crt")

	var (
		ca  *identity.ClusterCA
		err error
	)
	if _, statErr := os.Stat(caCertPath); statErr == nil {
		if _, keyErr := os.Stat(caKeyPath); keyErr == nil {
			ca, err = identity.LoadCA(caCertPath, caKeyPath)
			if err != nil {
				return "", fmt.Errorf("load existing CA: %w", err)
			}
		}
	}
	if ca == nil {
		ca, err = identity.GenerateCA(clusterName, 1825*24*time.Hour)
		if err != nil {
			return "", fmt.Errorf("generate cluster CA: %w", err)
		}
		if err := ca.SaveCA(caCertPath, caKeyPath); err != nil {
			return "", fmt.Errorf("save cluster CA: %w", err)
		}
	}

	nodeID, err := identity.LoadOrCreate(nodeKeyPath)
	if err != nil {
		return "", fmt.Errorf("create seed identity: %w", err)
	}
	certPEM, _, err := ca.SignNodeCert(nodeID.PublicKey, nodeName, identity.TierSeed, infra, 365*24*time.Hour)
	if err != nil {
		return "", fmt.Errorf("sign seed certificate: %w", err)
	}
	if err := os.WriteFile(nodeCertPath, certPEM, 0o644); err != nil {
		return "", fmt.Errorf("write seed certificate: %w", err)
	}
	return nodeID.PeerID, nil
}
