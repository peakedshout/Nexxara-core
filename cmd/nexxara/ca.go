//go:build !no_cluster

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func newCACmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ca",
		Short: i18n.T("ca.short"),
	}

	// 1. nexxara ca init
	var (
		initCluster string
		initAlg     string
		initOutDir  string
		initTTLDays int
		initForce   bool
	)
	initCmd := &cobra.Command{
		Use:   "init",
		Short: i18n.T("ca.init.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			certPath := filepath.Join(initOutDir, "ca.crt")
			keyPath := filepath.Join(initOutDir, "ca.key")
			if !initForce {
				for _, p := range []string{certPath, keyPath} {
					if _, err := os.Stat(p); err == nil {
						return fmt.Errorf("file already exists: %s (use --force to overwrite)", p)
					}
				}
			}
			ca, err := identity.GenerateCAWithAlgorithm(initCluster, initAlg, time.Duration(initTTLDays)*24*time.Hour)
			if err != nil {
				return err
			}
			if err := ca.SaveCA(certPath, keyPath); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, map[string]any{
					"clusterId": ca.ClusterID,
					"algorithm": ca.Algorithm,
					"certPath":  certPath,
					"keyPath":   keyPath,
					"notAfter":  ca.Cert.NotAfter.Format(time.RFC3339),
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Cluster CA initialized (cluster=%s alg=%s)\n  CA Cert: %s\n  CA Key:  %s (keep offline!)\n  Expires: %s\n",
				ca.ClusterID, ca.Algorithm, certPath, keyPath, ca.Cert.NotAfter.Format(time.RFC3339))
			return nil
		},
	}
	initCmd.Flags().StringVar(&initCluster, "cluster", "default", i18n.T("ca.init.cluster"))
	initCmd.Flags().StringVar(&initAlg, "alg", "ed25519", i18n.T("ca.init.alg"))
	initCmd.Flags().StringVar(&initOutDir, "out", "./ca", i18n.T("ca.init.out"))
	initCmd.Flags().IntVar(&initTTLDays, "ttl-days", 1825, i18n.T("ca.init.ttl"))
	initCmd.Flags().BoolVar(&initForce, "force", false, i18n.T("init.force"))

	// 2. nexxara ca sign
	var (
		signCACert  string
		signCAKey   string
		signNodeKey string
		signName    string
		signTier    string
		signInfra   string
		signAdmin   bool
		signTTLDays int
		signOutCert string
	)
	signCmd := &cobra.Command{
		Use:   "sign",
		Short: i18n.T("ca.sign.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ca, err := identity.LoadCA(signCACert, signCAKey)
			if err != nil {
				return err
			}
			nodeID, err := identity.LoadOrCreate(signNodeKey)
			if err != nil {
				return err
			}
			var infra []string
			for _, part := range strings.Split(signInfra, ",") {
				if v := strings.TrimSpace(part); v != "" {
					infra = append(infra, v)
				}
			}
			var (
				certPEM []byte
				cert    any
			)
			if signAdmin {
				certPEM, cert, err = ca.SignAdminCert(nodeID.PublicKey, signName, time.Duration(signTTLDays)*24*time.Hour)
			} else {
				certPEM, cert, err = ca.SignNodeCert(nodeID.PublicKey, signName, signTier, infra, time.Duration(signTTLDays)*24*time.Hour)
			}
			_ = cert
			if err != nil {
				return err
			}
			if dir := filepath.Dir(signOutCert); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return err
				}
			}
			if err := os.WriteFile(signOutCert, certPEM, 0o644); err != nil {
				return err
			}
			parsedCert, _ := identity.ParseCertPEM(certPEM)
			claims, _ := identity.ParseNodeCertClaims(parsedCert)
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, map[string]any{
					"peerId":    claims.PeerID,
					"clusterId": claims.ClusterID,
					"name":      claims.Name,
					"tier":      claims.Tier,
					"infra":     claims.Infra,
					"admin":     claims.Admin,
					"certPath":  signOutCert,
					"keyPath":   signNodeKey,
					"notAfter":  claims.NotAfter.Format(time.RFC3339),
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Signed peer cert: %s\n  PeerID:  %s\n  Cluster: %s\n  Name:    %s\n  Tier:    %s\n  Infra:   %v\n  Admin:   %v\n  Expires: %s\n",
				signOutCert, claims.PeerID, claims.ClusterID, claims.Name, claims.Tier, claims.Infra, claims.Admin, claims.NotAfter.Format(time.RFC3339))
			return nil
		},
	}
	signCmd.Flags().StringVar(&signCACert, "ca-cert", "./ca/ca.crt", i18n.T("ca.ca_cert"))
	signCmd.Flags().StringVar(&signCAKey, "ca-key", "./ca/ca.key", i18n.T("ca.ca_key"))
	signCmd.Flags().StringVar(&signNodeKey, "key", "./node.key", i18n.T("ca.sign.key"))
	signCmd.Flags().StringVar(&signName, "name", "", i18n.T("ca.sign.name"))
	signCmd.Flags().StringVar(&signTier, "tier", "member", i18n.T("ca.sign.tier"))
	signCmd.Flags().StringVar(&signInfra, "infra", "", i18n.T("ca.sign.infra"))
	signCmd.Flags().BoolVar(&signAdmin, "admin", false, i18n.T("ca.sign.admin"))
	signCmd.Flags().IntVar(&signTTLDays, "ttl-days", 90, i18n.T("ca.sign.ttl"))
	signCmd.Flags().StringVar(&signOutCert, "out", "./node.crt", i18n.T("ca.sign.out"))

	// 3. nexxara ca revoke
	var (
		revCACert  string
		revCAKey   string
		revCRLPath string
		revPeers   string
	)
	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: i18n.T("ca.revoke.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ca, err := identity.LoadCA(revCACert, revCAKey)
			if err != nil {
				return err
			}
			var version uint64 = 1
			var existingPeers []string
			old, err := identity.LoadSignedCRL(revCRLPath, ca.Cert)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("load existing CRL %q: %w", revCRLPath, err)
				}
			} else if old != nil {
				version = old.Version + 1
				existingPeers = append(existingPeers, old.RevokedPeers...)
			}
			for _, part := range strings.Split(revPeers, ",") {
				if p := strings.TrimSpace(part); p != "" {
					existingPeers = append(existingPeers, p)
				}
			}
			crl, err := ca.SignCRL(version, existingPeers)
			if err != nil {
				return err
			}
			if err := identity.SaveSignedCRL(revCRLPath, crl); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, crl)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Updated Signed CRL (v%d, %d revoked peer(s)): %s\n", crl.Version, len(crl.RevokedPeers), revCRLPath)
			return nil
		},
	}
	revokeCmd.Flags().StringVar(&revCACert, "ca-cert", "./ca/ca.crt", i18n.T("ca.ca_cert"))
	revokeCmd.Flags().StringVar(&revCAKey, "ca-key", "./ca/ca.key", i18n.T("ca.ca_key"))
	revokeCmd.Flags().StringVar(&revCRLPath, "crl", "./ca/crl.json", i18n.T("ca.revoke.crl"))
	revokeCmd.Flags().StringVar(&revPeers, "peers", "", i18n.T("ca.revoke.peers"))

	// 4. nexxara ca inspect <cert.crt>
	inspectCmd := &cobra.Command{
		Use:   "inspect <cert.crt>",
		Short: i18n.T("ca.inspect.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			bs, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			cert, err := identity.ParseCertPEM(bs)
			if err != nil {
				return err
			}
			claims, err := identity.ParseNodeCertClaims(cert)
			if err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, claims)
		},
	}

	cmd.AddCommand(initCmd, signCmd, revokeCmd, inspectCmd)
	return cmd
}
