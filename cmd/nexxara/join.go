//go:build !no_cluster

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func newJoinCmd(gf *globalFlags) *cobra.Command {
	var (
		nodeName     string
		apiListen    string
		reachability string
		listenURLs   string
		advertise    string
		preset       string
		force        bool
	)
	cmd := &cobra.Command{
		Use:   "join <token> [dir]",
		Short: i18n.T("join.short"),
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			tokenStr := strings.TrimSpace(args[0])
			dir := "."
			if len(args) == 2 && strings.TrimSpace(args[1]) != "" {
				dir = strings.TrimSpace(args[1])
			}
			absDir, err := filepath.Abs(dir)
			if err != nil {
				return err
			}
			mgrPath := filepath.Join(absDir, "manager.yaml")
			if !force {
				if _, err := os.Stat(mgrPath); err == nil {
					return fmt.Errorf("file already exists: %s (use --force to overwrite)", mgrPath)
				}
			}
			if err := os.MkdirAll(filepath.Join(absDir, "service"), 0o750); err != nil {
				return err
			}

			keyPath := filepath.Join(absDir, "node.key")
			nodeID, err := identity.LoadOrCreate(keyPath)
			if err != nil {
				return fmt.Errorf("prepare node identity: %w", err)
			}

			res, err := cluster.EnrollWithJoinToken(cmd.Context(), tokenStr, nodeID, nodeName)
			if err != nil {
				return err
			}

			certPath := filepath.Join(absDir, "node.crt")
			caCertPath := filepath.Join(absDir, "ca.crt")
			crlPath := filepath.Join(absDir, "crl.json")
			if err := os.WriteFile(certPath, res.NodeCertPEM, 0o644); err != nil {
				return fmt.Errorf("write node.crt: %w", err)
			}
			if err := os.WriteFile(caCertPath, res.CACertPEM, 0o644); err != nil {
				return fmt.Errorf("write ca.crt: %w", err)
			}
			if len(res.CRLJSON) > 0 {
				if err := os.WriteFile(crlPath, res.CRLJSON, 0o644); err != nil {
					return fmt.Errorf("write crl.json: %w", err)
				}
			}

			reach := strings.ToLower(strings.TrimSpace(reachability))
			if reach == "" {
				reach = "outbound_only"
			}
			if res.Tier == model.ClusterTierLeaf {
				reach = "outbound_only"
			}
			opts := managerTemplateOptions{
				Role:           string(res.Tier),
				APIListen:      apiListen,
				ClusterName:    res.ClusterName,
				NodeName:       res.NodeName,
				ClusterListen:  listenURLs,
				AdvertiseAddr:  advertise,
				SeedAddrs:      res.SeedAddrs,
				Tags:           res.Tags,
				Infra:          res.Infra,
				Reachability:   reach,
				EnableSignal:   hasStrInSlice(res.Infra, model.ClusterInfraSignal),
				EnableRelay:    hasStrInSlice(res.Infra, model.ClusterInfraRelay),
				EnableHop:      hasStrInSlice(res.Infra, model.ClusterInfraHop),
				NeedColor:      true,
				IncludeSecrets: true,
			}
			mgrYAML, err := renderManagerTemplate(opts)
			if err != nil {
				return err
			}
			if err := writeFileChecked(mgrPath, []byte(mgrYAML), force); err != nil {
				return err
			}
			rtClusterPath := ""
			if rtYAML, ok := renderClusterRuntimeTemplate(opts); ok {
				rtDir := filepath.Join(absDir, model.RuntimeDirName)
				if err := os.MkdirAll(rtDir, 0o750); err != nil {
					return err
				}
				rtClusterPath = filepath.Join(rtDir, "cluster.yaml")
				if err := writeFileChecked(rtClusterPath, []byte(rtYAML), force); err != nil {
					return err
				}
			}

			svcPath := "(none)"
			p := strings.ToLower(strings.TrimSpace(preset))
			if p != "" && p != "none" {
				content, fileName, perr := presetServiceYAML(p)
				if perr != nil {
					return perr
				}
				svcPath = filepath.Join(absDir, "service", fileName)
				if err := writeFileChecked(svcPath, []byte(content), force); err != nil {
					return err
				}
			}

			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, map[string]any{
					"clusterName":        res.ClusterName,
					"peerId":             res.PeerID,
					"nodeName":           res.NodeName,
					"tier":               res.Tier,
					"workspace":          absDir,
					"managerFile":        mgrPath,
					"runtimeClusterFile": rtClusterPath,
					"serviceFile":        svcPath,
					"seedAddrs":          res.SeedAddrs,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Enrolled into cluster %q successfully!\n", res.ClusterName)
			fmt.Fprintf(cmd.OutOrStdout(), "  PeerID:    %s\n", res.PeerID)
			fmt.Fprintf(cmd.OutOrStdout(), "  NodeName:  %s\n", res.NodeName)
			fmt.Fprintf(cmd.OutOrStdout(), "  Tier:      %s\n", res.Tier)
			fmt.Fprintf(cmd.OutOrStdout(), "  Workspace: %s\n", absDir)
			fmt.Fprintf(cmd.OutOrStdout(), "  Config:    %s\n", mgrPath)
			if rtClusterPath != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "  Runtime:   %s\n", rtClusterPath)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "  Service:   %s\n", svcPath)
			fmt.Fprintf(cmd.OutOrStdout(), "\nStart the node with:\n  nexxara serve -c %s\n", mgrPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&nodeName, "name", "", i18n.T("join.flag.name"))
	cmd.Flags().StringVar(&apiListen, "api-listen", model.DefaultAPIListenAddr, i18n.T("join.flag.api_listen"))
	cmd.Flags().StringVar(&reachability, "reachability", "outbound_only", i18n.T("join.flag.reachability"))
	cmd.Flags().StringVar(&listenURLs, "listen", "", i18n.T("join.flag.listen"))
	cmd.Flags().StringVar(&advertise, "advertise", "", i18n.T("join.flag.advertise"))
	cmd.Flags().StringVar(&preset, "preset", "none", i18n.T("join.flag.preset"))
	cmd.Flags().BoolVar(&force, "force", false, i18n.T("init.force"))
	return cmd
}

func hasStrInSlice(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), target) {
			return true
		}
	}
	return false
}
