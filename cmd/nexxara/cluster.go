//go:build !no_cluster

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newClusterCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: i18n.T("cluster.short"),
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: i18n.T("cluster.status.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st model.ClusterStatusView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/cluster/status", nil, &st); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, st)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"KEY", "VALUE"})
			tw.AppendRows([]table.Row{
				{"Enabled", st.Enabled},
				{"Driver", st.Driver},
				{"Cluster", st.ClusterName},
				{"LocalPeerID", st.LocalPeerID},
				{"NodeName", st.NodeName},
				{"Tier", st.Tier},
				{"Infra", strings.Join(st.Infra, ",")},
				{"Reachability", st.Reachability},
				{"Visibility", st.Visibility},
				{"ControlAddr", st.ControlAddr},
				{"Peers (Online/Total)", fmt.Sprintf("%d/%d", st.OnlineNodes, st.TotalNodes)},
				{"AbsentSeeds", st.AbsentSeeds},
				{"Partitioned", st.Partitioned},
				{"Degraded", st.Degraded},
				{"ReversePeers", st.ReversePeers},
				{"LeafPeers", st.LeafPeers},
				{"PolicyVersion", st.PolicyVersion},
				{"HasGrant", st.HasGrant},
				{"CRLVersion", st.CRLVersion},
			})
			tw.Render()
			return nil
		},
	}

	nodesCmd := &cobra.Command{
		Use:     "nodes",
		Aliases: []string{"ls"},
		Short:   i18n.T("cluster.nodes.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var nodes []model.ClusterNodeView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/cluster/nodes", nil, &nodes); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, nodes)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"PEER", "PEER ID", "TIER", "INFRA", "EXPORTS", "STATE", "REACHABILITY", "RTT"})
			for _, n := range nodes {
				rtt := "-"
				if n.RTTMs > 0 {
					rtt = fmt.Sprintf("%dms", n.RTTMs)
				}
				expNames := make([]string, 0, len(n.Exports))
				for _, exp := range n.Exports {
					expNames = append(expNames, string(exp.Kind)+":"+exp.Name)
				}
				tw.AppendRow(table.Row{
					n.NodeName,
					n.PeerID,
					n.Tier,
					strings.Join(n.Infra, ","),
					strings.Join(expNames, ","),
					n.State,
					n.Reachability,
					rtt,
				})
			}
			tw.Render()
			return nil
		},
	}

	summaryCmd := &cobra.Command{
		Use:   "summary <peerId>",
		Short: i18n.T("cluster.summary.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var sum model.ClusterNodeSummary
			path := "/api/v1/cluster/nodes/" + url.PathEscape(args[0]) + "/summary"
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, path, nil, &sum); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, sum)
		},
	}

	var selector string
	resolveCmd := &cobra.Command{
		Use:   "resolve <target>",
		Short: i18n.T("cluster.resolve.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var rec model.ClusterRouteRecord
			q := url.Values{}
			q.Set("target", args[0])
			if selector != "" {
				q.Set("selector", selector)
			}
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/cluster/resolve?"+q.Encode(), nil, &rec); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				// Avoid dumping raw []byte arrays as huge integer lists in YAML output.
				if strings.EqualFold(gf.output, "yaml") {
					rec.CertPEM = nil
					rec.PublicKey = nil
					rec.Signature = nil
				}
				return writeStructured(cmd.OutOrStdout(), gf.output, rec)
			}
			expNames := make([]string, 0, len(rec.Exports))
			for _, exp := range rec.Exports {
				expNames = append(expNames, string(exp.Kind)+":"+exp.Name)
			}
			addrs := rec.ControlAddrs
			if len(addrs) == 0 && rec.ControlAddr != "" {
				addrs = []string{rec.ControlAddr}
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"PEER", "PEER ID", "TIER", "STATE", "REACHABILITY", "EXPORTS", "ADDRS"})
			tw.AppendRow(table.Row{
				rec.NodeName,
				rec.PeerID,
				rec.Tier,
				rec.State,
				rec.Reachability,
				nonEmptyOr(strings.Join(expNames, ","), "-"),
				nonEmptyOr(strings.Join(addrs, ","), "-"),
			})
			tw.Render()
			return nil
		},
	}
	resolveCmd.Flags().StringVar(&selector, "selector", "lowest_rtt", i18n.T("cluster.resolve.selector"))

	leaveCmd := &cobra.Command{
		Use:   "leave",
		Short: i18n.T("cluster.leave.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var res map[string]any
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, "/api/v1/cluster/leave", nil, &res); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}

	var (
		invTier     string
		invName     string
		invInfra    string
		invTags     string
		invTTLSec   int
		invMaxUses  int
		invCertDays int
	)
	inviteCmd := &cobra.Command{
		Use:   "invite",
		Short: i18n.T("cluster.invite.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			req := model.ClusterInviteRequest{
				Tier:        model.ClusterTier(strings.ToLower(strings.TrimSpace(invTier))),
				NodeName:    strings.TrimSpace(invName),
				Infra:       splitCommaList(invInfra),
				Tags:        splitCommaList(invTags),
				TTLSeconds:  invTTLSec,
				MaxUses:     invMaxUses,
				CertTTLDays: invCertDays,
			}
			var inv model.ClusterInviteView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, "/api/v1/cluster/invites", req, &inv); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, inv)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created Join Token (id=%s tier=%s uses=%d expires=%s)\n\n",
				inv.TokenID, inv.Tier, inv.MaxUses, inv.ExpiresAt.Format("2006-01-02 15:04:05 UTC"))
			fmt.Fprintf(cmd.OutOrStdout(), "  Token:   %s\n", inv.JoinToken)
			fmt.Fprintf(cmd.OutOrStdout(), "  Command: nexxara join %s\n", inv.JoinToken)
			return nil
		},
	}
	inviteCmd.Flags().StringVar(&invTier, "tier", "leaf", i18n.T("cluster.invite.tier"))
	inviteCmd.Flags().StringVar(&invName, "name", "", i18n.T("cluster.invite.name"))
	inviteCmd.Flags().StringVar(&invInfra, "infra", "", i18n.T("cluster.invite.infra"))
	inviteCmd.Flags().StringVar(&invTags, "tags", "", i18n.T("cluster.invite.tags"))
	inviteCmd.Flags().IntVar(&invTTLSec, "ttl", 3600, i18n.T("cluster.invite.ttl"))
	inviteCmd.Flags().IntVar(&invMaxUses, "uses", 1, i18n.T("cluster.invite.uses"))
	inviteCmd.Flags().IntVar(&invCertDays, "cert-ttl-days", 90, i18n.T("cluster.invite.cert_ttl"))

	inviteRevokeCmd := &cobra.Command{
		Use:   "revoke <tokenId>",
		Short: i18n.T("cluster.invite.revoke"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res map[string]any
			path := "/api/v1/cluster/invites/" + url.PathEscape(args[0])
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodDelete, path, nil, &res); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}
	inviteCmd.AddCommand(inviteRevokeCmd)

	invitesCmd := &cobra.Command{
		Use:   "invites",
		Short: i18n.T("cluster.invites.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list []model.ClusterInviteView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/cluster/invites", nil, &list); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, list)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"TOKEN ID", "TIER", "NODE NAME", "USES (REM/MAX)", "EXPIRES"})
			for _, inv := range list {
				tw.AppendRow(table.Row{
					inv.TokenID,
					inv.Tier,
					inv.NodeName,
					fmt.Sprintf("%d/%d", inv.RemainingUses, inv.MaxUses),
					inv.ExpiresAt.Format("2006-01-02 15:04:05Z"),
				})
			}
			tw.Render()
			return nil
		},
	}

	configCmd := &cobra.Command{
		Use:   "config",
		Short: i18n.T("cluster.config.short"),
	}
	configGetCmd := &cobra.Command{
		Use:   "get",
		Short: i18n.T("cluster.config.get"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var view model.ClusterConfigView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/cluster/config", nil, &view); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, view)
		},
	}
	configReloadCmd := &cobra.Command{
		Use:   "reload",
		Short: i18n.T("cluster.config.reload"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var view model.ClusterConfigView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, "/api/v1/cluster/config/reload", nil, &view); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, view)
		},
	}
	var patchFile string
	var patchJSON string
	configPatchCmd := &cobra.Command{
		Use:   "patch",
		Short: i18n.T("cluster.config.patch"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var payload map[string]any
			if strings.TrimSpace(patchFile) != "" {
				raw, err := os.ReadFile(patchFile)
				if err != nil {
					return err
				}
				if err := yaml.Unmarshal(raw, &payload); err != nil {
					return err
				}
			} else if strings.TrimSpace(patchJSON) != "" {
				if err := json.Unmarshal([]byte(patchJSON), &payload); err != nil {
					return err
				}
			} else {
				return fmt.Errorf("either --json or --file is required")
			}
			var view model.ClusterConfigView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPatch, "/api/v1/cluster/config", payload, &view); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, view)
		},
	}
	configPatchCmd.Flags().StringVar(&patchJSON, "json", "", i18n.T("cluster.config.patch.json"))
	configPatchCmd.Flags().StringVarP(&patchFile, "file", "f", "", i18n.T("cluster.config.patch.file"))
	configCmd.AddCommand(configGetCmd, configReloadCmd, configPatchCmd)

	natProbeCmd := &cobra.Command{
		Use:   "nat-probe",
		Short: i18n.T("cluster.nat_probe.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var res model.ClusterNATProbeResult
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, "/api/v1/cluster/nat/probe", nil, &res); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, res)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "PeerID:       %s (reachability=%s)\n", res.PeerID, res.Reachability)
			if res.SignalNodeName != "" || res.SignalPeerID != "" {
				fmt.Fprintf(out, "Signal Peer:  %s (%s) auxProbe=%v\n", res.SignalNodeName, res.SignalPeerID, res.HasAuxProbe)
			}
			fmt.Fprintf(out, "P2P Ready:    %s\n", res.P2PReady)
			fmt.Fprintf(out, "Summary:      %s\n", res.Summary)
			tw := newTableWriter(out)
			tw.AppendHeader(table.Row{"PROTO", "NAT TYPE", "P2P", "OBSERVED PRIMARY", "OBSERVED AUX", "RTT", "ERROR"})
			for _, pr := range []*model.ClusterNATProtoProbeResult{res.UDP, res.TCP} {
				if pr == nil {
					continue
				}
				rtt := "-"
				if pr.LatencyMs > 0 {
					rtt = fmt.Sprintf("%dms", pr.LatencyMs)
				}
				tw.AppendRow(table.Row{
					strings.ToUpper(pr.Proto),
					pr.NATType,
					pr.P2PCapable,
					nonEmptyOr(pr.ObservedPrimary, "-"),
					nonEmptyOr(pr.ObservedAux, "-"),
					rtt,
					nonEmptyOr(pr.Error, "-"),
				})
			}
			tw.Render()
			for _, w := range res.Warnings {
				fmt.Fprintf(out, "Warning: %s\n", w)
			}
			return nil
		},
	}

	cmd.AddCommand(statusCmd, nodesCmd, summaryCmd, resolveCmd, inviteCmd, invitesCmd, configCmd, natProbeCmd, leaveCmd)
	return cmd
}

func splitCommaList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
