//go:build !no_admission

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newAdmissionCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admission",
		Short: i18n.T("admission.short"),
	}

	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: i18n.T("admission.policy.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var view model.AdmissionPolicyView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/admission/policy", nil, &view); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, view)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"KEY", "VALUE"})
			scope := "all"
			if len(view.ScopeTiers) > 0 {
				scope = strings.Join(view.ScopeTiers, ",")
			}
			tw.AppendRows([]table.Row{
				{"Enabled", view.Enabled},
				{"Mode", view.Mode},
				{"ScopeTiers", scope},
				{"Blacklist", len(view.Blacklist)},
				{"Whitelist", len(view.Whitelist)},
			})
			tw.Render()
			return nil
		},
	}

	var mode string
	var scopeTiers string
	setPolicyCmd := &cobra.Command{
		Use:   "set-policy",
		Short: i18n.T("admission.setpolicy.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			body := map[string]any{
				"mode": strings.TrimSpace(mode),
			}
			if cmd.Flags().Changed("scope") {
				var tiers []string
				for _, t := range strings.Split(scopeTiers, ",") {
					if s := strings.TrimSpace(t); s != "" {
						tiers = append(tiers, s)
					}
				}
				body["scopeTiers"] = tiers
			}
			var view model.AdmissionPolicyView
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPut, "/api/v1/admission/policy", body, &view); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, view)
		},
	}
	setPolicyCmd.Flags().StringVar(&mode, "mode", string(model.AdmissionModeDenylist), i18n.T("admission.flag.mode"))
	setPolicyCmd.Flags().StringVar(&scopeTiers, "scope", "", i18n.T("admission.flag.scope"))

	cmd.AddCommand(
		policyCmd,
		setPolicyCmd,
		newAdmissionListCmd(gf, "blacklist", "/api/v1/admission/blacklist", i18n.T("admission.blacklist.short")),
		newAdmissionListCmd(gf, "whitelist", "/api/v1/admission/whitelist", i18n.T("admission.whitelist.short")),
	)
	return cmd
}

func newAdmissionListCmd(gf *globalFlags, name, basePath, short string) *cobra.Command {
	listRoot := &cobra.Command{
		Use:   name,
		Short: short,
	}

	lsCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   i18n.T("admission.list.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var entries []model.AdmissionEntry
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, basePath, nil, &entries); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, entries)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{"PEER ID", "REASON", "CREATED AT", "EXPIRES AT"})
			for _, e := range entries {
				created := "-"
				if !e.CreatedAt.IsZero() {
					created = e.CreatedAt.Format(time.RFC3339)
				}
				expires := "permanent"
				if e.ExpiresAt != nil && !e.ExpiresAt.IsZero() {
					expires = e.ExpiresAt.Format(time.RFC3339)
				}
				tw.AppendRow(table.Row{e.PeerID, e.Reason, created, expires})
			}
			tw.Render()
			return nil
		},
	}

	var reason string
	var ttlSeconds int
	addCmd := &cobra.Command{
		Use:   "add <peerId>",
		Short: i18n.T("admission.add.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if ttlSeconds < 0 {
				return fmt.Errorf("ttl must be non-negative")
			}
			body := map[string]any{
				"peerId":     strings.TrimSpace(args[0]),
				"reason":     strings.TrimSpace(reason),
				"ttlSeconds": ttlSeconds,
			}
			var res map[string]any
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, basePath, body, &res); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}
	addCmd.Flags().StringVar(&reason, "reason", "", i18n.T("admission.flag.reason"))
	addCmd.Flags().IntVar(&ttlSeconds, "ttl", 0, i18n.T("admission.flag.ttl"))

	rmCmd := &cobra.Command{
		Use:     "remove <peerId>",
		Aliases: []string{"rm", "del"},
		Short:   i18n.T("admission.remove.short"),
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res map[string]any
			target := basePath + "/" + url.PathEscape(strings.TrimSpace(args[0]))
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodDelete, target, nil, &res); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}

	listRoot.AddCommand(lsCmd, addCmd, rmCmd)
	return listRoot
}
