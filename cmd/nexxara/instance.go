package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator/remote"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newInstanceCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "instance",
		Aliases: []string{"inst", "ps"},
		Short:   i18n.T("inst.short"),
	}

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   i18n.T("inst.ls.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := gf.buildClientContext(cmd)
			list, err := remote.New().LinkView(ctx)
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, list)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{
				i18n.T("col.index"),
				i18n.T("col.id"),
				i18n.T("col.path"),
				i18n.T("col.state"),
				i18n.T("col.event"),
				i18n.T("col.in_traffic"),
				i18n.T("col.out_traffic"),
				i18n.T("col.error"),
			})
			for i, u := range list {
				inStr, outStr := "-", "-"
				if u.InMonitor != nil {
					inStr = fmt.Sprintf("%s / %s", formatBytes(u.InMonitor.RCount), formatBytes(u.InMonitor.WCount))
				}
				if u.OutMonitor != nil {
					outStr = fmt.Sprintf("%s / %s", formatBytes(u.OutMonitor.RCount), formatBytes(u.OutMonitor.WCount))
				}
				instID := u.InstanceId
				if instID == "" {
					instID = u.Id
				}
				tw.AppendRow(table.Row{i + 1, instID, u.Path, u.State, u.LastEvent, inStr, outStr, u.LastError})
			}
			tw.Render()
			return nil
		},
	}

	startCmd := &cobra.Command{
		Use:   "start <path>",
		Short: i18n.T("inst.start.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().LinkStart(gf.buildClientContext(cmd), args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.ok"))
			return nil
		},
	}

	stopCmd := &cobra.Command{
		Use:   "stop <path>",
		Short: i18n.T("inst.stop.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().LinkStop(gf.buildClientContext(cmd), args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.ok"))
			return nil
		},
	}

	restartCmd := &cobra.Command{
		Use:   "restart <path>",
		Short: i18n.T("inst.restart.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().LinkRestart(gf.buildClientContext(cmd), args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.ok"))
			return nil
		},
	}

	reloadCmd := &cobra.Command{
		Use:   "reload <path>",
		Short: i18n.T("inst.reload.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().LinkReload(gf.buildClientContext(cmd), args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.ok"))
			return nil
		},
	}

	var (
		instLogTail      int
		instLogLevel     string
		instLogComponent string
		instLogSearch    string
		instLogFollow    bool
	)
	logsCmd := &cobra.Command{
		Use:   "logs <path>",
		Short: i18n.T("inst.logs.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := gf.buildClientContext(cmd)
			q := model.LogQuery{
				Tail:      instLogTail,
				Level:     instLogLevel,
				Component: instLogComponent,
				Search:    instLogSearch,
			}
			rb := remote.New()
			if instLogFollow {
				sCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
				defer stop()
				format := "text"
				if isStructuredOutput(gf.output) {
					format = "json"
				}
				rc, err := rb.InstanceLogsStream(sCtx, args[0], q, format)
				if err != nil {
					return err
				}
				defer rc.Close()
				_, err = io.Copy(cmd.OutOrStdout(), rc)
				return err
			}
			snap, err := rb.InstanceLogs(ctx, args[0], q)
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, snap)
			}
			for _, e := range snap.Entries {
				_, _ = io.WriteString(cmd.OutOrStdout(), e.FormatText())
			}
			return nil
		},
	}
	logsCmd.Flags().IntVar(&instLogTail, "tail", 200, i18n.T("logs.tail"))
	logsCmd.Flags().StringVar(&instLogLevel, "level", "", i18n.T("logs.level"))
	logsCmd.Flags().StringVar(&instLogComponent, "component", "", i18n.T("logs.component"))
	logsCmd.Flags().StringVar(&instLogSearch, "search", "", i18n.T("logs.search"))
	logsCmd.Flags().BoolVarP(&instLogFollow, "follow", "f", false, i18n.T("logs.follow"))

	cmd.AddCommand(lsCmd, startCmd, stopCmd, restartCmd, reloadCmd, logsCmd)
	return cmd
}
