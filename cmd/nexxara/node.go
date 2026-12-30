package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator/remote"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newNodeCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "node",
		Short: i18n.T("node.short"),
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: i18n.T("node.status.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			view, err := remote.New().ManagerView(gf.buildClientContext(cmd))
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, view)
			}
			return writeStructured(cmd.OutOrStdout(), "yaml", view)
		},
	}

	configCmd := &cobra.Command{
		Use:   "config",
		Short: i18n.T("node.config.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := remote.New().ManagerConfig(gf.buildClientContext(cmd))
			if err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, cfg)
		},
	}

	reloadCmd := &cobra.Command{
		Use:   "reload",
		Short: i18n.T("node.reload.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := gf.buildClientContext(cmd)
			rb := remote.New()
			if err := rb.ManagerReload(ctx); err != nil {
				return err
			}
			res, err := rb.ManagerReloadView(ctx)
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, res)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{i18n.T("col.path"), i18n.T("col.action"), i18n.T("col.ok"), i18n.T("col.message")})
			for _, a := range res.Actions {
				tw.AppendRow(table.Row{a.Path, a.Action, a.OK, a.Message})
			}
			tw.Render()
			return nil
		},
	}

	stopCmd := &cobra.Command{
		Use:   "stop",
		Short: i18n.T("node.stop.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().ManagerClose(gf.buildClientContext(cmd)); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.ok"))
			return nil
		},
	}

	var watchTopics string
	watchCmd := &cobra.Command{
		Use:   "watch",
		Short: i18n.T("node.watch.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(gf.buildClientContext(cmd), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var topics []model.EventType
			if strings.TrimSpace(watchTopics) != "" {
				for _, part := range strings.Split(watchTopics, ",") {
					if p := strings.TrimSpace(strings.ToLower(part)); p != "" {
						topics = append(topics, model.EventType(p))
					}
				}
			}
			ch, err := remote.New().SubscribeEvents(ctx, topics)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			for ev := range ch {
				if isStructuredOutput(gf.output) {
					_ = enc.Encode(ev)
					continue
				}
				raw, _ := json.Marshal(ev.Data)
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] #%d %s %s\n",
					ev.Timestamp.Format("15:04:05"), ev.ID, ev.Type, string(raw))
			}
			return nil
		},
	}
	watchCmd.Flags().StringVar(&watchTopics, "topics", "metrics,instance,cluster", i18n.T("node.watch.topics"))

	var (
		logTail      int
		logLevel     string
		logComponent string
		logSearch    string
		logFollow    bool
	)
	logsCmd := &cobra.Command{
		Use:   "logs",
		Short: i18n.T("node.logs.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := gf.buildClientContext(cmd)
			q := model.LogQuery{
				Tail:      logTail,
				Level:     logLevel,
				Component: logComponent,
				Search:    logSearch,
			}
			rb := remote.New()
			if logFollow {
				sCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
				defer stop()
				format := "text"
				if isStructuredOutput(gf.output) {
					format = "json"
				}
				rc, err := rb.NodeLogsStream(sCtx, q, format)
				if err != nil {
					return err
				}
				defer rc.Close()
				_, err = io.Copy(cmd.OutOrStdout(), rc)
				return err
			}
			snap, err := rb.NodeLogs(ctx, q)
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
	logsCmd.Flags().IntVar(&logTail, "tail", 200, i18n.T("logs.tail"))
	logsCmd.Flags().StringVar(&logLevel, "level", "", i18n.T("logs.level"))
	logsCmd.Flags().StringVar(&logComponent, "component", "", i18n.T("logs.component"))
	logsCmd.Flags().StringVar(&logSearch, "search", "", i18n.T("logs.search"))
	logsCmd.Flags().BoolVarP(&logFollow, "follow", "f", false, i18n.T("logs.follow"))

	cmd.AddCommand(statusCmd, configCmd, reloadCmd, watchCmd, logsCmd, stopCmd)
	return cmd
}
