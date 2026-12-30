package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/control"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newServeCmd(gf *globalFlags) *cobra.Command {
	var (
		cfgPath  string
		certFile string
		keyFile  string
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: i18n.T("serve.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfgPath == "" && len(args) > 0 {
				cfgPath = args[0]
			}
			if cfgPath == "" {
				return errors.New("manager config path is required (-c manager.yaml)")
			}
			ctx, stop := signal.NotifyContext(gf.buildServeContext(cmd, certFile, keyFile), os.Interrupt, syscall.SIGTERM)
			defer stop()

			return runServePlatform(ctx, func(runCtx context.Context) error {
				c, err := command.Init(runCtx, cfgPath)
				if err != nil {
					return err
				}
				defer func() { _ = c.Close() }()

				if err := c.AsyncServe(); err != nil {
					return err
				}
				startReloadSignalWatcher(runCtx, c)
				listenAddr := c.ListenAddr()
				if listenAddr == "" {
					listenAddr = c.Address()
				}
				fmt.Fprintln(cmd.OutOrStdout(), i18n.T("serve.started", listenAddr))
				err = c.SDKServe()
				if errors.Is(err, context.Canceled) || errors.Is(err, model.ErrManagerClosed) {
					return nil
				}
				return err
			})
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", i18n.T("serve.config"))
	cmd.Flags().StringVar(&certFile, "cert", "", i18n.T("serve.cert"))
	cmd.Flags().StringVar(&keyFile, "key", "", i18n.T("serve.key"))
	return cmd
}

func newRunCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "run",
		Short: i18n.T("run.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfgPath == "" && len(args) > 0 {
				cfgPath = args[0]
			}
			if cfgPath == "" {
				return errors.New("service config path is required (-c service.yaml)")
			}
			bs, err := os.ReadFile(cfgPath)
			if err != nil {
				return err
			}
			abs, err := filepath.Abs(cfgPath)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			ctx = model.SetBaseDirContext(ctx, filepath.Dir(abs))

			var sc model.ServiceConfig
			if err := model.LoadConfig(ctx, bs, &sc); err != nil {
				return err
			}
			err = control.RunStandalone(ctx, &sc)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", i18n.T("run.config"))
	return cmd
}

func newServantCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "__servant",
		Short:  i18n.T("servant.short"),
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			bs, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			var scfg model.ServantConfig
			if err := json.Unmarshal(bs, &scfg); err != nil {
				return err
			}
			s, err := control.NewServant(cmd.Context(), &scfg)
			if err != nil {
				return err
			}
			go func() {
				ctx, cl := context.WithTimeout(cmd.Context(), 10*time.Second)
				defer cl()
				if werr := s.Wait(ctx); werr != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), werr)
					_ = s.Close()
				}
			}()
			return s.Serve()
		},
	}
}
