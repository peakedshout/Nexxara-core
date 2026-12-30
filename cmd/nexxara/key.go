//go:build !no_cluster

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func newKeyCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key",
		Short: i18n.T("key.short"),
	}

	var (
		genOut   string
		genForce bool
	)
	genCmd := &cobra.Command{
		Use:   "gen",
		Short: i18n.T("key.gen.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			abs, err := filepath.Abs(genOut)
			if err != nil {
				return err
			}
			if !genForce {
				if _, err := os.Stat(abs); err == nil {
					return fmt.Errorf("key file already exists: %s (use --force to overwrite)", abs)
				}
			}
			id, err := identity.Generate()
			if err != nil {
				return err
			}
			if err := id.Save(abs); err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, map[string]any{
					"peerId": id.PeerID,
					"path":   abs,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "PeerID: %s\nPath:   %s\n", id.PeerID, abs)
			return nil
		},
	}
	genCmd.Flags().StringVarP(&genOut, "out", "f", "./node.key", i18n.T("key.gen.out"))
	genCmd.Flags().BoolVar(&genForce, "force", false, i18n.T("key.gen.force"))

	var idIn string
	idCmd := &cobra.Command{
		Use:   "id",
		Short: i18n.T("key.id.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			p := idIn
			if len(args) > 0 {
				p = args[0]
			}
			id, err := identity.Load(p)
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, map[string]any{
					"peerId": id.PeerID,
					"path":   p,
				})
			}
			fmt.Fprintln(cmd.OutOrStdout(), id.PeerID)
			return nil
		},
	}
	idCmd.Flags().StringVarP(&idIn, "in", "i", "./node.key", i18n.T("key.id.in"))

	cmd.AddCommand(genCmd, idCmd)
	return cmd
}
