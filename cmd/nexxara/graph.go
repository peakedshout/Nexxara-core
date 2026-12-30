//go:build !no_graph

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func newGraphCmd(gf *globalFlags) *cobra.Command {
	shortKey := "graph.short"
	if !hasCompiledExt("xray") {
		shortKey = "graph.short.noxray"
	}
	cmd := &cobra.Command{
		Use:   "graph",
		Short: i18n.T(shortKey),
	}

	topoCmd := &cobra.Command{
		Use:   "topology",
		Short: i18n.T("graph.topo.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var doc model.GraphDocument
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/graph/topology", nil, &doc); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, doc)
		},
	}

	instCmd := &cobra.Command{
		Use:   "instance <path>",
		Short: i18n.T("graph.inst.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var doc model.GraphDocument
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/graph/instances/"+args[0], nil, &doc); err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, doc)
		},
	}

	var compileFile string
	compileCmd := &cobra.Command{
		Use:   "compile",
		Short: i18n.T("graph.compile.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			bs, err := os.ReadFile(compileFile)
			if err != nil {
				return err
			}
			var doc model.GraphDocument
			if err := json.Unmarshal(bs, &doc); err != nil {
				return err
			}
			res := graph.CompileInstanceGraph(cmd.Context(), "", doc)
			if err := writeStructured(cmd.OutOrStdout(), gf.output, res); err != nil {
				return err
			}
			if !res.Valid {
				return fmt.Errorf("graph compile failed with %d issue(s)", len(res.Issues))
			}
			return nil
		},
	}
	compileCmd.Flags().StringVarP(&compileFile, "file", "f", "", i18n.T("graph.file"))
	_ = compileCmd.MarkFlagRequired("file")

	var meshFile string
	meshCmd := &cobra.Command{
		Use:   "mesh-compile",
		Short: i18n.T("graph.mesh.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			bs, err := os.ReadFile(meshFile)
			if err != nil {
				return err
			}
			var spec model.MeshGraphSpec
			if err := json.Unmarshal(bs, &spec); err != nil {
				return err
			}
			res := graph.CompileMeshGraph(spec)
			if err := writeStructured(cmd.OutOrStdout(), gf.output, res); err != nil {
				return err
			}
			if !res.Valid {
				return fmt.Errorf("mesh graph compile failed with %d issue(s)", len(res.Issues))
			}
			return nil
		},
	}
	meshCmd.Flags().StringVarP(&meshFile, "file", "f", "", i18n.T("graph.file"))
	_ = meshCmd.MarkFlagRequired("file")

	cmd.AddCommand(topoCmd, instCmd, compileCmd, meshCmd)
	return cmd
}
