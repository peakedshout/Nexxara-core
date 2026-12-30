package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
)

type cliContextEntry struct {
	Endpoint string `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Token    string `json:"token,omitempty" yaml:"token,omitempty"`
	User     string `json:"user,omitempty" yaml:"user,omitempty"`
	Pass     string `json:"pass,omitempty" yaml:"pass,omitempty"`
	TLS      bool   `json:"tls,omitempty" yaml:"tls,omitempty"`
	Insecure bool   `json:"insecure,omitempty" yaml:"insecure,omitempty"`
}

type cliContextStore struct {
	Current  string                     `json:"current,omitempty" yaml:"current,omitempty"`
	Contexts map[string]cliContextEntry `json:"contexts" yaml:"contexts"`
}

func contextStorePath() (string, error) {
	if dir := os.Getenv("NEXXARA_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, "contexts.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".nexxara", "contexts.yaml"), nil
}

func loadContextStore() (*cliContextStore, error) {
	p, err := contextStorePath()
	if err != nil {
		return nil, err
	}
	bs, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &cliContextStore{Contexts: map[string]cliContextEntry{}}, nil
		}
		return nil, err
	}
	var st cliContextStore
	if err := yaml.Unmarshal(bs, &st); err != nil {
		return nil, err
	}
	if st.Contexts == nil {
		st.Contexts = map[string]cliContextEntry{}
	}
	return &st, nil
}

func saveContextStore(st *cliContextStore) error {
	p, err := contextStorePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	bs, err := yaml.Marshal(st)
	if err != nil {
		return err
	}
	return os.WriteFile(p, bs, 0o600)
}

func newContextCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "context",
		Aliases: []string{"ctx"},
		Short:   i18n.T("ctx.short"),
	}

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   i18n.T("ctx.ls.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := loadContextStore()
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, st)
			}
			if len(st.Contexts) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), i18n.T("msg.no_ctx"))
				return nil
			}
			names := make([]string, 0, len(st.Contexts))
			for k := range st.Contexts {
				names = append(names, k)
			}
			sort.Strings(names)
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{
				i18n.T("col.current"),
				i18n.T("col.name"),
				i18n.T("col.endpoint"),
				"TLS",
			})
			for _, name := range names {
				e := st.Contexts[name]
				cur := ""
				if name == st.Current {
					cur = "*"
				}
				tlsCol := ""
				if e.TLS {
					tlsCol = "https"
					if e.Insecure {
						tlsCol = "https (insecure)"
					}
				}
				tw.AppendRow(table.Row{cur, name, e.Endpoint, tlsCol})
			}
			tw.Render()
			return nil
		},
	}

	setCmd := &cobra.Command{
		Use:   "set <name>",
		Short: i18n.T("ctx.set.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := loadContextStore()
			if err != nil {
				return err
			}
			name := args[0]
			entry := st.Contexts[name]
			if gf.endpoint != "" {
				entry.Endpoint = gf.endpoint
			}
			if gf.token != "" {
				entry.Token = gf.token
			}
			if gf.user != "" {
				entry.User = gf.user
			}
			if gf.pass != "" {
				entry.Pass = gf.pass
			}
			if cmd.Flags().Changed("tls") {
				entry.TLS = gf.tls
			}
			if cmd.Flags().Changed("insecure") {
				entry.Insecure = gf.insecure
			}
			st.Contexts[name] = entry
			if st.Current == "" {
				st.Current = name
			}
			if err := saveContextStore(st); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("ctx.saved", name))
			return nil
		},
	}

	useCmd := &cobra.Command{
		Use:   "use <name>",
		Short: i18n.T("ctx.use.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := loadContextStore()
			if err != nil {
				return err
			}
			name := args[0]
			if _, ok := st.Contexts[name]; !ok {
				return fmt.Errorf("context %q not found", name)
			}
			st.Current = name
			if err := saveContextStore(st); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("ctx.used", name))
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete"},
		Short:   i18n.T("ctx.rm.short"),
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := loadContextStore()
			if err != nil {
				return err
			}
			name := args[0]
			delete(st.Contexts, name)
			if st.Current == name {
				st.Current = ""
			}
			if err := saveContextStore(st); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("ctx.removed", name))
			return nil
		},
	}

	cmd.AddCommand(lsCmd, setCmd, useCmd, rmCmd)
	return cmd
}
