package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/tty"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator/remote"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	cfgGroupLocal     = "local"
	cfgGroupWorkspace = "workspace"
)

func newConfigCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "config",
		Aliases: []string{"cfg"},
		Short:   i18n.T("cfg.short"),
	}

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   i18n.T("cfg.ls.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			view, err := remote.New().EditViewFull(gf.buildClientContext(cmd))
			if err != nil {
				return err
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, view)
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{i18n.T("col.tag"), i18n.T("col.path")})
			for _, u := range view.Service {
				tw.AppendRow(table.Row{"service", u.Path})
			}
			tw.Render()
			return nil
		},
	}

	var getFull bool
	getCmd := &cobra.Command{
		Use:   "get <path>",
		Short: i18n.T("cfg.get.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := remote.New().EditCheckout(gf.buildClientContext(cmd), args[0], getFull)
			if err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}
	getCmd.Flags().BoolVar(&getFull, "full", false, i18n.T("cfg.get.full"))

	var applyFile string
	applyCmd := &cobra.Command{
		Use:   "apply <path>",
		Short: i18n.T("cfg.apply.short"),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				bs  []byte
				err error
			)
			if applyFile == "" || applyFile == "-" {
				bs, err = io.ReadAll(cmd.InOrStdin())
			} else {
				bs, err = os.ReadFile(applyFile)
			}
			if err != nil {
				return err
			}
			if err := remote.New().EditSave(gf.buildClientContext(cmd), args[0], bs); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("cfg.saved", args[0]))
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&applyFile, "file", "f", "", i18n.T("cfg.apply.file"))

	rmCmd := &cobra.Command{
		Use:     "rm <path>",
		Aliases: []string{"delete"},
		Short:   i18n.T("cfg.rm.short"),
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().EditDelete(gf.buildClientContext(cmd), args[0]); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("cfg.deleted", args[0]))
			return nil
		},
	}

	var mvNoReload bool
	mvCmd := &cobra.Command{
		Use:     "mv <from> <to>",
		Aliases: []string{"rename"},
		Short:   i18n.T("cfg.mv.short"),
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := remote.New().EditRename(gf.buildClientContext(cmd), args[0], args[1], !mvNoReload); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("cfg.renamed", args[0], args[1]))
			return nil
		},
	}
	mvCmd.Flags().BoolVar(&mvNoReload, "no-reload", false, i18n.T("cfg.mv.no_reload"))

	var (
		valLocal string
		valFile  string
		valTag   string
	)
	validateCmd := &cobra.Command{
		Use:   "validate [path]",
		Short: i18n.T("cfg.validate.short"),
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var targetPath string
			if len(args) == 1 {
				targetPath = args[0]
			}

			var (
				res *model.ValidateResult
				err error
			)
			switch {
			case valLocal != "":
				abs, err := filepath.Abs(valLocal)
				if err != nil {
					return err
				}
				ed := editor.Init(abs)
				res = ed.Validate(cmd.Context(), targetPath, model.ConfigTag(valTag))
				if targetPath == "" && valTag == "" {
					mgrPath := filepath.Join(abs, "manager.yaml")
					if _, sErr := os.Stat(mgrPath); sErr == nil {
						mgrRep := checkManagerConfigFile(cmd.Context(), mgrPath)
						for _, d := range mgrRep.Errors {
							if d.Code == "SERVICE_INVALID" {
								continue
							}
							res.OK = false
							field := d.Field
							if field == "" {
								field = "manager.yaml"
							} else {
								field = "manager.yaml:" + field
							}
							res.Issues = append(res.Issues, model.ValidateIssue{
								Path:    field,
								Tag:     string(model.ConfigTagManager),
								Message: d.Message,
							})
						}
					}
				}
			case valFile != "":
				bs, err := os.ReadFile(valFile)
				if err != nil {
					return err
				}
				if gf.endpoint != "" || gf.ctxName != "" {
					res, err = remote.New().EditValidateBytes(gf.buildClientContext(cmd), targetPath, bs)
					if err != nil {
						return err
					}
				} else {
					abs, _ := filepath.Abs(valFile)
					wsRoot := filepath.Dir(abs)
					if filepath.Base(wsRoot) == "service" {
						parent := filepath.Dir(wsRoot)
						if _, err := os.Stat(filepath.Join(parent, "geodata")); err == nil {
							wsRoot = parent
						} else if _, err := os.Stat(filepath.Join(parent, "manager.yaml")); err == nil {
							wsRoot = parent
						} else if _, err := os.Stat(filepath.Join(parent, "manager.json")); err == nil {
							wsRoot = parent
						} else if _, err := os.Stat(filepath.Join(parent, "manager.toml")); err == nil {
							wsRoot = parent
						}
					}
					ed := editor.Init(wsRoot)
					res = ed.ValidateBytes(cmd.Context(), targetPath, bs)
				}
			default:
				res, err = remote.New().EditValidate(gf.buildClientContext(cmd), targetPath, model.ConfigTag(valTag))
				if err != nil {
					return err
				}
			}

			if isStructuredOutput(gf.output) {
				if err := writeStructured(cmd.OutOrStdout(), gf.output, res); err != nil {
					return err
				}
				if !res.OK {
					return fmt.Errorf("%s", i18n.T("cfg.validate.failed", res.Scope, len(res.Issues)))
				}
				return nil
			}
			if res.OK {
				fmt.Fprintln(cmd.OutOrStdout(), i18n.T("cfg.validate.ok", res.Scope))
				return nil
			}
			tw := newTableWriter(cmd.OutOrStdout())
			tw.AppendHeader(table.Row{i18n.T("col.path"), i18n.T("col.tag"), i18n.T("col.message")})
			for _, iss := range res.Issues {
				tw.AppendRow(table.Row{iss.Path, iss.Tag, iss.Message})
			}
			tw.Render()
			return fmt.Errorf("%s", i18n.T("cfg.validate.failed", res.Scope, len(res.Issues)))
		},
	}
	validateCmd.Flags().StringVar(&valLocal, "local", "", i18n.T("cfg.validate.local"))
	validateCmd.Flags().StringVarP(&valFile, "file", "f", "", i18n.T("cfg.validate.file"))
	validateCmd.Flags().StringVar(&valTag, "tag", "", i18n.T("cfg.validate.tag"))

	unusedCmd := &cobra.Command{
		Use:   "unused",
		Short: i18n.T("cfg.unused.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := remote.New().EditUnused(gf.buildClientContext(cmd))
			if err != nil {
				return err
			}
			return writeStructured(cmd.OutOrStdout(), gf.output, res)
		},
	}

	var editCfgPath string
	editCmd := &cobra.Command{
		Use:     "edit [manager.yaml|workspace-dir]",
		GroupID: cfgGroupLocal,
		Short:   i18n.T("cfg.edit.short"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := resolveDefaultManagerConfigPath(editCfgPath, args)
			return runConfigEditWizard(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), target)
		},
	}
	editCmd.Flags().StringVarP(&editCfgPath, "config", "c", "", i18n.T("cfg.check.config"))

	var (
		hashAlgo  string
		hashStdin bool
	)
	hashCmd := &cobra.Command{
		Use:     "hash [secret]",
		GroupID: cfgGroupLocal,
		Short:   i18n.T("cfg.hash.short"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var secret string
			switch {
			case len(args) == 1:
				secret = args[0]
			case hashStdin:
				bs, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4096))
				if err != nil {
					return err
				}
				secret = strings.TrimRight(string(bs), "\r\n")
			default:
				in := cmd.InOrStdin()
				reader := bufio.NewReader(in)
				zh := i18n.Current() == i18n.LangZH
				confirmPrompt := "Confirm secret: "
				mismatchMsg := "Entries do not match; please try again (or press Enter to cancel)."
				if zh {
					confirmPrompt = "再次输入以确认凭据: "
					mismatchMsg = "两次输入不一致，请重新输入（直接回车取消）。"
				}
				val, ok, err := tty.PromptSecretWithConfirm(in, reader, cmd.OutOrStdout(), i18n.T("cfg.hash.prompt"), confirmPrompt, mismatchMsg, nil)
				if err != nil {
					return err
				}
				if ok {
					secret = val
				}
			}
			if secret == "" {
				return fmt.Errorf("%s", i18n.T("cfg.hash.empty"))
			}
			hashed, err := pcrypto.HashSecret(hashAlgo, secret)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), hashed)
			return err
		},
	}
	hashCmd.Flags().StringVar(&hashAlgo, "algo", pcrypto.SecretAlgoArgon2id, i18n.T("cfg.hash.algo"))
	hashCmd.Flags().BoolVar(&hashStdin, "stdin", false, i18n.T("cfg.hash.stdin"))

	var checkCfgPath string
	checkCmd := &cobra.Command{
		Use:     "check [manager.yaml|workspace-dir]",
		GroupID: cfgGroupLocal,
		Short:   i18n.T("cfg.check.short"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := resolveDefaultManagerConfigPath(checkCfgPath, args)
			rep := checkManagerConfigFile(cmd.Context(), target)
			if isStructuredOutput(gf.output) {
				if err := writeStructured(cmd.OutOrStdout(), gf.output, rep); err != nil {
					return err
				}
			} else {
				renderManagerCheckReport(cmd.OutOrStdout(), rep)
			}
			if !rep.OK {
				return fmt.Errorf("%s", i18n.T("cfg.check.failed", len(rep.Errors)))
			}
			return nil
		},
	}
	checkCmd.Flags().StringVarP(&checkCfgPath, "config", "c", "", i18n.T("cfg.check.config"))

	var templateRemote bool
	templateCmd := &cobra.Command{
		Use:     "template [standalone|seed|member|leaf|full]",
		GroupID: cfgGroupLocal,
		Short:   i18n.T("cfg.template.short"),
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if templateRemote {
				var res map[string]any
				if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodGet, "/api/v1/templates", nil, &res); err != nil {
					return err
				}
				return writeStructured(cmd.OutOrStdout(), gf.output, res)
			}
			role := "standalone"
			if len(args) == 1 {
				role = args[0]
			}
			text, err := renderManagerTemplate(managerTemplateOptions{
				Role:           role,
				NeedColor:      true,
				IncludeSecrets: false,
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), text)
			return err
		},
	}
	templateCmd.Flags().BoolVar(&templateRemote, "remote", false, i18n.T("cfg.template.remote"))

	cmd.AddGroup(
		&cobra.Group{ID: cfgGroupLocal, Title: i18n.T("cfg.group.local")},
		&cobra.Group{ID: cfgGroupWorkspace, Title: i18n.T("cfg.group.workspace")},
	)
	for _, sub := range []*cobra.Command{lsCmd, getCmd, applyCmd, mvCmd, rmCmd, validateCmd, unusedCmd} {
		sub.GroupID = cfgGroupWorkspace
	}

	cmd.AddCommand(checkCmd, editCmd, hashCmd, templateCmd, lsCmd, getCmd, applyCmd, mvCmd, rmCmd, validateCmd, unusedCmd)
	return cmd
}
