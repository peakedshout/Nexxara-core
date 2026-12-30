package main

import (
	"bufio"
	"fmt"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/tty"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
)

func newLoginCmd(gf *globalFlags) *cobra.Command {
	var (
		username string
		password string
		saveCtx  string
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: i18n.T("login.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if username == "" {
				username = gf.user
			}
			if password == "" {
				password = gf.pass
			}
			if password == "" {
				if f, ok := cmd.InOrStdin().(*os.File); ok && tty.IsTerminalFD(f.Fd()) {
					prompt := "Password: "
					if i18n.Current() == i18n.LangZH {
						prompt = "密码（输入不回显）: "
					}
					p, err := tty.ReadHiddenLine(f, bufio.NewReader(f), cmd.OutOrStdout(), prompt)
					if err != nil {
						return err
					}
					password = p
				}
			}
			var resp struct {
				Token     string `json:"token"`
				ExpiresAt string `json:"expiresAt"`
				Username  string `json:"username"`
				Role      string `json:"role"`
			}
			if err := command.CallAPIv1JSON(gf.buildClientContext(cmd), http.MethodPost, "/api/v1/auth/login", map[string]string{
				"username": username,
				"password": password,
			}, &resp); err != nil {
				return err
			}
			if saveCtx != "" {
				st, err := loadContextStore()
				if err != nil {
					return err
				}
				entry := st.Contexts[saveCtx]
				if gf.endpoint != "" {
					entry.Endpoint = gf.endpoint
				}
				entry.Token = resp.Token
				st.Contexts[saveCtx] = entry
				if st.Current == "" {
					st.Current = saveCtx
				}
				if err := saveContextStore(st); err != nil {
					return err
				}
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, resp)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Logged in as %s (%s), expires %s\nToken: %s\n", resp.Username, resp.Role, resp.ExpiresAt, resp.Token)
			return nil
		},
	}
	cmd.Flags().StringVarP(&username, "username", "u", "admin", i18n.T("flag.user"))
	cmd.Flags().StringVarP(&password, "password", "p", "", i18n.T("flag.pass"))
	cmd.Flags().StringVar(&saveCtx, "save-ctx", "", i18n.T("login.save_ctx"))
	return cmd
}
