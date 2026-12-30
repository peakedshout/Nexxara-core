package command

import (
	"net/url"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	CmdProject = model.Project
)

var CmdVersion = model.Version

const (
	CmdHClientName    = "call-client-name"
	CmdHClientVersion = "call-client-version"
)

const (
	CmdPing = "ping"
	CmdInfo = "info"

	CmdClose      = "close"
	CmdReload     = "reload"
	CmdReloadView = "reload_view"
	CmdConfig     = "config"
	CmdManageView = "manage_view"
	CmdDiag       = "diag"

	CmdLinkView        = "link_view"
	CmdLinkStart       = "link_start"
	CmdLinkStop        = "link_stop"
	CmdLinkReload      = "link_reload"
	CmdLinkLog         = "link_log"
	CmdLinkSessionList = "link_session_list"
	CmdLinkSessionView = "link_session_view"

	CmdEditViewFull = "edit_view_full"
	CmdEditView     = "edit_view"
	CmdEditReload   = "edit_reload"
	CmdEditLoad     = "edit_load"
	CmdEditSave     = "edit_save"
	CmdEditDelete   = "edit_delete"
	CmdEditCheckout = "edit_checkout"
	CmdEditViewUrl  = "edit_view_url"
	CmdEditValidate = "edit_validate"
	CmdEditUnused   = "edit_unused"

	CmdModuleList     = "module_list"
	CmdModuleTemplate = "module_template"
)

var (
	FlagList = []string{
		CmdPing, CmdInfo,
		CmdClose, CmdReload, CmdReloadView, CmdConfig,
		CmdManageView, CmdDiag,
		CmdLinkView, CmdLinkStart, CmdLinkStop, CmdLinkReload, CmdLinkLog, CmdLinkSessionList, CmdLinkSessionView,
		CmdEditViewFull, CmdEditView, CmdEditReload, CmdEditLoad, CmdEditSave, CmdEditDelete, CmdEditCheckout, CmdEditViewUrl, CmdEditValidate, CmdEditUnused,
		CmdModuleList, CmdModuleTemplate,
	}
)

type Info struct {
	Core    string   `json:"core" yaml:"core" toml:"core"`
	Version string   `json:"version" yaml:"version" toml:"version"`
	Flag    []string `json:"flag" yaml:"flag" toml:"flag"`
}

const (
	UrlPath = "path"
	UrlTag  = "tag"
	UrlFull = "full"
	UrlId   = "id"
	UrlPeer = "peer"
)

func QueryFormat(f string, args ...string) string {
	v := make(url.Values)
	for i := 0; i+1 < len(args); i += 2 {
		v.Add(args[i], args[i+1])
	}
	if len(v) == 0 {
		return f
	}
	return f + "?" + v.Encode()
}
