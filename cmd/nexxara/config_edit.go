package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/tty"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func runConfigEditWizard(ctx context.Context, in io.Reader, out io.Writer, cfgPath string) error {
	return runConfigEditWizardReader(ctx, in, bufio.NewReader(in), out, cfgPath)
}

func runConfigEditWizardReader(ctx context.Context, in io.Reader, reader *bufio.Reader, out io.Writer, cfgPath string) error {
	sess, err := newConfigEditSession(ctx, in, reader, out, cfgPath)
	if err != nil {
		return err
	}
	return sess.run()
}

type configEditSession struct {
	ctx        context.Context
	in         io.Reader
	reader     *bufio.Reader
	out        io.Writer
	absCfg     string
	doc        yaml.Node
	mc         model.ManagerConfig
	zh         bool
	changes    []string
	changedSet map[string]bool
}

func newConfigEditSession(ctx context.Context, in io.Reader, reader *bufio.Reader, out io.Writer, cfgPath string) (*configEditSession, error) {
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		absCfg = cfgPath
	}
	ext := strings.ToLower(filepath.Ext(absCfg))
	if ext != "" && ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("interactive AST editor supports .yaml/.yml files (got %q)", ext)
	}
	origBytes, err := os.ReadFile(absCfg)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", absCfg, err)
	}

	s := &configEditSession{
		ctx:        ctx,
		in:         in,
		reader:     reader,
		out:        out,
		absCfg:     absCfg,
		zh:         i18n.Current() == i18n.LangZH,
		changedSet: make(map[string]bool),
	}
	if err := yaml.Unmarshal(origBytes, &s.doc); err != nil {
		return nil, fmt.Errorf("parse YAML %s: %w", absCfg, err)
	}
	_ = model.LoadConfigOnly(origBytes, &s.mc)
	return s, nil
}

func (s *configEditSession) tr(en, cn string) string {
	if s.zh {
		return cn
	}
	return en
}

func (s *configEditSession) readLine() (string, error) {
	line, err := s.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	trimmed := strings.TrimSpace(line)
	if errors.Is(err, io.EOF) && trimmed == "" {
		return "", io.EOF
	}
	return trimmed, nil
}

func (s *configEditSession) askText(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(s.out, "  %s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(s.out, "  %s: ", prompt)
	}
	line, err := s.readLine()
	if err != nil || line == "" {
		return def
	}
	return line
}

func (s *configEditSession) askYesNo(prompt string, def bool) bool {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	fmt.Fprintf(s.out, "  %s [%s]: ", prompt, hint)
	line, err := s.readLine()
	if err != nil || line == "" {
		return def
	}
	v := strings.ToLower(line)
	return v == "y" || v == "yes"
}

func (s *configEditSession) setScalar(path []string, val any) {
	_ = setYAMLNodeScalar(&s.doc, path, val)
	key := strings.Join(path, ".")
	if !s.changedSet[key] {
		s.changedSet[key] = true
		s.changes = append(s.changes, key)
	}
}

func (s *configEditSession) isDirty() bool {
	return len(s.changes) > 0
}

func (s *configEditSession) changesSummary() string {
	if !s.isDirty() {
		return s.tr("none", "无")
	}
	return strings.Join(s.changes, ", ")
}

func (s *configEditSession) run() error {
	fmt.Fprintf(s.out, "\n=== %s (%s) ===\n%s\n",
		s.tr("Nexxara Interactive Config Editor", "Nexxara 交互式局部配置编辑"),
		s.absCfg,
		s.tr("Only modified fields will be patched; untouched comments, secrets, and service/*.yaml remain intact.",
			"仅修改改动过的字段，原有注释、未修改的凭据及 service/*.yaml 均保持原样。"))

	for {
		s.printMenu()
		defChoice := "q"
		if s.isDirty() {
			defChoice = "s"
		}
		fmt.Fprintf(s.out, "  %s [%s]: ", s.tr("Choose [1-7, c, s, q]", "请选择 [1-7, c, s, q]"), defChoice)
		rawChoice, rErr := s.readLine()
		if errors.Is(rErr, io.EOF) {
			if s.isDirty() {
				fmt.Fprintf(s.out, "\n%s (%s)\n",
					s.tr("Input closed with unsaved changes; discarding.", "输入流已关闭，未保存的修改已放弃。"),
					s.changesSummary())
			}
			return nil
		}
		choice := strings.ToLower(rawChoice)
		if choice == "" {
			choice = defChoice
		}

		edited := false
		switch choice {
		case "1":
			edited = s.editAPIListenAndTLS()
		case "2":
			edited = s.editAPIUserAndPassword()
		case "3":
			edited = s.editAPIBearerToken()
		case "4":
			edited = s.editCluster()
		case "5":
			edited = s.editIdentity()
		case "6":
			edited = s.editAdmission()
		case "7":
			edited = s.editRuntimeAndSession()
		case "c", "check":
			s.previewCheck()
		case "s", "0", "save":
			saved, err := s.saveChanges()
			if err != nil {
				return err
			}
			if saved {
				return nil
			}
		case "q", "quit", "exit":
			done, err := s.confirmExit()
			if err != nil {
				return err
			}
			if done {
				return nil
			}
		default:
			fmt.Fprintf(s.out, "  %s\n", s.tr("Unknown option; choose 1-7, c, s, or q.", "无效选项，请输入 1-7、c、s 或 q。"))
		}

		if edited && s.isDirty() {
			done, err := s.promptAfterEdit()
			if err != nil {
				return err
			}
			if done {
				return nil
			}
		}
	}
}

func (s *configEditSession) printMenu() {
	curListen := model.DefaultAPIListenAddr
	if s.mc.API != nil && strings.TrimSpace(s.mc.API.ListenAddr) != "" {
		curListen = s.mc.API.ListenAddr
	}
	fmt.Fprintf(s.out, "\n%s (role=%s | api=%s | %s: %s)\n",
		s.tr("Select section to edit", "选择要修改的模块"),
		deriveNodeRoleLabel(&s.mc), curListen,
		s.tr("unsaved", "未保存修改"), s.changesSummary())
	fmt.Fprintf(s.out, "  1) %s\n", s.tr("API Listen & HTTPS (api.listenAddr / api.tls)", "监听地址与 HTTPS (api.listenAddr / api.tls)"))
	fmt.Fprintf(s.out, "  2) %s\n", s.tr("Admin Username & Password (api.username / api.password)", "管理员账号与密码 (api.username / api.password)"))
	fmt.Fprintf(s.out, "  3) %s\n", s.tr("Static Bearer Token (api.bearerToken)", "静态 Bearer Token (api.bearerToken)"))
	fmt.Fprintf(s.out, "  4) %s\n", s.tr("Cluster Federation (cluster.*)", "集群联邦配置 (cluster.*)"))
	fmt.Fprintf(s.out, "  5) %s\n", s.tr("Node Identity & CA/CRL (identity.*)", "节点权威身份与 CA/CRL (identity.*)"))
	fmt.Fprintf(s.out, "  6) %s\n", s.tr("Peer Admission Policy (admission.*)", "入网准入治理 (admission.*)"))
	fmt.Fprintf(s.out, "  7) %s\n", s.tr("Runtime, Logging & Idle Timeout (linkMode / logLevel / sessionIdle)", "运行模式 / 日志 / 会话超时"))
	fmt.Fprintf(s.out, "  c) %s\n", s.tr("Run config check preview", "执行 config check 生效预览"))
	fmt.Fprintf(s.out, "  s) %s\n", s.tr("Preview & Save (creates manager.yaml.bak)", "预览并保存退出（自动备份 manager.yaml.bak）"))
	fmt.Fprintf(s.out, "  q) %s\n", s.tr("Quit", "退出"))
}

// promptAfterEdit offers an immediate Save / Continue / Quit step right after a section modifies fields.
func (s *configEditSession) promptAfterEdit() (bool, error) {
	fmt.Fprintf(s.out, "\n  %s: %s\n", s.tr("Pending changes", "待保存修改"), s.changesSummary())
	fmt.Fprintf(s.out, "  %s\n", s.tr("Next: [s] Save & exit (default)  [m] Edit more  [q] Quit", "下一步：[s] 立即保存并退出（默认）  [m] 继续修改其他项  [q] 退出"))
	fmt.Fprintf(s.out, "  %s [s]: ", s.tr("Choose [s/m/q]", "请选择 [s/m/q]"))
	raw, err := s.readLine()
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	switch strings.ToLower(raw) {
	case "", "s", "save":
		return s.saveChanges()
	case "q", "quit", "exit":
		return s.confirmExit()
	default:
		return false, nil
	}
}

// confirmExit enforces a Vim/Nano-style unsaved-changes guard so dirty edits cannot be silently dropped.
func (s *configEditSession) confirmExit() (bool, error) {
	if !s.isDirty() {
		fmt.Fprintln(s.out, s.tr("No changes made.", "未做任何修改。"))
		return true, nil
	}
	for {
		fmt.Fprintf(s.out, "\n  %s: %s\n", s.tr("Unsaved changes detected", "检测到未保存的修改"), s.changesSummary())
		fmt.Fprintf(s.out, "  %s\n", s.tr("[s] Save & exit  [d] Discard changes & exit  [c] Cancel (stay in editor)", "[s] 保存并退出  [d] 放弃修改并退出  [c] 取消返回编辑"))
		fmt.Fprintf(s.out, "  %s [c]: ", s.tr("Choose [s/d/c]", "请选择 [s/d/c]"))
		raw, err := s.readLine()
		if errors.Is(err, io.EOF) {
			fmt.Fprintln(s.out, s.tr("Discarded unsaved changes.", "已放弃未保存的修改。"))
			return true, nil
		}
		switch strings.ToLower(raw) {
		case "s", "save":
			return s.saveChanges()
		case "d", "discard":
			fmt.Fprintln(s.out, s.tr("Discarded unsaved changes.", "已放弃未保存的修改。"))
			return true, nil
		case "", "c", "cancel":
			return false, nil
		default:
			fmt.Fprintf(s.out, "  %s\n", s.tr("Please enter s (save), d (discard), or c (cancel).", "请输入 s（保存）、d（放弃）或 c（取消返回）。"))
		}
	}
}

func (s *configEditSession) editAPIListenAndTLS() bool {
	if s.mc.API == nil {
		s.mc.API = &model.APIConfig{}
	}
	changed := false
	newListen := s.askText(s.tr("api.listenAddr", "管理 API 监听地址 (api.listenAddr)"), nonEmptyOr(s.mc.API.ListenAddr, model.DefaultAPIListenAddr))
	if newListen != s.mc.API.ListenAddr {
		s.mc.API.ListenAddr = newListen
		s.setScalar([]string{"api", "listenAddr"}, newListen)
		changed = true
	}
	newTLS := s.askYesNo(s.tr("Enable HTTPS (api.tls)?", "是否启用管理面 HTTPS (api.tls)？"), s.mc.API.TLS)
	if newTLS != s.mc.API.TLS {
		s.mc.API.TLS = newTLS
		s.setScalar([]string{"api", "tls"}, newTLS)
		changed = true
	}
	if newTLS {
		cf := s.askText(s.tr("api.certFile", "TLS 证书路径 (api.certFile)"), s.mc.API.CertFile)
		if cf != s.mc.API.CertFile {
			s.mc.API.CertFile = cf
			s.setScalar([]string{"api", "certFile"}, cf)
			changed = true
		}
		kf := s.askText(s.tr("api.keyFile", "TLS 私钥路径 (api.keyFile)"), s.mc.API.KeyFile)
		if kf != s.mc.API.KeyFile {
			s.mc.API.KeyFile = kf
			s.setScalar([]string{"api", "keyFile"}, kf)
			changed = true
		}
	}
	return changed
}

func (s *configEditSession) editAPIUserAndPassword() bool {
	if s.mc.API == nil {
		s.mc.API = &model.APIConfig{}
	}
	changed := false
	newUser := s.askText(s.tr("api.username", "管理员用户名 (api.username)"), nonEmptyOr(s.mc.API.Username, "admin"))
	if newUser != s.mc.API.Username {
		s.mc.API.Username = newUser
		s.setScalar([]string{"api", "username"}, newUser)
		changed = true
	}
	newPass, passSet, passErr := tty.PromptSecretWithConfirm(
		s.in, s.reader, s.out,
		fmt.Sprintf("  %s: ", s.tr("New api.password (hidden input, Enter to keep unchanged)", "新管理员密码 api.password（输入不回显，直接回车保持不变）")),
		fmt.Sprintf("  %s: ", s.tr("Confirm new api.password", "再次输入以确认新密码")),
		s.tr("Passwords do not match; please try again (or press Enter to keep unchanged).", "两次输入的密码不一致，请重新输入（直接回车保持原密码不变）。"),
		nil,
	)
	if passErr != nil {
		fmt.Fprintf(s.out, "  error: %v\n", passErr)
		return changed
	}
	if passSet {
		stored, err := promptSecretStorageFormat(s.askText, s.tr, newPass, true)
		if err != nil {
			fmt.Fprintf(s.out, "  error: %v\n", err)
		} else {
			s.mc.API.Password = stored
			s.setScalar([]string{"api", "password"}, stored)
			changed = true
		}
	}
	return changed
}

func (s *configEditSession) editAPIBearerToken() bool {
	if s.mc.API == nil {
		s.mc.API = &model.APIConfig{}
	}
	newTok, tokSet, tokErr := tty.PromptSecretWithConfirm(
		s.in, s.reader, s.out,
		fmt.Sprintf("  %s: ", s.tr("New api.bearerToken (hidden input, Enter to keep unchanged, or type 'gen' for random)", "新 api.bearerToken（输入不回显，直接回车保持不变，输入 gen 自动随机生成）")),
		fmt.Sprintf("  %s: ", s.tr("Confirm new api.bearerToken", "再次输入以确认新 bearerToken")),
		s.tr("Bearer tokens do not match; please try again (or press Enter to keep unchanged).", "两次输入的 bearerToken 不一致，请重新输入（直接回车保持不变）。"),
		func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "gen") },
	)
	if tokErr != nil {
		fmt.Fprintf(s.out, "  error: %v\n", tokErr)
		return false
	}
	if !tokSet {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(newTok), "gen") {
		newTok = idgen.NewToken(24)
		fmt.Fprintf(s.out, "  %s %s\n", s.tr("Generated raw bearerToken (save this now):", "已生成原始 bearerToken（请妥善保存）："), newTok)
	}
	stored, err := promptSecretStorageFormat(s.askText, s.tr, newTok, false)
	if err != nil {
		fmt.Fprintf(s.out, "  error: %v\n", err)
		return false
	}
	s.mc.API.BearerToken = stored
	s.setScalar([]string{"api", "bearerToken"}, stored)
	return true
}

func (s *configEditSession) editCluster() bool {
	if s.mc.Cluster == nil {
		s.mc.Cluster = &model.ClusterConfig{}
	}
	changed := false
	en := s.askYesNo(s.tr("Enable cluster federation (cluster.enable)?", "是否启用联邦集群 (cluster.enable)？"), s.mc.Cluster.Enable)
	if en != s.mc.Cluster.Enable {
		s.mc.Cluster.Enable = en
		s.setScalar([]string{"cluster", "enable"}, en)
		changed = true
	}
	if !en {
		return changed
	}
	cn := s.askText(s.tr("cluster.clusterName", "集群名称 (cluster.clusterName)"), nonEmptyOr(s.mc.Cluster.ClusterName, "prod-mesh"))
	if cn != s.mc.Cluster.ClusterName {
		s.mc.Cluster.ClusterName = cn
		s.setScalar([]string{"cluster", "clusterName"}, cn)
		changed = true
	}
	nn := s.askText(s.tr("cluster.nodeName", "节点名称 (cluster.nodeName)"), s.mc.Cluster.NodeName)
	if nn != s.mc.Cluster.NodeName {
		s.mc.Cluster.NodeName = nn
		s.setScalar([]string{"cluster", "nodeName"}, nn)
		changed = true
	}
	tier := s.askText(s.tr("cluster.tier [seed|member|leaf]", "集群席位 cluster.tier [seed|member|leaf]"), nonEmptyOr(string(s.mc.Cluster.Tier), "member"))
	if tier != string(s.mc.Cluster.Tier) {
		s.mc.Cluster.Tier = model.ClusterTier(tier)
		s.setScalar([]string{"cluster", "tier"}, tier)
		changed = true
	}
	if tier != "leaf" {
		curSig := s.mc.Cluster.Capabilities != nil && s.mc.Cluster.Capabilities.Signal != nil && s.mc.Cluster.Capabilities.Signal.Enable
		newSig := s.askYesNo(s.tr("Enable Signal capability (cluster.capabilities.signal.enable)?", "是否启用信令能力 (cluster.capabilities.signal.enable)？"), curSig)
		if newSig != curSig {
			if s.mc.Cluster.Capabilities == nil {
				s.mc.Cluster.Capabilities = &model.ClusterCapabilitiesConfig{}
			}
			if s.mc.Cluster.Capabilities.Signal == nil {
				s.mc.Cluster.Capabilities.Signal = &model.ClusterSignalCapabilityConfig{}
			}
			s.mc.Cluster.Capabilities.Signal.Enable = newSig
			s.setScalar([]string{"cluster", "capabilities", "signal", "enable"}, newSig)
			changed = true
		}
		curRel := s.mc.Cluster.Capabilities != nil && s.mc.Cluster.Capabilities.Relay != nil && s.mc.Cluster.Capabilities.Relay.Enable
		newRel := s.askYesNo(s.tr("Enable E2EE Relay capability (cluster.capabilities.relay.enable)?", "是否启用中继能力 (cluster.capabilities.relay.enable)？"), curRel)
		if newRel != curRel {
			if s.mc.Cluster.Capabilities == nil {
				s.mc.Cluster.Capabilities = &model.ClusterCapabilitiesConfig{}
			}
			if s.mc.Cluster.Capabilities.Relay == nil {
				s.mc.Cluster.Capabilities.Relay = &model.ClusterRelayCapabilityConfig{}
			}
			s.mc.Cluster.Capabilities.Relay.Enable = newRel
			s.setScalar([]string{"cluster", "capabilities", "relay", "enable"}, newRel)
			changed = true
		}
	}
	newMPTCP := s.askYesNo(s.tr("Enable Multipath TCP (cluster.mptcp)?", "是否启用 Multipath TCP (cluster.mptcp)？"), s.mc.Cluster.MPTCP)
	if newMPTCP != s.mc.Cluster.MPTCP {
		s.mc.Cluster.MPTCP = newMPTCP
		s.setScalar([]string{"cluster", "mptcp"}, newMPTCP)
		changed = true
	}
	return changed
}

func (s *configEditSession) editIdentity() bool {
	if s.mc.Identity == nil {
		s.mc.Identity = &model.IdentityConfig{}
	}
	changed := false
	kp := s.askText(s.tr("identity.keyPath", "节点私钥路径 (identity.keyPath)"), nonEmptyOr(s.mc.Identity.KeyPath, "./node.key"))
	if kp != s.mc.Identity.KeyPath {
		s.mc.Identity.KeyPath = kp
		s.setScalar([]string{"identity", "keyPath"}, kp)
		changed = true
	}
	cp := s.askText(s.tr("identity.certPath", "节点证书路径 (identity.certPath)"), nonEmptyOr(s.mc.Identity.CertPath, "./node.crt"))
	if cp != s.mc.Identity.CertPath {
		s.mc.Identity.CertPath = cp
		s.setScalar([]string{"identity", "certPath"}, cp)
		changed = true
	}
	ca := s.askText(s.tr("identity.caCertPath", "集群 CA 证书路径 (identity.caCertPath)"), nonEmptyOr(s.mc.Identity.CACertPath, "./ca.crt"))
	if ca != s.mc.Identity.CACertPath {
		s.mc.Identity.CACertPath = ca
		s.setScalar([]string{"identity", "caCertPath"}, ca)
		changed = true
	}
	crl := s.askText(s.tr("identity.crlPath", "签名 CRL 路径 (identity.crlPath)"), nonEmptyOr(s.mc.Identity.CRLPath, "./crl.json"))
	if crl != s.mc.Identity.CRLPath {
		s.mc.Identity.CRLPath = crl
		s.setScalar([]string{"identity", "crlPath"}, crl)
		changed = true
	}
	return changed
}

func (s *configEditSession) editAdmission() bool {
	if s.mc.Admission == nil {
		s.mc.Admission = &model.AdmissionConfig{}
	}
	changed := false
	en := s.askYesNo(s.tr("Enable dynamic peer admission (admission.enable)?", "是否启用动态入网准入插件 (admission.enable)？"), s.mc.Admission.Enable)
	if en != s.mc.Admission.Enable {
		s.mc.Admission.Enable = en
		s.setScalar([]string{"admission", "enable"}, en)
		changed = true
	}
	if !en {
		return changed
	}
	mode := s.askText(s.tr("admission.mode [denylist|allowlist]", "准入模式 admission.mode [denylist|allowlist]"), nonEmptyOr(string(s.mc.Admission.Mode), "denylist"))
	if mode != string(s.mc.Admission.Mode) {
		s.mc.Admission.Mode = model.AdmissionMode(mode)
		s.setScalar([]string{"admission", "mode"}, mode)
		changed = true
	}
	return changed
}

func (s *configEditSession) editRuntimeAndSession() bool {
	changed := false
	lmStr := s.askText(s.tr("linkMode [0=builtin, 1=process]", "运行模式 linkMode [0=进程内直调, 1=子进程隔离]"), strconv.Itoa(int(s.mc.LinkMode)))
	if v, pErr := strconv.Atoi(lmStr); pErr == nil && (v == 0 || v == 1) && uint8(v) != s.mc.LinkMode {
		s.mc.LinkMode = uint8(v)
		s.setScalar([]string{"linkMode"}, uint8(v))
		changed = true
	}
	if s.mc.Logger == nil {
		s.mc.Logger = &model.LoggerConfig{}
	}
	lv := strings.ToUpper(s.askText(s.tr("logger.logLevel [DEBUG|INFO|WARN|ERROR]", "日志级别 logger.logLevel [DEBUG|INFO|WARN|ERROR]"), nonEmptyOr(s.mc.Logger.LogLevel, "INFO")))
	if lv != s.mc.Logger.LogLevel {
		s.mc.Logger.LogLevel = lv
		s.setScalar([]string{"logger", "logLevel"}, lv)
		changed = true
	}
	if s.mc.API == nil {
		s.mc.API = &model.APIConfig{}
	}
	idleStr := s.askText(s.tr("api.sessionIdleMinutes (0=disabled)", "滑动空闲吊销分钟数 api.sessionIdleMinutes（0=不启用）"), strconv.Itoa(s.mc.API.SessionIdleMinutes))
	if v, pErr := strconv.Atoi(idleStr); pErr == nil && v >= 0 && v != s.mc.API.SessionIdleMinutes {
		s.mc.API.SessionIdleMinutes = v
		s.setScalar([]string{"api", "sessionIdleMinutes"}, v)
		changed = true
	}
	return changed
}

func (s *configEditSession) previewCheck() {
	curBytes, encErr := encodeYAMLDoc(&s.doc)
	if encErr != nil {
		fmt.Fprintf(s.out, "  encode error: %v\n", encErr)
		return
	}
	rep := checkManagerConfigBytes(s.ctx, s.absCfg, filepath.Dir(s.absCfg), curBytes, true)
	renderManagerCheckReport(s.out, rep)
}

func (s *configEditSession) saveChanges() (bool, error) {
	if !s.isDirty() {
		fmt.Fprintln(s.out, s.tr("No changes made.", "未做任何修改。"))
		return true, nil
	}
	outBytes, encErr := encodeYAMLDoc(&s.doc)
	if encErr != nil {
		return false, encErr
	}
	rep := checkManagerConfigBytes(s.ctx, s.absCfg, filepath.Dir(s.absCfg), outBytes, true)
	renderManagerCheckReport(s.out, rep)
	if !rep.OK {
		if !s.askYesNo(s.tr("Configuration has errors. Save anyway?", "配置存在错误，仍要强制保存吗？"), false) {
			return false, nil
		}
	}
	bakPath, wErr := writeFileWithBackup(s.absCfg, outBytes)
	if wErr != nil {
		return false, wErr
	}
	fmt.Fprintf(s.out, "%s %s", s.tr("Saved:", "已保存："), s.absCfg)
	if bakPath != "" {
		fmt.Fprintf(s.out, " (%s %s)", s.tr("backup:", "已备份："), bakPath)
	}
	fmt.Fprintln(s.out)

	if maybePromptRestartActiveService(s.out, s.askYesNo, s.zh, s.absCfg) {
		return true, nil
	}

	fmt.Fprintln(s.out, s.tr("Tip: Restart the node process or service ('sudo nexxara service restart') for manager.yaml changes to take effect.",
		"提示：manager.yaml 修改需重启节点进程或系统服务（sudo nexxara service restart）后生效。"))
	return true, nil
}
