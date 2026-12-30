#!/bin/sh
# Nexxara Interactive Installer & CLI Deployer for Linux and macOS (POSIX sh).
# Supports three binary profiles: full (nexxara), seed (nexxara-seed), core (nexxara-core).
#
# Interactive wizard (auto-enabled on TTY with no arguments, or via --wizard / -i):
#   sudo sh deploy/install.sh
#   curl -fsSL https://raw.githubusercontent.com/peakedshout/Nexxara-core/master/deploy/install.sh | sudo sh -s -- -i
#
# Non-interactive / automation examples:
#   sudo sh deploy/install.sh --profile full --local ./bin/nexxara --service -y
#   sudo sh deploy/install.sh --profile seed --name seed --local ./bin/nexxara-seed --service --cap-net-bind -y
#   sudo sh deploy/install.sh --uninstall -y

set -eu

REPO="${NEXXARA_REPO:-peakedshout/Nexxara-core}"
PROFILE="full"
VERSION="${NEXXARA_VERSION:-latest}"
MIRROR="${NEXXARA_MIRROR:-}"
LOCAL_FILE=""
BIN_DIR=""
CONFIG_DIR="/etc/nexxara"
EXPLICIT_CONFIG_DIR=0
SERVICE_NAME="nexxara"
SERVICE_USER="nexxara"
INSTALL_SERVICE=0
CAP_NET_BIND=0
INIT_PRESET="none"
API_LISTEN="127.0.0.1:5202"
INSTALL_COMPLETION=1
INSTALLED_COMPLETIONS=""
UNINSTALL=0
PURGE=0
DRY_RUN=0
SKIP_CHECKSUM=0

WIZARD_MODE="auto" # auto | force | off
NON_INTERACTIVE=0
EXPLICIT_FLAGS=0
EXPLICIT_PROFILE=0
LANG_CODE=""
TTY_FD_IN=""

detect_lang() {
	if [ -n "$LANG_CODE" ]; then
		case "$(printf '%s' "$LANG_CODE" | tr '[:upper:]' '[:lower:]')" in
			zh*) printf 'zh'; return ;;
			*)   printf 'en'; return ;;
		esac
	fi
	for v in "${NEXXARA_LANG:-}" "${LC_ALL:-}" "${LANG:-}"; do
		case "$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" in
			zh*) printf 'zh'; return ;;
		esac
	done
	printf 'en'
}

usage() {
	cat <<'EOF'
Nexxara Installer (Linux / macOS)

Usage:
  install.sh [options]

Mode Options:
  -i, --wizard                 Launch step-by-step interactive installation wizard
  -y, --yes, --non-interactive Skip all interactive prompts (CI / automation mode)
  -L, --lang <en|zh>           Wizard display language (auto-detected from LANG/NEXXARA_LANG)

Install Options:
  --profile <full|seed|core>  Binary profile to install (default: full)
                                 full  -> nexxara (all layers + embedded Xray)
                                 seed -> nexxara-seed (Xray-less Cluster Seed + Signal/Relay)
                                 core  -> nexxara-core (minimal Layer 1+2 microkernel)
  --version <ver>              Release tag to install, e.g. v1.0.0 (default: latest)
  --repo <owner/repo>          GitHub repository (default: peakedshout/Nexxara-core)
  --mirror <base_url>          Custom download base URL hosting archives & SHA256SUMS
  --local <path>               Offline install from local binary or .tar.gz archive
  --bin-dir <dir>              Target binary directory (default: /usr/local/bin or ~/.local/bin)
  --config-dir <dir>           Default workspace directory (default: /etc/nexxara)
  --name <service>             OS service name when --service is set (default: nexxara)
  --user <user>                Linux service user (default: nexxara)
  --service                    Install & start OS background service (systemd / OpenRC / launchd)
  --cap-net-bind               Grant CAP_NET_BIND_SERVICE on Linux systemd (ports <1024 without root)
  --preset <preset>            Workspace preset if manager.yaml does not exist [none|forward|exit|reverse|nxrpc]
  --api-listen <addr>          Management API listen address written to api.listenAddr (default: 127.0.0.1:5202)
  --no-completion              Skip automatic shell completion installation (bash / zsh / fish)
  --uninstall                  Uninstall binary (and OS service if present; preserves config files)
  --purge                      With --uninstall: also remove --config-dir
  --dry-run                    Show planned actions without modifying the system
  --insecure-skip-checksum     Skip SHA256SUMS verification (NOT recommended)
  -h, --help                   Show this help message
EOF
}

# Colors (only enabled on TTY when NO_COLOR is unset)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	C_RESET="$(printf '\033[0m')"
	C_BOLD="$(printf '\033[1m')"
	C_DIM="$(printf '\033[2m')"
	C_CYAN="$(printf '\033[36m')"
	C_GREEN="$(printf '\033[32m')"
	C_YELLOW="$(printf '\033[33m')"
	C_RED="$(printf '\033[31m')"
else
	C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_GREEN="" C_YELLOW="" C_RED=""
fi

log() {
	printf '%s[nexxara-install]%s %s\n' "$C_CYAN" "$C_RESET" "$*"
}

ok() {
	printf '%s[nexxara-install] OK:%s %s\n' "$C_GREEN" "$C_RESET" "$*"
}

warn() {
	printf '%s[nexxara-install] WARN:%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2
}

die() {
	printf '%s[nexxara-install] ERROR:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
		-i|--wizard)
			WIZARD_MODE="force"; shift ;;
		-y|--yes|--non-interactive)
			NON_INTERACTIVE=1; WIZARD_MODE="off"; shift ;;
		-L|--lang)
			[ $# -ge 2 ] || die "--lang requires a value"
			LANG_CODE="$2"; shift 2 ;;
		--profile)
			[ $# -ge 2 ] || die "--profile requires a value"
			PROFILE="$2"; EXPLICIT_PROFILE=1; shift 2 ;;
		--version)
			[ $# -ge 2 ] || die "--version requires a value"
			VERSION="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--repo)
			[ $# -ge 2 ] || die "--repo requires a value"
			REPO="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--mirror)
			[ $# -ge 2 ] || die "--mirror requires a value"
			MIRROR="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--local)
			[ $# -ge 2 ] || die "--local requires a value"
			LOCAL_FILE="$2"; shift 2 ;;
		--bin-dir)
			[ $# -ge 2 ] || die "--bin-dir requires a value"
			BIN_DIR="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--config-dir)
			[ $# -ge 2 ] || die "--config-dir requires a value"
			CONFIG_DIR="$2"; EXPLICIT_CONFIG_DIR=1; EXPLICIT_FLAGS=1; shift 2 ;;
		--name)
			[ $# -ge 2 ] || die "--name requires a value"
			SERVICE_NAME="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--user)
			[ $# -ge 2 ] || die "--user requires a value"
			SERVICE_USER="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--preset)
			[ $# -ge 2 ] || die "--preset requires a value"
			INIT_PRESET="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--api-listen)
			[ $# -ge 2 ] || die "--api-listen requires a value"
			API_LISTEN="$2"; EXPLICIT_FLAGS=1; shift 2 ;;
		--service)
			INSTALL_SERVICE=1; EXPLICIT_FLAGS=1; shift ;;
		--cap-net-bind)
			CAP_NET_BIND=1; EXPLICIT_FLAGS=1; shift ;;
		--no-completion)
			INSTALL_COMPLETION=0; shift ;;
		--uninstall)
			UNINSTALL=1; EXPLICIT_FLAGS=1; shift ;;
		--purge)
			PURGE=1; EXPLICIT_FLAGS=1; shift ;;
		--dry-run)
			DRY_RUN=1; shift ;;
		--insecure-skip-checksum)
			SKIP_CHECKSUM=1; EXPLICIT_FLAGS=1; shift ;;
		-h|--help)
			usage; exit 0 ;;
		*)
			die "unknown option: $1 (use --help)" ;;
	esac
done

UI_LANG="$(detect_lang)"

msg() {
	# msg <en> <zh>
	if [ "$UI_LANG" = "zh" ]; then
		printf '%s' "$2"
	else
		printf '%s' "$1"
	fi
}

detect_os() {
	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	case "$os" in
		linux)  printf 'linux' ;;
		darwin) printf 'darwin' ;;
		*)      die "unsupported OS: $os (use install.ps1 on Windows)" ;;
	esac
}

detect_arch() {
	arch="$(uname -m)"
	case "$arch" in
		x86_64|amd64)  printf 'amd64' ;;
		aarch64|arm64) printf 'arm64' ;;
		armv7l|armv7)  printf 'armv7' ;;
		i386|i686)     printf '386' ;;
		*)             die "unsupported architecture: $arch" ;;
	esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
	IS_ROOT=1
fi

if [ "$EXPLICIT_CONFIG_DIR" -eq 0 ] && [ "$OS" = "darwin" ] && [ "$IS_ROOT" -eq 0 ]; then
	CONFIG_DIR="${HOME}/Library/Application Support/Nexxara"
fi

read_line() {
	# Reads one line from stdin or /dev/tty when piped with --wizard
	if [ -n "$TTY_FD_IN" ]; then
		IFS= read -r REPLY < "$TTY_FD_IN" || return 1
	else
		IFS= read -r REPLY || return 1
	fi
	printf '%s' "$REPLY"
}

ask_text() {
	prompt="$1"
	default_val="$2"
	if [ -n "$default_val" ]; then
		printf '  %s %s[%s]%s: ' "$prompt" "$C_DIM" "$default_val" "$C_RESET" >&2
	else
		printf '  %s: ' "$prompt" >&2
	fi
	ans="$(read_line || true)"
	if [ -z "$ans" ]; then
		printf '%s' "$default_val"
	else
		printf '%s' "$ans"
	fi
}

ask_yes_no() {
	prompt="$1"
	default_yn="$2" # y or n
	if [ "$default_yn" = "y" ]; then
		hint="[Y/n]"
	else
		hint="[y/N]"
	fi
	while :; do
		printf '  %s %s%s%s: ' "$prompt" "$C_DIM" "$hint" "$C_RESET" >&2
		ans="$(read_line || true)"
		ans="$(printf '%s' "$ans" | tr '[:upper:]' '[:lower:]')"
		if [ -z "$ans" ]; then
			[ "$default_yn" = "y" ] && return 0 || return 1
		fi
		case "$ans" in
			y|yes) return 0 ;;
			n|no)  return 1 ;;
			*)     printf '  %s\n' "$(msg "Please enter y or n." "请输入 y 或 n。")" >&2 ;;
		esac
	done
}

step_header() {
	num="$1"
	total="$2"
	title="$3"
	printf '\n%s[%s/%s] %s%s\n' "${C_BOLD}${C_CYAN}" "$num" "$total" "$title" "$C_RESET" >&2
	printf '%s──────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET" >&2
}

profile_bin_name() {
	case "$1" in
		full)  printf 'nexxara' ;;
		seed)  printf 'nexxara-seed' ;;
		core)  printf 'nexxara-core' ;;
		*)     die "invalid --profile '$1' (expected: full, seed, core)" ;;
	esac
}

LOCAL_DETECTED_PROFILE=""
LOCAL_VERSION_LINE=""

probe_binary_version() {
	probe_bin="$1"
	case "$probe_bin" in
		*/*) ;;
		*)   probe_bin="./${probe_bin}" ;;
	esac
	probe_tmp=""
	if [ ! -x "$probe_bin" ]; then
		probe_tmp="$(mktemp)"
		cp "$probe_bin" "$probe_tmp"
		chmod 0755 "$probe_tmp"
		probe_bin="$probe_tmp"
	fi
	out="$("$probe_bin" --version 2>&1 || true)"
	[ -n "$probe_tmp" ] && rm -f "$probe_tmp"
	printf '%s' "$out"
}

# Reconcile PROFILE / BIN_NAME / TARGET_BIN from a binary's --version output.
# Called authoritatively on $STAGED_BIN during actual installation (for all sources:
# local, mirror, GitHub Releases), and also for preview/defaults in wizard or --dry-run.
apply_probed_version() {
	probe_out="$1"
	src_label="$2"
	LOCAL_VERSION_LINE="$(printf '%s' "$probe_out" | head -n 1)"
	parsed_prof="$(printf '%s' "$probe_out" | sed -n 's/.*profile=\([a-z][a-z0-9_-]*\).*/\1/p' | head -n 1)"
	case "$parsed_prof" in
		full|seed|core)
			LOCAL_DETECTED_PROFILE="$parsed_prof"
			if [ "$EXPLICIT_PROFILE" -eq 0 ]; then
				PROFILE="$parsed_prof"
			elif [ "$PROFILE" != "$parsed_prof" ]; then
				warn "$(msg "binary reports profile=${parsed_prof}, but --profile ${PROFILE} was explicitly specified" "二进制自报 profile=${parsed_prof}，但命令行显式指定了 --profile ${PROFILE}")"
			fi
			;;
		custom)
			LOCAL_DETECTED_PROFILE="custom"
			if [ "$EXPLICIT_PROFILE" -eq 0 ]; then
				PROFILE="full"
			fi
			;;
		*)
			if ! printf '%s' "$probe_out" | grep -qi 'version'; then
				detail=""
				[ -n "$LOCAL_VERSION_LINE" ] && detail=" (${LOCAL_VERSION_LINE})"
				die "$(msg "binary failed --version self-check (corrupted or wrong OS/arch?): ${src_label}${detail}" "二进制自检（--version）失败，可能文件损坏或架构不匹配：${src_label}${detail}")"
			fi
			;;
	esac
	BIN_NAME="$(profile_bin_name "$PROFILE")"
	if [ -n "$BIN_DIR" ]; then
		TARGET_BIN="${BIN_DIR}/${BIN_NAME}"
	fi
}

probe_local_artifact() {
	[ -n "$LOCAL_FILE" ] || return 0
	[ -f "$LOCAL_FILE" ] || die "$(msg "local file not found: ${LOCAL_FILE}" "本地文件不存在：${LOCAL_FILE}")"

	probe_out=""
	case "$LOCAL_FILE" in
		*.tar.gz|*.tgz)
			probe_dir="$(mktemp -d)"
			if tar -xzf "$LOCAL_FILE" -C "$probe_dir" 2>/dev/null; then
				cand="$(find "$probe_dir" -maxdepth 3 -type f \( -name 'nexxara' -o -name 'nexxara-seed' -o -name 'nexxara-core' -o -perm -u+x \) ! -name 'LICENSE*' | head -n 1)"
				if [ -n "$cand" ]; then
					probe_out="$(probe_binary_version "$cand")"
				fi
			fi
			rm -rf "$probe_dir"
			;;
		*)
			probe_out="$(probe_binary_version "$LOCAL_FILE")"
			;;
	esac
	apply_probed_version "$probe_out" "$LOCAL_FILE"
}

run_wizard() {
	# When invoked via `curl ... | sh -s -- -i`, $0 is the shell (not a script file) and stdin is the pipe;
	# read user answers from /dev/tty in that case, while still allowing piped answers to `sh deploy/install.sh -i`.
	if [ -z "${NEXXARA_WIZARD_STDIN:-}" ] && [ ! -t 0 ] && [ -r /dev/tty ] && [ ! -f "$0" ]; then
		TTY_FD_IN="/dev/tty"
	fi

	# Step 0: Language selection (only prompted when --lang / -L was not explicitly specified)
	if [ -z "$LANG_CODE" ]; then
		lang_def="2"
		[ "$UI_LANG" = "zh" ] && lang_def="1"
		printf '\n%sLanguage / 选择语言:%s  1) 中文  2) English\n' "$C_BOLD" "$C_RESET" >&2
		lang_choice="$(ask_text "Select / 请选择 [1-2]" "$lang_def")"
		case "$(printf '%s' "$lang_choice" | tr '[:upper:]' '[:lower:]')" in
			1|zh|cn|chinese) UI_LANG="zh" ;;
			*)               UI_LANG="en" ;;
		esac
	fi

	printf '\n%s╭──────────────────────────────────────────────────╮%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET" >&2
	printf '%s│%s  %sNexxara %s (%s/%s)%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET" "$C_BOLD" \
		"$(msg "Installation Wizard" "安装向导")" "$OS" "$ARCH" "$C_RESET" >&2
	printf '%s│%s  %s%s%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET" "$C_DIM" \
		"$(msg "Press Enter to accept [default] values at any step." "每一步直接按回车即可采用 [默认值]，随时可 Ctrl+C 退出。")" "$C_RESET" >&2
	printf '%s╰──────────────────────────────────────────────────╯%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET" >&2

	# When --local is already provided, the user clearly intends to install that specific artifact:
	# skip redundant Action (install/uninstall), Profile (already fixed in the binary), and Source menus.
	local_direct=0
	if [ -n "$LOCAL_FILE" ]; then
		probe_local_artifact
		local_direct=1
		UNINSTALL=0
	fi

	if [ "$local_direct" -eq 0 ]; then
		# Step 1: Operation Mode
		printf '\n%s[1] %s%s\n' "${C_BOLD}${C_CYAN}" "$(msg "Choose Action" "选择操作")" "$C_RESET" >&2
		printf '%s──────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET" >&2
		printf '  1) %s %s(%s)%s\n' "$(msg "Install / Upgrade Nexxara" "安装 / 升级 Nexxara")" "$C_DIM" "$(msg "default" "默认")" "$C_RESET" >&2
		printf '  2) %s\n' "$(msg "Uninstall Nexxara" "卸载已安装的 Nexxara")" >&2
		act_choice="$(ask_text "$(msg "Select option [1-2]" "请选择 [1-2]")" "1")"
		case "$act_choice" in
			2) UNINSTALL=1 ;;
			*) UNINSTALL=0 ;;
		esac
	fi

	if [ "$UNINSTALL" -eq 1 ]; then
		step_header 2 3 "$(msg "Detect & Select Installed Target" "检测并选择要卸载的已安装目标")"
		found_count=0
		found_list=""
		for d in "$BIN_DIR" "/usr/local/bin" "${HOME}/.local/bin"; do
			[ -n "$d" ] || continue
			for b in nexxara nexxara-seed nexxara-core; do
				cand="${d}/${b}"
				[ -f "$cand" ] || continue
				case "
${found_list}
" in
					*"
${cand}
"*) continue ;;
				esac
				found_count=$((found_count + 1))
				if [ -z "$found_list" ]; then
					found_list="$cand"
				else
					found_list="${found_list}
${cand}"
				fi
				printf '  %d) %s\n' "$found_count" "$cand" >&2
			done
		done

		# Also report any detected OS services for convenience.
		detected_svc=""
		for sf in /etc/systemd/system/nexxara*.service /etc/init.d/nexxara* /Library/LaunchDaemons/io.nexxara.*.plist "${HOME}/Library/LaunchAgents"/io.nexxara.*.plist; do
			[ -f "$sf" ] || continue
			sname="$(basename "$sf")"
			sname="${sname%.service}"
			sname="${sname%.plist}"
			sname="${sname#io.nexxara.}"
			if [ -z "$detected_svc" ]; then
				detected_svc="$sname"
			fi
			printf '  %s%s: %s (%s)%s\n' "$C_DIM" "$(msg "Detected OS service" "检测到系统服务")" "$sname" "$sf" "$C_RESET" >&2
		done

		if [ "$found_count" -gt 0 ]; then
			manual_idx=$((found_count + 1))
			printf '  %d) %s\n' "$manual_idx" "$(msg "Specify another path manually" "手动输入其他安装路径")" >&2
			sel="$(ask_text "$(msg "Select target to uninstall [1-${manual_idx}]" "请选择要卸载的目标 [1-${manual_idx}]")" "1")"
			picked="$(printf '%s\n' "$found_list" | sed -n "${sel}p" 2>/dev/null || true)"
			if [ -n "$picked" ]; then
				BIN_DIR="$(dirname "$picked")"
				picked_bin="$(basename "$picked")"
				case "$picked_bin" in
					nexxara-seed) PROFILE="seed" ;;
					nexxara-core)  PROFILE="core" ;;
					*)             PROFILE="full" ;;
				esac
				BIN_NAME="$picked_bin"
			else
				BIN_DIR="$(ask_text "$(msg "Installed binary directory" "二进制所在目录")" "${BIN_DIR:-/usr/local/bin}")"
				b_in="$(ask_text "$(msg "Binary name [nexxara|nexxara-seed|nexxara-core]" "二进制名称 [nexxara|nexxara-seed|nexxara-core]")" "nexxara")"
				case "$b_in" in
					nexxara-seed|seed) PROFILE="seed" ;;
					nexxara-core|core)   PROFILE="core" ;;
					*)                   PROFILE="full" ;;
				esac
				BIN_NAME="$(profile_bin_name "$PROFILE")"
			fi
		else
			printf '  %s%s%s\n' "$C_YELLOW" "$(msg "No Nexxara binary detected in default paths (/usr/local/bin, ~/.local/bin)." "未在默认路径（/usr/local/bin、~/.local/bin）检测到已安装的 Nexxara。")" "$C_RESET" >&2
			if ! ask_yes_no "$(msg "Specify a custom install path to uninstall manually?" "是否手动指定其他路径进行卸载？")" "n"; then
				log "$(msg "Nothing to uninstall. Exiting." "无需卸载，已退出。")"
				exit 0
			fi
			BIN_DIR="$(ask_text "$(msg "Installed binary directory" "二进制所在目录")" "/usr/local/bin")"
			b_in="$(ask_text "$(msg "Binary name [nexxara|nexxara-seed|nexxara-core]" "二进制名称 [nexxara|nexxara-seed|nexxara-core]")" "nexxara")"
			case "$b_in" in
				nexxara-seed|seed) PROFILE="seed" ;;
				nexxara-core|core)   PROFILE="core" ;;
				*)                   PROFILE="full" ;;
			esac
			BIN_NAME="$(profile_bin_name "$PROFILE")"
		fi

		default_un_svc="${detected_svc:-$SERVICE_NAME}"
		SERVICE_NAME="$(ask_text "$(msg "OS service name to remove (if registered)" "要移除的系统服务名称（如已托管）")" "$default_un_svc")"
		if [ "$SERVICE_NAME" != "nexxara" ] && [ "$CONFIG_DIR" = "/etc/nexxara" ] && [ -d "/etc/nexxara/${SERVICE_NAME}" ]; then
			CONFIG_DIR="/etc/nexxara/${SERVICE_NAME}"
		fi
		CONFIG_DIR="$(ask_text "$(msg "Workspace config directory" "配置工作区目录")" "$CONFIG_DIR")"
		if ask_yes_no "$(msg "Also purge config directory (${CONFIG_DIR})? [DANGEROUS]" "是否同时清空配置目录 (${CONFIG_DIR})？[慎选]")" "n"; then
			PURGE=1
		else
			PURGE=0
		fi

		step_header 3 3 "$(msg "Review & Confirm Uninstall" "核对并确认卸载")"
		printf '  %-18s %s\n' "$(msg "Binary:" "二进制：")" "${BIN_DIR}/${BIN_NAME}" >&2
		printf '  %-18s %s\n' "$(msg "Service:" "服务名：")" "${SERVICE_NAME}" >&2
		printf '  %-18s %s (purge=%s)\n' "$(msg "Config dir:" "配置目录：")" "${CONFIG_DIR}" "$PURGE" >&2
		if ! ask_yes_no "$(msg "Proceed with uninstall?" "确认执行卸载？")" "n"; then
			log "$(msg "Cancelled by user." "已取消操作。")"
			exit 0
		fi
		return
	fi

	if [ -z "$BIN_DIR" ]; then
		if [ "$IS_ROOT" -eq 1 ]; then
			BIN_DIR="/usr/local/bin"
		else
			BIN_DIR="${HOME}/.local/bin"
		fi
	fi

	if [ "$local_direct" -eq 1 ]; then
		BIN_NAME="$(profile_bin_name "$PROFILE")"
		total_steps=3
		step_header 1 "$total_steps" "$(msg "Confirm Local Artifact & Install Path" "确认本地产物与安装路径")"
		printf '  %-18s %s\n' "$(msg "Local Artifact:" "本地产物：")" "$LOCAL_FILE" >&2
		if [ -n "$LOCAL_VERSION_LINE" ]; then
			printf '  %-18s %s\n' "$(msg "Binary Info:" "二进制信息：")" "$LOCAL_VERSION_LINE" >&2
		fi
		printf '  %-18s %s -> %s\n' "$(msg "Target Binary:" "目标安装名：")" "$PROFILE" "$BIN_NAME" >&2
		BIN_DIR="$(ask_text "$(msg "Binary install directory" "二进制安装目录")" "$BIN_DIR")"
		svc_step=2
		confirm_step=3
	else
		total_steps=5
		if [ "$EXPLICIT_PROFILE" -eq 0 ]; then
			# Step 2/5: Binary Profile (Install / Upgrade flow)
			step_header 2 "$total_steps" "$(msg "Select Binary Profile" "选择部署档位（Profile）")"
			printf '  1) %sfull%s  -> nexxara       (%s) %s[%s]%s\n' "$C_BOLD" "$C_RESET" \
				"$(msg "Full node: embedded Xray + nxrpc + Cluster + Admission + Graph" "全量节点：嵌入式 Xray + nxrpc + 联邦集群 + 准入 + 图工作台")" \
				"$C_DIM" "$(msg "default" "默认")" "$C_RESET" >&2
			printf '  2) %sseed%s  -> nexxara-seed (%s)\n' "$C_BOLD" "$C_RESET" \
				"$(msg "Xray-less Cluster Seed: Control Plane + Signal + E2EE Relay" "无 Xray 轻量化集群核心节点：控制面 + 信令 + E2EE 中继")" >&2
			printf '  3) %score%s  -> nexxara-core  (%s)\n' "$C_BOLD" "$C_RESET" \
				"$(msg "Minimal Layer 1+2 microkernel only" "极简 L1+L2 微内核管理底座")" >&2
			prof_default="1"
			[ "$PROFILE" = "seed" ] && prof_default="2"
			[ "$PROFILE" = "core" ] && prof_default="3"
			prof_choice="$(ask_text "$(msg "Select profile [1-3]" "请选择档位 [1-3]")" "$prof_default")"
			case "$prof_choice" in
				2|seed) PROFILE="seed" ;;
				3|core)  PROFILE="core" ;;
				*)       PROFILE="full" ;;
			esac
		fi
		BIN_NAME="$(profile_bin_name "$PROFILE")"

		# Step 3/5: Artifact Source & Install Path
		step_header 3 "$total_steps" "$(msg "Artifact Source & Install Path" "选择安装来源与路径")"
		local_hint=""
		for cand in "./${BIN_NAME}-${OS}-${ARCH}" "./${BIN_NAME}" "./bin/${BIN_NAME}" "./bin/release/${BIN_NAME}-${OS}-${ARCH}"; do
			if [ -f "$cand" ]; then
				local_hint="$cand"
				break
			fi
		done
		printf '  1) %s\n' "$(msg "GitHub Releases (online download + mandatory SHA256 verification)" "GitHub Releases 在线下载（强制 SHA256SUMS 校验）")" >&2
		printf '  2) %s\n' "$(msg "Custom Mirror / Private HTTP Server" "自定义镜像源 / 内网 HTTP 文件源")" >&2
		if [ -n "$local_hint" ]; then
			printf '  3) %s %s(%s: %s)%s\n' "$(msg "Local offline binary or .tar.gz archive" "本地离线二进制或 .tar.gz 压缩包")" "$C_DIM" "$(msg "detected" "已检测到")" "$local_hint" "$C_RESET" >&2
		else
			printf '  3) %s\n' "$(msg "Local offline binary or .tar.gz archive" "本地离线二进制或 .tar.gz 压缩包")" >&2
		fi
		src_default="1"
		[ -n "$MIRROR" ] && src_default="2"
		[ -n "$local_hint" ] && src_default="3"
		src_choice="$(ask_text "$(msg "Select source [1-3]" "请选择安装来源 [1-3]")" "$src_default")"
		case "$src_choice" in
			2)
				LOCAL_FILE=""
				MIRROR="$(ask_text "$(msg "Mirror base URL (hosting archives & SHA256SUMS)" "镜像根地址（包含压缩包与 SHA256SUMS）")" "$MIRROR")"
				[ -n "$MIRROR" ] || die "$(msg "Mirror URL cannot be empty" "镜像地址不能为空")"
				ver_def="$VERSION"
				[ "$ver_def" = "latest" ] && ver_def="v1.0.0"
				VERSION="$(ask_text "$(msg "Release version tag (e.g. v1.0.0)" "发布版本号（如 v1.0.0）")" "$ver_def")"
				;;
			3)
				MIRROR=""
				LOCAL_FILE="$(ask_text "$(msg "Path to local binary or .tar.gz" "本地二进制或 .tar.gz 路径")" "$local_hint")"
				[ -n "$LOCAL_FILE" ] || die "$(msg "Local path cannot be empty" "本地路径不能为空")"
				EXPLICIT_PROFILE=0
				probe_local_artifact
				if [ -n "$LOCAL_VERSION_LINE" ]; then
					printf '  %-18s %s\n' "$(msg "Binary Info:" "二进制信息：")" "$LOCAL_VERSION_LINE" >&2
				fi
				;;
			*)
				LOCAL_FILE=""
				MIRROR=""
				VERSION="$(ask_text "$(msg "Release version tag" "安装版本（留空默认 latest）")" "$VERSION")"
				;;
		esac
		BIN_DIR="$(ask_text "$(msg "Binary install directory" "二进制安装目录")" "$BIN_DIR")"
		svc_step=4
		confirm_step=5
	fi

	# OS Background Service & Workspace
	step_header "$svc_step" "$total_steps" "$(msg "Background Service & Security Settings" "后台系统服务与安全配置")"
	svc_default="y"
	if [ "$OS" = "linux" ] && [ "$IS_ROOT" -eq 0 ]; then
		svc_default="n"
		printf '  %s%s%s\n' "$C_YELLOW" "$(msg "Note: Linux systemd/OpenRC service registration requires root (sudo)." "提示：当前非 root 用户，注册 Linux 系统服务需使用 sudo 运行。")" "$C_RESET" >&2
	fi
	if ask_yes_no "$(msg "Register and start Nexxara as an OS background service?" "是否注册并启动为操作系统后台服务？")" "$svc_default"; then
		INSTALL_SERVICE=1
		default_svc_name="$SERVICE_NAME"
		if [ "$PROFILE" = "seed" ] && [ "$SERVICE_NAME" = "nexxara" ]; then
			default_svc_name="nexxara-seed"
		fi
		SERVICE_NAME="$(ask_text "$(msg "Service instance name" "服务实例名称")" "$default_svc_name")"
		default_cfg_dir="$CONFIG_DIR"
		if [ "$SERVICE_NAME" != "nexxara" ] && [ "$CONFIG_DIR" = "/etc/nexxara" ]; then
			default_cfg_dir="/etc/nexxara/${SERVICE_NAME}"
		fi
		CONFIG_DIR="$(ask_text "$(msg "Workspace & config directory" "工作区与配置目录")" "$default_cfg_dir")"
		if [ "$OS" = "linux" ]; then
			SERVICE_USER="$(ask_text "$(msg "Dedicated unprivileged Linux user" "专用无特权系统用户")" "$SERVICE_USER")"
			if ask_yes_no "$(msg "Grant CAP_NET_BIND_SERVICE (bind ports 80/443 without root)?" "是否授予 CAP_NET_BIND_SERVICE（无需 root 监听 80/443 等低端口）？")" "n"; then
				CAP_NET_BIND=1
			else
				CAP_NET_BIND=0
			fi
		fi
		if [ ! -f "${CONFIG_DIR}/manager.yaml" ]; then
			API_LISTEN="$(ask_text "$(msg "Management API listen address (api.listenAddr)" "管理 API 监听地址（api.listenAddr）")" "$API_LISTEN")"
			printf '  %s\n' "$(msg "Initial workspace preset (if manager.yaml does not exist yet):" "若目录尚无 manager.yaml，选择初始服务模板：")" >&2
			printf '    1) none    (%s) %s[%s]%s\n' "$(msg "manager.yaml only, configure services later via Web/CLI" "仅初始化 manager.yaml，后续通过 Web/CLI 编排")" "$C_DIM" "$(msg "default" "默认")" "$C_RESET" >&2
			if [ "$PROFILE" = "full" ]; then
				printf '    2) forward (%s)\n' "$(msg "Client SOCKS5 -> P2P/Hybrid Mesh" "客户端 SOCKS5 转发模板")" >&2
				printf '    3) exit    (%s)\n' "$(msg "Mesh VLESS Egress node" "出口节点模板")" >&2
				printf '    4) reverse (%s)\n' "$(msg "NAT-traversal reverse tunnel" "跨 NAT 反向穿透模板")" >&2
				printf '    5) nxrpc   (%s)\n' "$(msg "nxrpc data-plane transport" "nxrpc 传输模板")" >&2
				p_choice="$(ask_text "$(msg "Select preset [1-5]" "请选择初始模板 [1-5]")" "1")"
				case "$p_choice" in
					2|forward) INIT_PRESET="forward" ;;
					3|exit)    INIT_PRESET="exit" ;;
					4|reverse) INIT_PRESET="reverse" ;;
					5|nxrpc)   INIT_PRESET="nxrpc" ;;
					*)         INIT_PRESET="none" ;;
				esac
			fi
		fi
	else
		INSTALL_SERVICE=0
	fi

	# Summary & Confirm
	step_header "$confirm_step" "$total_steps" "$(msg "Installation Summary & Confirmation" "安装总览与确认")"
	printf '  %-20s %s (%s)\n' "$(msg "Profile:" "部署档位：")" "$PROFILE" "$BIN_NAME" >&2
	if [ -n "$LOCAL_FILE" ]; then
		printf '  %-20s %s (%s)\n' "$(msg "Source:" "安装来源：")" "$LOCAL_FILE" "$(msg "offline" "本地离线")" >&2
	elif [ -n "$MIRROR" ]; then
		printf '  %-20s %s (%s)\n' "$(msg "Source:" "安装来源：")" "${MIRROR}" "$VERSION" >&2
	else
		printf '  %-20s GitHub %s (%s)\n' "$(msg "Source:" "安装来源：")" "$REPO" "$VERSION" >&2
	fi
	printf '  %-20s %s/%s\n' "$(msg "Install Path:" "安装路径：")" "$BIN_DIR" "$BIN_NAME" >&2
	if [ "$INSTALL_SERVICE" -eq 1 ]; then
		printf '  %-20s %s (%s=%s, api=%s, %s=%s)\n' "$(msg "OS Service:" "系统服务：")" "$SERVICE_NAME" \
			"$(msg "dir" "目录")" "$CONFIG_DIR" "$API_LISTEN" "$(msg "preset" "模板")" "$INIT_PRESET" >&2
		if [ "$OS" = "linux" ]; then
			printf '  %-20s user=%s, cap_net_bind=%s\n' "$(msg "Linux Sandbox:" "Linux 沙箱：")" "$SERVICE_USER" "$CAP_NET_BIND" >&2
		fi
	else
		printf '  %-20s %s\n' "$(msg "OS Service:" "系统服务：")" "$(msg "disabled (binary only)" "不托管（仅安装二进制）")" >&2
	fi

	# Print reproducible non-interactive command
	repro="sh deploy/install.sh --profile ${PROFILE} --bin-dir ${BIN_DIR}"
	if [ -n "$LOCAL_FILE" ]; then
		repro="${repro} --local ${LOCAL_FILE}"
	elif [ -n "$MIRROR" ]; then
		repro="${repro} --mirror ${MIRROR} --version ${VERSION}"
	else
		repro="${repro} --version ${VERSION}"
	fi
	if [ "$INSTALL_SERVICE" -eq 1 ]; then
		repro="${repro} --service --name ${SERVICE_NAME} --config-dir ${CONFIG_DIR}"
		[ "$OS" = "linux" ] && repro="${repro} --user ${SERVICE_USER}"
		[ "$CAP_NET_BIND" -eq 1 ] && repro="${repro} --cap-net-bind"
		[ "$API_LISTEN" != "127.0.0.1:5202" ] && repro="${repro} --api-listen ${API_LISTEN}"
		[ "$INIT_PRESET" != "none" ] && repro="${repro} --preset ${INIT_PRESET}"
	fi
	repro="${repro} -y"
	printf '\n  %s%s%s\n  %s%s%s\n\n' "$C_DIM" "$(msg "Equivalent unattended command:" "等价无人值守命令（可直接复制用于批量部署）：")" "$C_RESET" "$C_DIM" "$repro" "$C_RESET" >&2

	if ! ask_yes_no "$(msg "Start installation now?" "确认开始安装？")" "y"; then
		log "$(msg "Installation cancelled by user." "已取消安装。")"
		exit 0
	fi
}

# Trigger wizard if forced (-i/--wizard), or if interactive TTY with no explicit flags and not -y.
if [ "$WIZARD_MODE" = "force" ]; then
	run_wizard
elif [ "$WIZARD_MODE" = "auto" ] && [ "$NON_INTERACTIVE" -eq 0 ] && [ "$EXPLICIT_FLAGS" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
	run_wizard
fi

BIN_NAME="$(profile_bin_name "$PROFILE")"

if [ -z "$BIN_DIR" ]; then
	if [ "$IS_ROOT" -eq 1 ]; then
		BIN_DIR="/usr/local/bin"
	else
		BIN_DIR="${HOME}/.local/bin"
	fi
fi

TARGET_BIN="${BIN_DIR}/${BIN_NAME}"

uninstall_completions() {
	removed_any=0
	xdg_data="${XDG_DATA_HOME:-${HOME}/.local/share}"
	xdg_cfg="${XDG_CONFIG_HOME:-${HOME}/.config}"
	for cf in \
		"/usr/share/bash-completion/completions/${BIN_NAME}" \
		"/etc/bash_completion.d/${BIN_NAME}" \
		"/opt/homebrew/etc/bash_completion.d/${BIN_NAME}" \
		"/usr/local/etc/bash_completion.d/${BIN_NAME}" \
		"${xdg_data}/bash-completion/completions/${BIN_NAME}" \
		"/usr/local/share/zsh/site-functions/_${BIN_NAME}" \
		"/usr/share/zsh/site-functions/_${BIN_NAME}" \
		"/usr/share/zsh/vendor-completions/_${BIN_NAME}" \
		"/opt/homebrew/share/zsh/site-functions/_${BIN_NAME}" \
		"${xdg_data}/zsh/site-functions/_${BIN_NAME}" \
		"/usr/share/fish/vendor_completions.d/${BIN_NAME}.fish" \
		"/opt/homebrew/share/fish/vendor_completions.d/${BIN_NAME}.fish" \
		"${xdg_cfg}/fish/completions/${BIN_NAME}.fish"; do
		if [ -f "$cf" ] && [ -w "$(dirname "$cf")" ]; then
			rm -f "$cf" && removed_any=1
		fi
	done
	if [ "$removed_any" -eq 1 ]; then
		ok "Removed shell completion files for ${BIN_NAME}"
	fi
}

install_completions() {
	[ "$INSTALL_COMPLETION" -eq 1 ] || return 0
	xdg_data="${XDG_DATA_HOME:-${HOME}/.local/share}"
	xdg_cfg="${XDG_CONFIG_HOME:-${HOME}/.config}"

	# Bash drop-in completion (never edits ~/.bashrc)
	if command -v bash >/dev/null 2>&1; then
		bash_dir=""
		if [ "$IS_ROOT" -eq 1 ]; then
			if [ -d /usr/share/bash-completion/completions ]; then
				bash_dir="/usr/share/bash-completion/completions"
			elif [ -d /etc/bash_completion.d ]; then
				bash_dir="/etc/bash_completion.d"
			elif [ "$OS" = "darwin" ] && [ -d /opt/homebrew/etc/bash_completion.d ]; then
				bash_dir="/opt/homebrew/etc/bash_completion.d"
			elif [ "$OS" = "darwin" ] && [ -d /usr/local/etc/bash_completion.d ]; then
				bash_dir="/usr/local/etc/bash_completion.d"
			else
				bash_dir="/usr/share/bash-completion/completions"
			fi
		else
			bash_dir="${xdg_data}/bash-completion/completions"
		fi
		if mkdir -p "$bash_dir" 2>/dev/null && [ -w "$bash_dir" ]; then
			tmp_c="${TMP_DIR}/comp.bash"
			if "$TARGET_BIN" completion bash >"$tmp_c" 2>/dev/null && [ -s "$tmp_c" ]; then
				if [ "$BIN_NAME" != "nexxara" ]; then
					printf '\ncomplete -o default -F __start_nexxara %s\n' "$BIN_NAME" >>"$tmp_c"
				fi
				chmod 0644 "$tmp_c"
				if mv -f "$tmp_c" "${bash_dir}/${BIN_NAME}" 2>/dev/null; then
					INSTALLED_COMPLETIONS="${INSTALLED_COMPLETIONS}${INSTALLED_COMPLETIONS:+, }bash:${bash_dir}/${BIN_NAME}"
				fi
			fi
		fi
	fi

	# Zsh drop-in completion (never edits ~/.zshrc)
	if command -v zsh >/dev/null 2>&1; then
		zsh_dir=""
		if [ "$IS_ROOT" -eq 1 ]; then
			if [ -d /usr/local/share/zsh/site-functions ]; then
				zsh_dir="/usr/local/share/zsh/site-functions"
			elif [ -d /usr/share/zsh/site-functions ]; then
				zsh_dir="/usr/share/zsh/site-functions"
			elif [ -d /usr/share/zsh/vendor-completions ]; then
				zsh_dir="/usr/share/zsh/vendor-completions"
			elif [ "$OS" = "darwin" ] && [ -d /opt/homebrew/share/zsh/site-functions ]; then
				zsh_dir="/opt/homebrew/share/zsh/site-functions"
			else
				zsh_dir="/usr/local/share/zsh/site-functions"
			fi
		else
			zsh_dir="${xdg_data}/zsh/site-functions"
		fi
		if mkdir -p "$zsh_dir" 2>/dev/null && [ -w "$zsh_dir" ]; then
			tmp_c="${TMP_DIR}/comp.zsh"
			if "$TARGET_BIN" completion zsh >"$tmp_c" 2>/dev/null && [ -s "$tmp_c" ]; then
				if [ "$BIN_NAME" != "nexxara" ]; then
					sed "1s/^#compdef nexxara/#compdef ${BIN_NAME}/" "$tmp_c" >"${tmp_c}.2" && mv -f "${tmp_c}.2" "$tmp_c"
					printf '\ncompdef _nexxara %s\n' "$BIN_NAME" >>"$tmp_c"
				fi
				chmod 0644 "$tmp_c"
				if mv -f "$tmp_c" "${zsh_dir}/_${BIN_NAME}" 2>/dev/null; then
					INSTALLED_COMPLETIONS="${INSTALLED_COMPLETIONS}${INSTALLED_COMPLETIONS:+, }zsh:${zsh_dir}/_${BIN_NAME}"
				fi
			fi
		fi
	fi

	# Fish drop-in completion
	if command -v fish >/dev/null 2>&1; then
		fish_dir=""
		if [ "$IS_ROOT" -eq 1 ]; then
			if [ -d /usr/share/fish/vendor_completions.d ]; then
				fish_dir="/usr/share/fish/vendor_completions.d"
			elif [ "$OS" = "darwin" ] && [ -d /opt/homebrew/share/fish/vendor_completions.d ]; then
				fish_dir="/opt/homebrew/share/fish/vendor_completions.d"
			else
				fish_dir="/usr/share/fish/vendor_completions.d"
			fi
		else
			fish_dir="${xdg_cfg}/fish/completions"
		fi
		if mkdir -p "$fish_dir" 2>/dev/null && [ -w "$fish_dir" ]; then
			tmp_c="${TMP_DIR}/comp.fish"
			if "$TARGET_BIN" completion fish >"$tmp_c" 2>/dev/null && [ -s "$tmp_c" ]; then
				if [ "$BIN_NAME" != "nexxara" ]; then
					printf '\ncomplete -c %s -w nexxara\n' "$BIN_NAME" >>"$tmp_c"
				fi
				chmod 0644 "$tmp_c"
				if mv -f "$tmp_c" "${fish_dir}/${BIN_NAME}.fish" 2>/dev/null; then
					INSTALLED_COMPLETIONS="${INSTALLED_COMPLETIONS}${INSTALLED_COMPLETIONS:+, }fish:${fish_dir}/${BIN_NAME}.fish"
				fi
			fi
		fi
	fi
}

if [ "$UNINSTALL" -eq 1 ]; then
	log "Uninstalling ${BIN_NAME} (${TARGET_BIN})..."
	if [ "$DRY_RUN" -eq 1 ]; then
		log "[dry-run] would uninstall service '${SERVICE_NAME}' (if installed)"
		log "[dry-run] would remove ${TARGET_BIN}"
		log "[dry-run] would remove shell completion files for ${BIN_NAME} (if present)"
		if [ "$PURGE" -eq 1 ]; then
			log "[dry-run] would purge ${CONFIG_DIR}"
		fi
		exit 0
	fi
	if [ -x "$TARGET_BIN" ]; then
		"$TARGET_BIN" service uninstall --name "$SERVICE_NAME" 2>/dev/null || true
	fi
	if [ -f "$TARGET_BIN" ]; then
		rm -f "$TARGET_BIN"
		ok "Removed ${TARGET_BIN}"
	else
		log "Binary not found at ${TARGET_BIN}"
	fi
	uninstall_completions
	if [ "$PURGE" -eq 1 ]; then
		if [ -n "$CONFIG_DIR" ] && [ "$CONFIG_DIR" != "/" ] && [ "$CONFIG_DIR" != "/etc" ]; then
			rm -rf "$CONFIG_DIR"
			ok "Purged ${CONFIG_DIR}"
		else
			die "refusing to purge unsafe config dir: ${CONFIG_DIR}"
		fi
	else
		log "Preserved config directory: ${CONFIG_DIR} (pass --purge to remove)"
	fi
	exit 0
fi

http_get() {
	url="$1"
	dest="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 --connect-timeout 15 -o "$dest" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q --tries=3 --timeout=15 -O "$dest" "$url"
	else
		die "neither curl nor wget is installed"
	fi
}

sha256_file() {
	file="$1"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$file" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$file" | awk '{print $1}'
	else
		die "neither sha256sum nor shasum is installed for checksum verification"
	fi
}

TMP_DIR="$(mktemp -d)"
cleanup() {
	rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

STAGED_BIN="${TMP_DIR}/nexxara.staged"

if [ -n "$LOCAL_FILE" ]; then
	[ -f "$LOCAL_FILE" ] || die "local file not found: $LOCAL_FILE"
	if [ "$DRY_RUN" -eq 1 ]; then
		probe_local_artifact
		log "Installing ${BIN_NAME} from local artifact: ${LOCAL_FILE}"
		log "[dry-run] would install ${LOCAL_FILE} -> ${TARGET_BIN}"
	else
		case "$LOCAL_FILE" in
			*.tar.gz|*.tgz)
				tar -xzf "$LOCAL_FILE" -C "$TMP_DIR"
				found="$(find "$TMP_DIR" -maxdepth 3 -type f \( -name 'nexxara' -o -name 'nexxara-seed' -o -name 'nexxara-core' -o -perm -u+x \) ! -name 'LICENSE*' ! -name '*.tar.gz' ! -name '*.tgz' | head -n 1)"
				[ -n "$found" ] || die "archive does not contain an executable Nexxara binary: ${LOCAL_FILE}"
				cp "$found" "$STAGED_BIN"
				;;
			*)
				cp "$LOCAL_FILE" "$STAGED_BIN"
				;;
		esac
		chmod 0755 "$STAGED_BIN"
		# Authoritative runtime probe during actual installation (never relies on filename).
		apply_probed_version "$(probe_binary_version "$STAGED_BIN")" "$LOCAL_FILE"
		log "Installing ${BIN_NAME} from local artifact: ${LOCAL_FILE}"
	fi
else
	if [ "$VERSION" = "latest" ]; then
		if [ -n "$MIRROR" ]; then
			die "--version must be specified explicitly when using --mirror"
		fi
		api_url="https://api.github.com/repos/${REPO}/releases/latest"
		log "Resolving latest release tag from ${api_url}..."
		if [ "$DRY_RUN" -eq 1 ]; then
			VERSION="v1.0.0"
			log "[dry-run] skipping GitHub API lookup (using placeholder ${VERSION})"
		else
			http_get "$api_url" "${TMP_DIR}/release.json"
			VERSION="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${TMP_DIR}/release.json" | head -n 1)"
			[ -n "$VERSION" ] || die "failed to resolve latest release tag from ${REPO}; pass --version explicitly"
		fi
	fi

	ARCHIVE="${BIN_NAME}-${VERSION}-${OS}-${ARCH}.tar.gz"
	if [ -n "$MIRROR" ]; then
		BASE_URL="${MIRROR%/}"
	else
		BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
	fi
	ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
	SUMS_URL="${BASE_URL}/SHA256SUMS"

	log "Target: ${BIN_NAME} ${VERSION} (${OS}/${ARCH})"
	log "Download: ${ARCHIVE_URL}"

	if [ "$DRY_RUN" -eq 0 ]; then
		http_get "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE}"
		if [ "$SKIP_CHECKSUM" -eq 0 ]; then
			http_get "$SUMS_URL" "${TMP_DIR}/SHA256SUMS"
			expected="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) {print $1; exit}' "${TMP_DIR}/SHA256SUMS")"
			[ -n "$expected" ] || die "checksum entry for ${ARCHIVE} not found in SHA256SUMS"
			actual="$(sha256_file "${TMP_DIR}/${ARCHIVE}")"
			[ "$actual" = "$expected" ] || die "SHA256 mismatch for ${ARCHIVE} (expected ${expected}, got ${actual})"
			ok "SHA256 checksum verified (${actual})"
		else
			warn "skipping SHA256 verification because --insecure-skip-checksum was passed"
		fi

		tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
		found="$(find "$TMP_DIR" -maxdepth 3 -type f -name "$BIN_NAME" | head -n 1)"
		[ -n "$found" ] || die "archive ${ARCHIVE} does not contain binary '${BIN_NAME}'"
		cp "$found" "$STAGED_BIN"
		chmod 0755 "$STAGED_BIN"
		# Authoritative runtime probe on downloaded binary before installing.
		apply_probed_version "$(probe_binary_version "$STAGED_BIN")" "$ARCHIVE"
	fi
fi

CFG_PATH="${CONFIG_DIR}/manager.yaml"
if [ "$SERVICE_NAME" != "nexxara" ] && [ "$CONFIG_DIR" = "/etc/nexxara" ]; then
	CFG_PATH="/etc/nexxara/${SERVICE_NAME}/manager.yaml"
fi

if [ "$DRY_RUN" -eq 1 ]; then
	log "[dry-run] would install binary to ${TARGET_BIN}"
	if [ "$INSTALL_SERVICE" -eq 1 ]; then
		log "[dry-run] would run: ${TARGET_BIN} service install --name ${SERVICE_NAME} --config ${CFG_PATH} --user ${SERVICE_USER} --init --api-listen ${API_LISTEN} --preset ${INIT_PRESET} --start"
	fi
	exit 0
fi

# Self-check staged binary before replacing production binary.
if ! "$STAGED_BIN" --version >/dev/null 2>&1; then
	die "staged binary failed self-check (--version); aborting install"
fi

mkdir -p "$BIN_DIR"
BACKUP_BIN=""
if [ -f "$TARGET_BIN" ]; then
	BACKUP_BIN="${TARGET_BIN}.bak.$$"
	cp -p "$TARGET_BIN" "$BACKUP_BIN"
fi

STAGE_TARGET="${TARGET_BIN}.new.$$"
cp "$STAGED_BIN" "$STAGE_TARGET"
chmod 0755 "$STAGE_TARGET"
mv -f "$STAGE_TARGET" "$TARGET_BIN"

if ! "$TARGET_BIN" --version >/dev/null 2>&1; then
	warn "installed binary check failed; rolling back"
	if [ -n "$BACKUP_BIN" ] && [ -f "$BACKUP_BIN" ]; then
		mv -f "$BACKUP_BIN" "$TARGET_BIN"
	fi
	die "installation rolled back due to verification failure"
fi

VER_STR="$("$TARGET_BIN" --version 2>&1 || true)"
ok "Installed ${TARGET_BIN} (${VER_STR})"

install_completions
if [ -n "$INSTALLED_COMPLETIONS" ]; then
	ok "Installed shell completions (${INSTALLED_COMPLETIONS})"
fi

NEW_CFG=0
if [ "$INSTALL_SERVICE" -eq 1 ]; then
	[ ! -f "$CFG_PATH" ] && NEW_CFG=1
	set -- service install --name "$SERVICE_NAME" --config "$CFG_PATH" --binary "$TARGET_BIN" --user "$SERVICE_USER" --init --api-listen "$API_LISTEN" --preset "$INIT_PRESET" --start
	if [ "$CAP_NET_BIND" -eq 1 ]; then
		set -- "$@" --cap-net-bind
	fi
	if ! "$TARGET_BIN" "$@"; then
		if [ -n "$BACKUP_BIN" ] && [ -f "$BACKUP_BIN" ]; then
			warn "service install/restart failed; restoring previous binary"
			mv -f "$BACKUP_BIN" "$TARGET_BIN"
			"$TARGET_BIN" service restart --name "$SERVICE_NAME" 2>/dev/null || true
		fi
		die "service setup failed"
	fi
fi

if [ -n "$BACKUP_BIN" ] && [ -f "$BACKUP_BIN" ]; then
	rm -f "$BACKUP_BIN"
fi

case ":${PATH}:" in
	*":${BIN_DIR}:"*) ;;
	*) warn "${BIN_DIR} is not in PATH; add 'export PATH=\"${BIN_DIR}:\$PATH\"' to your shell profile" ;;
esac

# Post-install quick guide
printf '\n%s╭──────────────────────────────────────────────────╮%s\n' "${C_BOLD}${C_GREEN}" "$C_RESET"
printf '%s│%s  %s%s%s\n' "${C_BOLD}${C_GREEN}" "$C_RESET" "$C_BOLD" "$(msg "Nexxara Installation Complete" "Nexxara 安装完成")" "$C_RESET"
printf '%s╰──────────────────────────────────────────────────╯%s\n' "${C_BOLD}${C_GREEN}" "$C_RESET"
printf '  %-16s %s\n' "$(msg "Binary:" "可执行文件：")" "$TARGET_BIN"
if [ -n "$INSTALLED_COMPLETIONS" ]; then
	printf '  %-16s %s\n' "$(msg "Completions:" "Shell 补全：")" "$INSTALLED_COMPLETIONS"
fi
if [ "$INSTALL_SERVICE" -eq 1 ]; then
	printf '  %-16s %s\n' "$(msg "Config:" "配置文件：")" "$CFG_PATH"
	printf '  %-16s %s service status --name %s\n' "$(msg "Check Status:" "查看状态：")" "$BIN_NAME" "$SERVICE_NAME"
	printf '  %-16s %s service reload --name %s\n' "$(msg "Hot Reload:" "热重载配置：")" "$BIN_NAME" "$SERVICE_NAME"
	if [ "$NEW_CFG" -eq 1 ]; then
		printf '\n  %s%s%s\n' "$C_YELLOW" "$(msg "Tip: Inspect ${CFG_PATH} (mode 0600) for your generated initial admin password and bearerToken." "提示：首次初始化已自动生成随机管理密码与 bearerToken，请使用 sudo 查看 ${CFG_PATH}（权限 0600）。")" "$C_RESET"
	fi
else
	if [ "$PROFILE" = "seed" ]; then
		printf '  %-16s %s init -i "%s" --role seed && %s serve -c "%s/manager.yaml"\n' "$(msg "Quick Start:" "快速启动：")" "$BIN_NAME" "$CONFIG_DIR" "$BIN_NAME" "$CONFIG_DIR"
	else
		printf '  %-16s %s init -i "%s" && %s serve -c "%s/manager.yaml"\n' "$(msg "Quick Start:" "快速启动：")" "$BIN_NAME" "$CONFIG_DIR" "$BIN_NAME" "$CONFIG_DIR"
	fi
	if [ "$PROFILE" != "core" ]; then
		printf '  %-16s %s join <nxj1-token> "%s"\n' "$(msg "Join Cluster:" "加入集群：")" "$BIN_NAME" "$CONFIG_DIR"
	fi
	if [ "$OS" = "darwin" ] && [ "$IS_ROOT" -eq 0 ]; then
		printf '  %-16s %s service install -i\n' "$(msg "OS Service:" "托管服务：")" "$BIN_NAME"
	else
		printf '  %-16s sudo %s service install -i\n' "$(msg "OS Service:" "托管服务：")" "$BIN_NAME"
	fi
fi
printf '\n'
