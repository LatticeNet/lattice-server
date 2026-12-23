#!/bin/sh
# Lattice node-agent installer.
#
# Cross-platform (Linux systemd/openrc/procd, macOS launchd, FreeBSD best-effort).
# Everything lives under /opt/lattice (binary, env file, state); nothing is
# scattered into system paths. Idempotent: a re-run upgrades in place. Supports
# `--uninstall`, and `--status` / `--restart` for the installed service. The
# enrollment token is kept OUT of the process argv (it is read
# from the 0600 env file / launchd plist), so it never shows up in `ps`; the
# sudo re-exec hands it over in a 0600 file, not on sudo's command line.
set -eu

# What this run was given is kept apart from the defaults: a setting of the
# existing install comes between the two (load_existing_config).
given_home="${LATTICE_HOME:-}"
given_level="${LATTICE_LEVEL:-}"
LATTICE_HOME="${LATTICE_HOME:-/opt/lattice}"
repo="${LATTICE_AGENT_REPO:-LatticeNet/lattice-node-agent}"
version="${LATTICE_AGENT_VERSION:-latest}"
server="${LATTICE_SERVER:-}"
node_id="${LATTICE_NODE_ID:-}"
token="${LATTICE_NODE_TOKEN:-}"
bin_path="${LATTICE_AGENT_BIN:-}"
env_path="${LATTICE_AGENT_ENV:-}"
service_name="${LATTICE_AGENT_SERVICE:-lattice-agent}"
run_user="${LATTICE_AGENT_RUN_USER:-}"
run_group="${LATTICE_AGENT_RUN_GROUP:-}"
create_run_user="${LATTICE_AGENT_CREATE_USER:-1}"
action="install"
input_node_id="$node_id"

for a in "$@"; do
  case "$a" in
    --uninstall) action="uninstall" ;;
    --status) action="status" ;;
    --restart) action="restart" ;;
    --help|-h)
      echo "Usage: install.sh [--uninstall | --status | --restart]"
      echo "Env: LATTICE_SERVER, LATTICE_NODE_ID, LATTICE_NODE_TOKEN (required for install)"
      echo "     LATTICE_HOME (default /opt/lattice), LATTICE_AGENT_VERSION (default latest)"
      echo "     LATTICE_AGENT_RUN_USER / LATTICE_AGENT_RUN_GROUP for optional non-root systemd service"
      echo "     LATTICE_AGENT_SOURCES (\"m=<mirror base> r=<release base> ...\", tried in order)"
      echo "     LATTICE_AGENT_SHA256 (\"os/arch=<sha256> ...\"; mirrors are used only with it)"
      echo "     LATTICE_FALLBACK_SERVERS (comma-separated fallback control-plane URLs)"
      echo "     LATTICE_LEVEL (open, observe or private; kept by later runs)"
      echo "Service managers: systemd, OpenRC, procd (OpenWrt), launchd (macOS)"
      exit 0 ;;
  esac
done
[ "${LATTICE_AGENT_UNINSTALL:-}" = "1" ] && action="uninstall"

# A message that nobody can read any more does not end the run. Each is printed
# by a subshell, because some shells keep text they could not write and add it to
# the output of the next command substitution.
log()  { ( echo "  ▸ $*" ) 2>/dev/null || :; }
ok()   { ( echo "  ✓ $*" ) 2>/dev/null || :; }
die()  { ( echo "lattice-agent: $*" >&2 ) || :; exit 1; }

case "$service_name" in
  ""|.*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*)
    die "LATTICE_AGENT_SERVICE contains invalid characters: $service_name" ;;
esac
have() { command -v "$1" >/dev/null 2>&1; }

# ---- OS / arch detection (borrows nezha's broad matching) -------------------
case "$(uname -s)" in
  Linux)   os="linux" ;;
  Darwin)  os="darwin" ;;
  FreeBSD) os="freebsd" ;;
  *) die "unsupported OS: $(uname -s) (supported: Linux, Darwin, FreeBSD)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64)            arch="amd64" ;;
  aarch64|arm64)           arch="arm64" ;;
  armv7l|armv7|armv6l|arm) arch="arm" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

unit_path="${LATTICE_AGENT_UNIT:-/etc/systemd/system/${service_name}.service}"
openrc_path="/etc/init.d/${service_name}"
procd_path="/etc/init.d/${service_name}"
plist_label="net.lattice.agent"
plist_path="${LATTICE_AGENT_PLIST:-/Library/LaunchDaemons/${plist_label}.plist}"

# ---- root: friendly check + sudo elevation (re-exec preserving config) ------
if [ "$(id -u)" -ne 0 ]; then
  echo "lattice-agent installer needs root to write $LATTICE_HOME and register a boot service."
  if have sudo; then
    log "re-running with sudo ..."
    # The enrollment token never rides sudo's command line, which any local
    # user can read in ps (and sudo writes to its log) for as long as the
    # install runs. It goes to the root child in a 0600 file inside a 0700
    # directory of this user's, which the child checks, reads and removes;
    # this shell removes the directory too when sudo returns or is
    # interrupted. A file works whatever sudoers keeps or resets of the
    # environment. The private directory means nobody else can replace or
    # link the file between the child's checks and its read. Its own name is
    # safe only in a TMPDIR other users cannot write to, or one with the
    # sticky bit, so any other TMPDIR is refused.
    token_dir=""
    token_file=""
    if [ -n "$token" ]; then
      # The trailing slash makes ls describe the directory a symlink points at.
      case "$(ls -ldn "${TMPDIR:-/tmp}/" 2>/dev/null | awk '{ print $1 }')" in
        d???????w[tT]*) ;;
        d???????w*) die "TMPDIR ${TMPDIR:-/tmp} is writable by every user without the sticky bit; set TMPDIR to a private directory" ;;
      esac
      token_dir="$(mktemp -d "${TMPDIR:-/tmp}/lattice-agent-token.XXXXXX")" || \
        die "cannot create a private directory to hand the enrollment token to sudo"
      trap 'rm -rf "$token_dir"' EXIT
      trap 'rm -rf "$token_dir"; exit 129' HUP
      trap 'rm -rf "$token_dir"; exit 130' INT
      trap 'rm -rf "$token_dir"; exit 143' TERM
      chmod 0700 "$token_dir" || die "cannot make $token_dir private"
      token_file="$token_dir/token"
      ( umask 077; printf '%s' "$token" >"$token_file" ) || die "cannot write the enrollment token to $token_file"
    fi
    sudo_rc=0
    sudo \
      LATTICE_HOME="$given_home" LATTICE_AGENT_REPO="$repo" LATTICE_AGENT_VERSION="$version" \
      LATTICE_AGENT_SOURCES="${LATTICE_AGENT_SOURCES:-}" LATTICE_AGENT_SHA256="${LATTICE_AGENT_SHA256:-}" \
      LATTICE_SERVER="$server" LATTICE_NODE_ID="$node_id" LATTICE_NODE_TOKEN_FILE="$token_file" \
      LATTICE_AGENT_BIN="$bin_path" LATTICE_AGENT_ENV="$env_path" LATTICE_AGENT_STATE="${LATTICE_AGENT_STATE:-}" \
      LATTICE_LOG_STATE_DIR="${LATTICE_LOG_STATE_DIR:-}" LATTICE_AGENT_SERVICE="${LATTICE_AGENT_SERVICE:-}" \
      LATTICE_AGENT_RUN_USER="${LATTICE_AGENT_RUN_USER:-}" \
      LATTICE_AGENT_RUN_GROUP="${LATTICE_AGENT_RUN_GROUP:-}" \
      LATTICE_AGENT_CREATE_USER="${LATTICE_AGENT_CREATE_USER:-}" \
      LATTICE_AGENT_ALLOW_EXEC="${LATTICE_AGENT_ALLOW_EXEC:-}" \
      LATTICE_AGENT_ALLOW_ROOT_EXEC="${LATTICE_AGENT_ALLOW_ROOT_EXEC:-}" \
      LATTICE_NO_EXEC="${LATTICE_NO_EXEC:-}" \
      LATTICE_NO_BEACON="${LATTICE_NO_BEACON:-}" \
      LATTICE_NO_PREFETCH="${LATTICE_NO_PREFETCH:-}" \
      LATTICE_TASK_CGROUP_ROOT="${LATTICE_TASK_CGROUP_ROOT:-}" \
      LATTICE_TASK_CGROUP_MEMORY_MAX="${LATTICE_TASK_CGROUP_MEMORY_MAX:-}" \
      LATTICE_TASK_CGROUP_PIDS_MAX="${LATTICE_TASK_CGROUP_PIDS_MAX:-}" \
      LATTICE_TASK_CGROUP_CPU_MAX="${LATTICE_TASK_CGROUP_CPU_MAX:-}" \
      LATTICE_TASK_WORK_ROOT="${LATTICE_TASK_WORK_ROOT:-}" \
      LATTICE_TASK_OUTBOX_DIR="${LATTICE_TASK_OUTBOX_DIR:-}" \
      LATTICE_LINECHAIN_TXN_DIR="${LATTICE_LINECHAIN_TXN_DIR:-}" \
      LATTICE_AGENT_ALLOW_TERMINAL="${LATTICE_AGENT_ALLOW_TERMINAL:-}" \
      LATTICE_TERMINAL_TRANSPORT="${LATTICE_TERMINAL_TRANSPORT:-}" \
      LATTICE_IP_MODE="${LATTICE_IP_MODE:-}" LATTICE_IP_RESOLVERS="${LATTICE_IP_RESOLVERS:-}" \
      LATTICE_IP_SCRIPT="${LATTICE_IP_SCRIPT:-}" LATTICE_PUBLIC_IP="${LATTICE_PUBLIC_IP:-}" \
      LATTICE_PUBLIC_IP6="${LATTICE_PUBLIC_IP6:-}" LATTICE_AGENT_UNINSTALL="${LATTICE_AGENT_UNINSTALL:-}" \
      LATTICE_SSH_ALERTS="${LATTICE_SSH_ALERTS:-}" \
      LATTICE_LOG_PATH_ALLOW="${LATTICE_LOG_PATH_ALLOW:-}" LATTICE_NO_LOG_TAIL="${LATTICE_NO_LOG_TAIL:-}" \
      LATTICE_SINGBOX_DISCOVER="${LATTICE_SINGBOX_DISCOVER:-}" LATTICE_SINGBOX_BIN="${LATTICE_SINGBOX_BIN:-}" \
      LATTICE_PROXY_USAGE_FILE="${LATTICE_PROXY_USAGE_FILE:-}" LATTICE_PROXY_USAGE_URL="${LATTICE_PROXY_USAGE_URL:-}" \
      LATTICE_PROXY_USAGE_XRAY_API="${LATTICE_PROXY_USAGE_XRAY_API:-}" LATTICE_PROXY_USAGE_XRAY_BIN="${LATTICE_PROXY_USAGE_XRAY_BIN:-}" \
      LATTICE_PROXY_USAGE_XRAY_PATTERN="${LATTICE_PROXY_USAGE_XRAY_PATTERN:-}" \
      LATTICE_FALLBACK_SERVERS="${LATTICE_FALLBACK_SERVERS:-}" LATTICE_WG_RERESOLVE_INTERVAL="${LATTICE_WG_RERESOLVE_INTERVAL:-}" \
      LATTICE_LEVEL="${LATTICE_LEVEL:-}" LATTICE_ACCEPT_PUSHED_FALLBACKS="${LATTICE_ACCEPT_PUSHED_FALLBACKS:-}" \
      sh "$0" "$@" || sudo_rc=$?
    [ -z "$token_dir" ] || rm -rf "$token_dir"
    exit "$sudo_rc"
  fi
  die "please re-run as root (e.g. sudo sh $0)"
fi

# ---- the enrollment token handed over by the sudo re-exec ---------------------
# Only a file the re-exec above could have made is read: in a directory only
# the user who ran sudo (or root, without sudo) can enter, a regular file, not
# a link, with one name, mode 0600 and the same owner. Nobody else can then
# swap it between these checks and the read. The file is removed as soon as it
# is read, and its directory only when that leaves it empty.
if [ -n "${LATTICE_NODE_TOKEN_FILE:-}" ]; then
  token_file="$LATTICE_NODE_TOKEN_FILE"
  unset LATTICE_NODE_TOKEN_FILE
  token_owner="${SUDO_UID:-0}"
  case "$token_owner" in ""|*[!0-9]*) die "SUDO_UID is not a user id: $token_owner" ;; esac
  token_dir="$(dirname -- "$token_file")"
  # mode, link count and numeric owner, as ls -ln prints them everywhere
  ls_mode_links_owner() { ls -ldn "$1" 2>/dev/null | awk '{ print $1 " " $2 " " $3 }'; }
  [ -d "$token_dir" ] && [ ! -L "$token_dir" ] || \
    die "LATTICE_NODE_TOKEN_FILE is not in a directory: $token_file"
  case "$(ls_mode_links_owner "$token_dir")" in
    "drwx------ "*" $token_owner"|"drwx------. "*" $token_owner"|"drwx------@ "*" $token_owner") ;;
    "drwx------+ "*) die "LATTICE_NODE_TOKEN_FILE is in a directory that carries an ACL, likely a default ACL on TMPDIR; set TMPDIR to a directory without one: $token_dir" ;;
    *) die "LATTICE_NODE_TOKEN_FILE must be in a directory only uid $token_owner can enter (mode 0700): $token_dir" ;;
  esac
  [ -f "$token_file" ] && [ ! -L "$token_file" ] || \
    die "LATTICE_NODE_TOKEN_FILE is not a regular file: $token_file"
  case "$(ls_mode_links_owner "$token_file")" in
    "-rw------- 1 $token_owner"|"-rw-------. 1 $token_owner"|"-rw-------@ 1 $token_owner") ;;
    "-rw-------+ "*) die "LATTICE_NODE_TOKEN_FILE carries an ACL, likely a default ACL on TMPDIR; set TMPDIR to a directory without one: $token_file" ;;
    *) die "LATTICE_NODE_TOKEN_FILE must be mode 0600, with one link, owned by uid $token_owner: $token_file" ;;
  esac
  token="$(cat "$token_file")" || die "cannot read LATTICE_NODE_TOKEN_FILE: $token_file"
  rm -f "$token_file"
  rmdir "$token_dir" 2>/dev/null || true
fi

# ---- existing install adoption ---------------------------------------------
# New installs use:
#   binary:  /opt/lattice/lattice-agent
#   env:     /opt/lattice/lattice-agent.env
#   service: lattice-agent.service
#
# Older beta nodes used:
#   binary:  /opt/lattice/node-agent/lattice-agent
#   env:     /opt/lattice/node-agent/agent.env
#   service: lattice-node-agent.service
#
# Earlier manual docs also showed /etc/lattice/agent.env. Adopt it when present
# so those nodes can migrate into the current /opt/lattice layout without losing
# their token during an installer re-run.
#
# Re-running the installer must upgrade the service that is already installed
# instead of creating a second agent for the same machine. Explicit env values
# (LATTICE_AGENT_BIN, LATTICE_AGENT_ENV, LATTICE_AGENT_SERVICE, etc.) still win.
nl='
'
cr="$(printf '\r')"

# setting_in TEXT KEY prints "=VALUE." when TEXT, the lines of an env file,
# sets KEY, and nothing when it does not or the shell cannot read it. The full
# stop keeps a line break at the end of the value.
setting_in() {
  (
    set +eu    # one line the shell cannot run must not hide those after it
    unset "$2" # a value given to this run is not the file's
    eval "$1" >/dev/null 2>&1 </dev/null
    eval "[ -z \"\${$2+set}\" ] || printf '=%s.' \"\${$2}\""
  ) 2>/dev/null || true
}

# words(TEXT), for awk, splits a value of a unit into word[1], word[2] and so
# on, and returns their number. sure[n] is 0 where the word depends on an escape
# or a specifier, or its quote does not end.
unit_words='
  function words(text,    i, c, n, open, quote, escaped) {
    n = 0; open = 0; quote = ""; escaped = 0
    for (i = 1; i <= length(text); i++) {
      c = substr(text, i, 1)
      if (quote == "" && (c == " " || c == "\t")) { open = 0; continue }
      if (!open) { word[++n] = ""; sure[n] = !escaped; open = 1 }
      if (c == "%" && substr(text, i + 1, 1) == "%") i++
      else if (c == "%") sure[n] = 0
      else if (c == "\\") { sure[n] = 0; escaped = 1 }
      if (quote != "" && c == quote) quote = ""
      else if (quote == "" && (c == "\"" || c == "\047")) quote = c
      else word[n] = word[n] c
    }
    if (quote != "") sure[n] = 0
    return n
  }'

default_state_dir=""
detect_systemd_install() {
  [ "$os" = "linux" ] || return 0
  have systemctl || return 0
  [ -d /run/systemd/system ] || return 0
  [ -z "${LATTICE_AGENT_SERVICE:-}" ] || return 0

  for candidate in lattice-agent lattice-node-agent; do
    unit="/etc/systemd/system/${candidate}.service"
    [ -f "$unit" ] || continue
    detected_bin="$(sed -n 's/^ExecStart=//p' "$unit" | sed -n '1p' | awk "$unit_words"'{ words($0); print word[1] }')"
    case "$detected_bin" in
      */lattice-agent) ;;
      *) continue ;;
    esac
    service_name="$candidate"
    [ -n "$bin_path" ] || bin_path="$detected_bin"
    if [ -z "$env_path" ]; then
      detected_env="$(sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$unit" | sed -n '1p' | sed 's/[[:space:]]*$//; s/%%/%/g')"
      [ -n "$detected_env" ] && env_path="$detected_env"
    fi
    if [ "$env_path" = "/opt/lattice/node-agent/agent.env" ]; then
      default_state_dir="/opt/lattice/node-agent/state"
    fi
    if [ -z "${LATTICE_AGENT_RUN_USER:-}" ]; then
      detected_user="$(sed -n 's/^User=//p' "$unit" | sed -n '1p')"
      [ -n "$detected_user" ] && run_user="$detected_user"
    fi
    if [ -z "${LATTICE_AGENT_RUN_GROUP:-}" ]; then
      detected_group="$(sed -n 's/^Group=//p' "$unit" | sed -n '1p')"
      [ -n "$detected_group" ] && run_group="$detected_group"
    fi
    log "adopting existing service ${service_name}.service"
    log "effective binary -> $bin_path"
    log "effective env -> ${env_path:-$LATTICE_HOME/lattice-agent.env}"
    return 0
  done
}

# carried_keys names every LATTICE_* and proxy setting found in the existing
# install.
# The value of KEY, which may be empty, is in the shell variable carried_KEY,
# apart from the installer's own variables: a setting this installer does not
# know is written back as it was and changes nothing here.
carried_keys=""

# not_kept FILE NAMES warns about what a run does not write back. Names only: a
# value may be secret.
not_kept() {
  [ "$action" != "install" ] || [ -z "$2" ] || log "warning: not kept from $1:$2"
}

# carry_settings TEXT NAME remembers each LATTICE_* and proxy setting in TEXT,
# the lines of an env file, that no source before it had, and names the others.
# NAME is for messages.
carry_settings() {
  others=""
  for key in $(printf '%s\n' "$1" | sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}\([A-Za-z_][A-Za-z0-9_]*\)=.*/\2/p' | sort -u); do
    case "$key" in
      LATTICE_*|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy) ;;
      *) others="$others $key"; continue ;;
    esac
    case " $carried_keys " in *" $key "*) continue ;; esac
    found="$(setting_in "$1" "$key")"
    if [ -z "$found" ]; then
      # Such as an unquoted value with a space in it.
      if [ "$action$key$given_level" = installLATTICE_LEVEL ]; then unsure_level "$2"; fi
      [ "$action" != "install" ] || \
        log "warning: cannot read $key from $2, so it is not kept; quote its value and run the installer again"
      continue
    fi
    found="${found#=}"
    eval "carried_$key=\${found%.}"
    carried_keys="$carried_keys $key"
  done
  if [ -z "$given_level" ] && printf '%s\n' "$1" | grep '^[^#;]*LATTICE_LEVEL[[:space:]]*=' | \
    grep -Evq '^[[:space:]]*(export[[:space:]]+)?LATTICE_LEVEL='; then unsure_level "$2"; fi
  not_kept "$2" "$others"
}

# On systemd the agent has the env file as systemd reads it, which differs from
# the shell: "$" is a plain character, and a value without quotes runs to the
# end of its line, a backslash standing for the character after it. as_systemd
# rewrites such lines so that the shell reads the same value. A value that
# mixes quotes is left as it is.
as_systemd() {
  awk -v q="'" '
    function plain(v) { gsub(q, q "\\" q q, v); return q v q }
    /^[ \t]*[A-Za-z_][A-Za-z0-9_]*=/ {
      at = index($0, "=")
      name = substr($0, 1, at)
      value = substr($0, at + 1)
      sub(/^[ \t]+/, "", value)
      sub(/[ \t]+$/, "", value)
      if (value ~ /^"[^"\\]*"$/) { print name plain(substr(value, 2, length(value) - 2)); next }
      if (value !~ /["]/ && index(value, q) == 0 && value !~ /\\$/) {
        out = ""
        while ((at = index(value, "\\")) > 0) {
          out = out substr(value, 1, at - 1) substr(value, at + 1, 1)
          value = substr(value, at + 2)
        }
        print name plain(out value)
        next
      }
    }
    { print }'
}

# unit_lines FILE prints a unit file without comments, each continued line as one.
unit_lines() {
  awk '
    { sub(/\r$/, "") }
    /^[ \t]*[#;]/ { next }
    /\\$/ { text = text substr($0, 1, length($0) - 1) " "; next }
    { text = text $0; sub(/^[ \t]+/, "", text); print text; text = "" }
    END { sub(/^[ \t]+/, "", text); if (text != "") print text }' "$1"
}

# unit_dropins prints the drop-in files of the service in the order systemd
# reads them: by file name, where a name counts once, in the first directory
# that has it.
unit_dropins() {
  names="$service_name.service"
  rest="$service_name"
  while :; do
    case "$rest" in *-*) rest="${rest%-*}"; names="$names $rest-.service" ;; *) break ;; esac
  done
  seen="/"
  for name in "" $names service; do
    for dir in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
      dir="$dir/$name.d"
      if [ -z "$name" ]; then dir="$unit_path.d"; fi
      for file in "$dir"/*.conf; do
        if [ ! -e "$file" ]; then continue; fi
        case "$seen" in *"/${file##*/}/"*) continue ;; esac
        seen="$seen${file##*/}/"
        [ ! -f "$file" ] || printf '%s\t%s\n' "${file##*/}" "$file"
      done
    done
  done | LC_ALL=C sort | sed 's/^[^	]*	//'
}

# unit_settings reads unit_lines and prints the variables they set as env file
# lines, the last value of each. A variable that is not certain gets a line that
# no shell can read as an assignment.
unit_settings() {
  awk -v q="'" "$unit_words"'
    /^Environment[ \t]*=/ {
      sub(/^[^=]*=[ \t]*/, "")
      if ($0 == "") { split("", value); split("", unsure) }
      n = words($0)
      for (i = 1; i <= n; i++) {
        name = substr(word[i], 1, index(word[i], "=") - 1)
        if (!sure[i] && word[i] ~ /LATTICE_LEVEL/) name = "LATTICE_LEVEL"
        if (name !~ /^[A-Za-z_][A-Za-z0-9_]*$/) continue
        delete value[name]; delete unsure[name]
        if (sure[i]) value[name] = substr(word[i], length(name) + 2)
        else unsure[name] = 1
      }
    }
    END {
      for (name in value) { text = value[name]; gsub(q, q "\\" q q, text); print name "=" q text q }
      for (name in unsure) print name "=x /not/certain"
    }'
}

# unsure_level FILE refuses an install whose level the installer would lose.
unsure_level() {
  die "$1 sets LATTICE_LEVEL, but the level that counts cannot be read for certain; set it in the env file $env_path only and run the installer again"
}

# check_unit_level FILE: the level is not set by a line of the unit or drop-in
# that the installer does not take over: another env file or command. One in a
# drop-in would also count after the env file written by this run.
check_unit_level() {
  if [ "$1" = "$unit_path" ] && [ -n "$given_level" ]; then return 0; fi
  if unit_lines "$1" | grep -v '^Environment[[:space:]]*=' | grep -q LATTICE_LEVEL; then unsure_level "$1"; fi
  unit_lines "$1" | sed -n 's/%%/%/g; s/^EnvironmentFile[[:space:]]*=[[:space:]]*-\{0,1\}//p' | while IFS= read -r named; do
    case "$named" in "$env_path"|"$loaded_env") continue ;; *%*) unsure_level "$1" ;; esac
    IFS=""
    for file in $named; do
      if [ -f "$file" ] && grep -v '^[[:space:]]*[#;]' "$file" | grep -q LATTICE_LEVEL; then unsure_level "$1, through $file,"; fi
    done
  done || exit 1
}

# plist_settings FILE prints the LATTICE_* and proxy entries of a launchd plist as env
# file lines, whether each key and value share a line (as this installer writes
# them) or not (as plutil and PlistBuddy do).
plist_settings() {
  awk -v q="'" '
    { sub(/\r$/, ""); text = text $0 "\n" }
    END {
      while (match(text, /<key>(LATTICE_[A-Za-z0-9_]*|HTTPS?_PROXY|NO_PROXY|https?_proxy|no_proxy)<\/key>[ \t\n]*<string\/?>/)) {
        head = substr(text, RSTART, RLENGTH)
        text = substr(text, RSTART + RLENGTH)
        key = substr(head, 6, index(head, "</key>") - 6)
        value = ""
        if (head !~ /\/>$/) {
          stop = index(text, "</string>")
          if (stop == 0) exit 1
          value = substr(text, 1, stop - 1)
          text = substr(text, stop)
        }
        gsub(/&lt;/, "<", value)
        gsub(/&gt;/, ">", value)
        gsub(/&quot;/, "\"", value)
        gsub(/&apos;/, q, value)
        gsub(/&amp;/, "\\&", value)
        gsub(q, q "\\" q q, value)
        print key "=" q value q
      }
    }' "$1"
}

# plist_others FILE CARRIED prints the names of what this installer does not
# write into a plist: keys, and the arguments after the program.
plist_others() {
  awk -v carried=" $2 Label ProgramArguments EnvironmentVariables RunAtLoad KeepAlive StandardOutPath StandardErrorPath " '
    { sub(/\r$/, ""); text = text $0 "\n" }
    END {
      rest = text
      while (match(rest, /<key>[^<]*<\/key>/)) {
        key = substr(rest, RSTART + 5, RLENGTH - 11)
        rest = substr(rest, RSTART + RLENGTH)
        if (index(carried, " " key " ") == 0) printf " %s", key
      }
      if (!match(text, /<key>ProgramArguments<\/key>[ \t\n]*<array>/)) exit
      rest = substr(text, RSTART + RLENGTH)
      rest = substr(rest, 1, index(rest, "</array>") - 1)
      for (n = 1; match(rest, /<string>[^<]*<\/string>/); n++) {
        value = substr(rest, RSTART + 8, RLENGTH - 17)
        rest = substr(rest, RSTART + RLENGTH)
        if (n == 1) continue
        sub(/=.*/, "", value)
        printf " argument %s", (value ~ /^-/ ? value : "(a value)")
      }
    }' "$1"
}

# unit_others OLD NEW CARRIED prints the names of the lines of a unit or init
# script OLD that NEW does not have.
unit_others() {
  awk -v carried=" $3 " "$unit_words"'
    { sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
    FILENAME == ARGV[1] { kept[$0] = 1; next }
    $0 == "" || /^[#;]/ || ($0 in kept) { next }
    /^ExecStart=/ {
      n = words($0)
      for (i = 2; i <= n; i++) { name = word[i]; sub(/=.*/, "", name); printf " argument %s", (name ~ /^-/ ? name : "(a value)") }
      next
    }
    /^Environment[ \t]*=/ {
      sub(/^[^=]*=[ \t]*/, "")
      n = words($0)
      for (i = 1; i <= n; i++) {
        name = substr(word[i], 1, index(word[i], "=") - 1)
        if (name != "" && index(carried, " " name " ") == 0) printf " Environment=%s", name
      }
      next
    }
    /^export [A-Za-z_][A-Za-z0-9_]*/ { name = $2; sub(/=.*/, "", name); printf " %s", name; next }
    match($0, /^[A-Za-z_][A-Za-z0-9_-]*/) { printf " %s", substr($0, 1, RLENGTH); next }
    { printf " (a line without a name)" }' "$2" "$1"
}

# load_plist_settings carries the settings of an installed launchd service.
# launchd reads the plist and not the env file, so the plist is the source of
# every setting it has, the server and the node's identity included.
load_plist_settings() {
  [ "$os" = "darwin" ] && [ -f "$plist_path" ] || return 0
  if [ "$(head -c 6 "$plist_path")" = "bplist" ]; then
    die "$plist_path is a binary plist; run plutil -convert xml1 on it so its settings can be kept"
  fi
  plist_text="$(plist_settings "$plist_path")" || die "cannot read the settings in $plist_path"
  log "loading existing settings -> $plist_path"
  carry_settings "$plist_text" "$plist_path"
  not_kept "$plist_path" "$(plist_others "$plist_path" "$carried_keys")"
}

# env_lines FILE prints an env file so that the shell reads what the agent got.
env_lines() {
  if [ "$os" = "linux" ] && have systemctl && [ -d /run/systemd/system ]; then
    awk '{ sub(/\r$/, ""); print }' "$1" | as_systemd
  else
    awk '{ sub(/\r$/, ""); print }' "$1"
  fi
}

# level_in FILE prints the level an env file or plist sets, open when it sets
# none and unknown when its line cannot be read.
level_in() {
  case "$1" in
    "$plist_path"*) level_text="$(plist_settings "$1")" || level_text="" ;;
    *) level_text="$(env_lines "$1")" || level_text="" ;;
  esac
  found="$(setting_in "$level_text" LATTICE_LEVEL)"
  found="${found#=}"
  found="${found%.}"
  if [ -n "$found" ]; then echo "$found"; elif grep -q "LATTICE_LEVEL.*[a-z]" "$1"; then echo unknown; else echo open; fi
}

# restore_missing PLACE [LEVEL] puts back a file that is missing or empty.
# PLACE.lattice-swap is the installed file of a run that was cut off.
# PLACE.lattice-old is one install older, so the settings in it may allow more
# than the ones that are gone: with LEVEL it comes back only when it has that
# level or is private.
restore_missing() {
  if [ "$action" != "install" ] || [ -s "$1" ]; then return 0; fi
  from="$1.lattice-swap"
  if [ ! -s "$from" ]; then
    from="$1.lattice-old"
    [ -s "$from" ] || return 0
    if [ "$#" -gt 1 ]; then
      old_level="$(level_in "$from")"
      case "$old_level" in
        private|"$2") ;;
        *) log "warning: $1 is missing, and $from is not put back: it is from the install before, with the level $old_level"; return 0 ;;
      esac
    fi
  fi
  { link_or_copy "$from" "$1.lattice-put" && rename_over "$1.lattice-put" "$1"; } || die "$1 is missing and $from cannot be put back"
  log "$1 was missing; put back $from"
}

# link_or_copy FILE NAME gives FILE a second name, or makes a complete copy with
# its owner and mode where the file system has no hard links.
link_or_copy() {
  rm -f "$2" || return 1
  if [ ! -L "$1" ] && ln "$1" "$2" 2>/dev/null; then return 0; fi
  cp -pPR "$1" "$2" || return 1
  [ -L "$1" ] || cmp -s "$1" "$2"
}

# rename_over FILE PLACE. When both are names of one file, rename(2) leaves both
# and some versions of mv refuse, so then FILE is only removed.
rename_over() {
  if [ "$(file_number "$1")" = "$(file_number "$2")" ]; then rm -f "$1"; else mv -f "$1" "$2"; fi
}
file_number() { ls -di "$1" 2>/dev/null | awk '{ print $1 }'; }

# load_env_settings FILE carries the settings of an env file that the plist
# does not have. On Linux and FreeBSD there is no plist and it has them all.
load_env_settings() {
  env_text="$(env_lines "$1")" || die "cannot read $1"
  loaded_env="$1"
  log "loading existing credentials/config -> $1"
  differs=""
  for key in LATTICE_NODE_ID LATTICE_NODE_TOKEN; do
    eval "in_plist=\${carried_$key:-}"
    in_env="$(setting_in "$env_text" "$key")"
    in_env="${in_env#=}"
    in_env="${in_env%.}"
    if [ -n "$in_plist" ] && [ -n "$in_env" ] && [ "$in_plist" != "$in_env" ]; then differs="$differs $key"; fi
  done
  if [ -n "$differs" ] && { [ -z "$input_node_id" ] || [ -z "$token" ]; }; then
    die "${differs# } differs between $plist_path and $1; correct or remove the stale file, or give this run both LATTICE_NODE_ID and LATTICE_NODE_TOKEN"
  fi
  from_plist="$carried_keys"
  carry_settings "$env_text" "$1"
  [ -n "$from_plist" ] || return 0
  only_env=""
  for key in $carried_keys; do
    case " $from_plist " in *" $key "*) ;; *) only_env="$only_env $key" ;; esac
  done
  [ -z "$only_env" ] || log "kept from $1, not in the plist:$only_env"
}

# Settings with a line of their own in the env file and plist written below.
known_keys="
LATTICE_AGENT_RUN_USER LATTICE_AGENT_RUN_GROUP LATTICE_AGENT_CREATE_USER
LATTICE_AGENT_ALLOW_EXEC LATTICE_AGENT_ALLOW_ROOT_EXEC LATTICE_NO_EXEC LATTICE_NO_BEACON LATTICE_NO_PREFETCH
LATTICE_TASK_CGROUP_ROOT LATTICE_TASK_CGROUP_MEMORY_MAX
LATTICE_TASK_CGROUP_PIDS_MAX LATTICE_TASK_CGROUP_CPU_MAX
LATTICE_TASK_WORK_ROOT LATTICE_TASK_OUTBOX_DIR LATTICE_LINECHAIN_TXN_DIR
LATTICE_AGENT_ALLOW_TERMINAL LATTICE_TERMINAL_TRANSPORT LATTICE_IP_MODE
LATTICE_IP_RESOLVERS LATTICE_IP_SCRIPT LATTICE_PUBLIC_IP LATTICE_PUBLIC_IP6
LATTICE_SSH_ALERTS LATTICE_LOG_PATH_ALLOW LATTICE_NO_LOG_TAIL LATTICE_SINGBOX_DISCOVER LATTICE_SINGBOX_BIN
LATTICE_PROXY_USAGE_FILE LATTICE_PROXY_USAGE_URL LATTICE_PROXY_USAGE_XRAY_API
LATTICE_PROXY_USAGE_XRAY_BIN LATTICE_PROXY_USAGE_XRAY_PATTERN
LATTICE_FALLBACK_SERVERS LATTICE_WG_RERESOLVE_INTERVAL
LATTICE_LEVEL LATTICE_ACCEPT_PUSHED_FALLBACKS
"

adopt_home() {
  if [ -z "$given_home" ] && [ -n "${carried_LATTICE_HOME:-}" ]; then LATTICE_HOME="$carried_LATTICE_HOME"; fi
}

# load_existing_config settles every setting: a value given to this run, then
# the one of the existing install, then the default. A variable that is empty
# in this run counts as not given.
loaded_env=""
load_existing_config() {
  if [ "$os" = "darwin" ]; then
    [ ! -s "$plist_path.lattice-swap" ] || restore_missing "$plist_path"
    [ "$action" != "install" ] || load_plist_settings
  fi
  adopt_home
  [ -n "$env_path" ] || env_path="$LATTICE_HOME/lattice-agent.env"
  # With a plist the settings are known, and the env file is written from them.
  if [ ! -f "$plist_path" ] || [ "$os" != "darwin" ] || [ -s "$env_path.lattice-swap" ]; then restore_missing "$env_path" "$given_level"; fi
  for candidate in "$env_path" "$LATTICE_HOME/lattice-agent.env" "/opt/lattice/node-agent/agent.env" "/etc/lattice/agent.env"; do
    [ -f "$candidate" ] || continue
    load_env_settings "$candidate"
    break
  done
  # A variable of the unit or its drop-ins counts after the env file, as systemd
  # has it.
  if [ "$os" = "linux" ] && [ "$action" = "install" ] && [ -f "$unit_path" ]; then
    unit_text="$(unit_lines "$unit_path")" || die "cannot read $unit_path"
    check_unit_level "$unit_path"
    dropins="$(unit_dropins)"
    while IFS= read -r dropin; do
      [ -n "$dropin" ] || continue
      unit_text="$unit_text$nl$(unit_lines "$dropin")" || die "cannot read $dropin"
      check_unit_level "$dropin"
    done <<EOF
$dropins
EOF
    carry_settings "$(printf '%s\n' "$unit_text" | unit_settings | grep -E '^(LATTICE_|HTTPS?_PROXY=|NO_PROXY=|https?_proxy=|no_proxy=)')" "$unit_path or its drop-ins"
  fi
  adopt_home
  [ -n "$bin_path" ] || bin_path="$LATTICE_HOME/lattice-agent"
  restore_missing "$bin_path"
  if [ "$os" = "darwin" ] && [ -n "$loaded_env" ]; then restore_missing "$plist_path" "${given_level:-$(level_in "$loaded_env")}"; fi

  existing_node_id="${carried_LATTICE_NODE_ID:-}"
  existing_token="${carried_LATTICE_NODE_TOKEN:-}"
  if [ -n "$input_node_id" ] && [ -n "$existing_node_id" ] && [ "$input_node_id" != "$existing_node_id" ] && [ -n "$existing_token" ]; then
    if [ -z "$token" ] || [ "$token" = "$existing_token" ]; then
      die "existing token belongs to node $existing_node_id but this command targets $input_node_id; use the correct node reconfigure command or provide a matching LATTICE_NODE_TOKEN"
    fi
  fi
  [ -n "$server" ] || server="${carried_LATTICE_SERVER:-}"
  [ -n "$node_id" ] || node_id="$existing_node_id"
  [ -n "$token" ] || token="$existing_token"

  for key in $known_keys; do
    eval "current=\${$key:-}"
    [ -z "$current" ] || continue
    case " $carried_keys " in
      *" $key "*) eval "export $key=\"\$carried_$key\"" ;;
      *) unset "$key" ;; # so that ${KEY-default} below tells empty from absent
    esac
  done

  # The installer needs both directories, so an empty path means the default.
  state_dir="${LATTICE_AGENT_STATE:-${LATTICE_LOG_STATE_DIR:-${carried_LATTICE_LOG_STATE_DIR:-}}}"
  [ -n "$state_dir" ] || state_dir="${default_state_dir:-$LATTICE_HOME/state}"
  linechain_txn_dir="${LATTICE_LINECHAIN_TXN_DIR:-$state_dir/linechain-txn}"
}

# refuse_line_break KEY VALUE. Neither the env file nor the unit can hold such
# a value on its one line. The message leaves the value out: it may be secret.
refuse_line_break() {
  case "$2" in
    *"$nl"*|*"$cr"*) die "$1 has a line break in its value, which cannot be kept; put it on one line, or in a file the setting names, and run the installer again" ;;
  esac
}

refuse_line_breaks() {
  refuse_line_break LATTICE_SERVER "$server"
  refuse_line_break LATTICE_NODE_ID "$node_id"
  refuse_line_break LATTICE_NODE_TOKEN "$token"
  refuse_line_break LATTICE_HOME "$LATTICE_HOME"
  refuse_line_break LATTICE_AGENT_BIN "$bin_path"
  refuse_line_break LATTICE_AGENT_ENV "$env_path"
  refuse_line_break LATTICE_LOG_STATE_DIR "$state_dir"
  for key in $known_keys $carried_keys; do
    case "$key" in LATTICE_SERVER|LATTICE_NODE_ID|LATTICE_NODE_TOKEN|LATTICE_HOME|LATTICE_LOG_STATE_DIR) continue ;; esac
    effective_value "$key"
    refuse_line_break "$key" "$value"
  done
}

# effective_value KEY sets value to what is written for a setting without a
# line of its own below. A proxy variable of this shell is for the download and
# does not replace the one of the install.
value=""
effective_value() {
  case "$1" in
    LATTICE_*) eval "value=\${$1:-\${carried_$1:-}}" ;;
    *) eval "value=\${carried_$1:-}" ;;
  esac
}

if [ "$os" = "linux" ] && { [ -n "${LATTICE_AGENT_SERVICE:-}" ] || [ ! -f /etc/systemd/system/lattice-node-agent.service ]; }; then
  restore_missing "$unit_path"
fi
detect_systemd_install
unit_path="${LATTICE_AGENT_UNIT:-/etc/systemd/system/${service_name}.service}"
openrc_path="/etc/init.d/${service_name}"
procd_path="/etc/init.d/${service_name}"
load_existing_config
run_user="${LATTICE_AGENT_RUN_USER:-$run_user}"
run_group="${LATTICE_AGENT_RUN_GROUP:-$run_group}"
create_run_user="${LATTICE_AGENT_CREATE_USER-$create_run_user}"

validate_account_name() {
  name="$1"
  label="$2"
  case "$name" in
    ""|-*|*[!A-Za-z0-9_.-]*) die "$label contains unsupported characters: $name" ;;
  esac
}

group_exists() {
  if have getent; then getent group "$1" >/dev/null 2>&1; return $?; fi
  [ -r /etc/group ] || return 1
  while IFS=: read -r name _; do
    [ "$name" = "$1" ] && return 0
  done </etc/group
  return 1
}

create_group_if_needed() {
  group="$1"
  group_exists "$group" && return 0
  [ "$create_run_user" != "0" ] || die "group $group does not exist; create it or unset LATTICE_AGENT_CREATE_USER=0"
  if have groupadd; then
    groupadd --system "$group" 2>/dev/null || groupadd "$group"
  elif have addgroup; then
    addgroup -S "$group" 2>/dev/null || addgroup "$group"
  else
    die "cannot create group $group (missing groupadd/addgroup)"
  fi
}

create_user_if_needed() {
  user="$1"
  group="$2"
  if id -u "$user" >/dev/null 2>&1; then
    return 0
  fi
  [ "$create_run_user" != "0" ] || die "user $user does not exist; create it or unset LATTICE_AGENT_CREATE_USER=0"
  shell="/usr/sbin/nologin"
  [ -x "$shell" ] || shell="/sbin/nologin"
  [ -x "$shell" ] || shell="/bin/false"
  if have useradd; then
    useradd --system --no-create-home --home-dir "$LATTICE_HOME" --shell "$shell" --gid "$group" "$user" 2>/dev/null || \
      useradd -r -M -d "$LATTICE_HOME" -s "$shell" -g "$group" "$user"
  elif have adduser; then
    adduser -S -D -H -h "$LATTICE_HOME" -s "$shell" -G "$group" "$user" 2>/dev/null || \
      adduser --system --no-create-home --home "$LATTICE_HOME" --shell "$shell" --ingroup "$group" "$user"
  else
    die "cannot create user $user (missing useradd/adduser)"
  fi
}

prepare_service_identity() {
  [ -n "$run_user" ] || return 0
  [ "$os" = "linux" ] || die "LATTICE_AGENT_RUN_USER is supported only on Linux systemd installs"
  validate_account_name "$run_user" "LATTICE_AGENT_RUN_USER"
  if id -u "$run_user" >/dev/null 2>&1; then
    if [ -z "$run_group" ]; then
      run_group="$(id -gn "$run_user" 2>/dev/null || true)"
    fi
    [ -n "$run_group" ] || die "cannot resolve primary group for $run_user"
    validate_account_name "$run_group" "LATTICE_AGENT_RUN_GROUP"
    group_exists "$run_group" || die "group $run_group does not exist"
    return 0
  fi
  [ -n "$run_group" ] || run_group="$run_user"
  validate_account_name "$run_group" "LATTICE_AGENT_RUN_GROUP"
  create_group_if_needed "$run_group"
  create_user_if_needed "$run_user" "$run_group"
}

apply_service_identity_permissions() {
  if [ -z "$run_user" ]; then
    # The service runs the binary and reads its settings from here as root.
    chown 0:0 "$LATTICE_HOME" || die "cannot make root the owner of $LATTICE_HOME"
    return 0
  fi
  chgrp "$run_group" "$LATTICE_HOME" || die "cannot set $LATTICE_HOME group to $run_group"
  chmod 0750 "$LATTICE_HOME" 2>/dev/null || true
  chown "$run_user:$run_group" "$state_dir" || die "cannot assign $state_dir to $run_user:$run_group"
  chmod 0750 "$state_dir" 2>/dev/null || true
  if [ -n "${LATTICE_TASK_WORK_ROOT:-}" ]; then
    chown "$run_user:$run_group" "$LATTICE_TASK_WORK_ROOT" || die "cannot assign $LATTICE_TASK_WORK_ROOT to $run_user:$run_group"
    chmod 0700 "$LATTICE_TASK_WORK_ROOT" 2>/dev/null || true
  fi
  if [ -n "${task_outbox_leaf:-}" ]; then
    chown "$run_user:$run_group" "$task_outbox_leaf" || die "cannot assign $task_outbox_leaf to $run_user:$run_group"
    chmod 0700 "$task_outbox_leaf" 2>/dev/null || true
  fi
  chown "$run_user:$run_group" "$linechain_txn_dir" || die "cannot assign $linechain_txn_dir to $run_user:$run_group"
  chmod 0700 "$linechain_txn_dir" 2>/dev/null || true
}

# The check_ functions change nothing and run before the download. The
# prepare_ functions run once the new binary is verified.
refuse_system_dir() {
  case "${2%/}/" in
    /|/bin/|/boot/|/dev/|/etc/|/lib/|/lib32/|/lib64/|/proc/|/root/|/sbin/|/sys/|/usr/|/var/)
      die "$1 must not be a filesystem or system root: $2" ;;
    /*) ;;
    *) die "$1 must be an absolute path" ;;
  esac
}

check_directories() {
  refuse_system_dir LATTICE_HOME "$LATTICE_HOME"
  if [ -d "$LATTICE_HOME" ] && [ ! -w "$LATTICE_HOME" ]; then die "$LATTICE_HOME is not writable"; fi
  refuse_system_dir LATTICE_LOG_STATE_DIR "$state_dir"
  if [ -n "${LATTICE_TASK_WORK_ROOT:-}" ]; then
    case "$LATTICE_TASK_WORK_ROOT" in
      /*) ;;
      *) die "LATTICE_TASK_WORK_ROOT must be an absolute path" ;;
    esac
  fi
  check_task_outbox_root
  check_linechain_txn_dir
}

# check_target NAME PATH: a new file can be written beside PATH.
check_target() {
  target_dir="${2%/*}"
  case "$2" in /*) ;; *) die "$1 must be an absolute path" ;; esac
  [ ! -d "$2" ] || die "$1 is a directory: $2"
  [ "$target_dir" != "${LATTICE_HOME%/}" ] || return 0 # made when it is missing
  [ -d "${target_dir:-/}" ] || die "$1: the directory $target_dir does not exist"
  [ -w "${target_dir:-/}" ] || die "$1: the directory $target_dir is not writable"
}

prepare_directories() {
  if [ ! -d "$LATTICE_HOME" ]; then
    log "creating $LATTICE_HOME ..."
    mkdir -p "$LATTICE_HOME" || die "cannot create $LATTICE_HOME (insufficient permissions?)"
  fi
  [ -w "$LATTICE_HOME" ] || die "$LATTICE_HOME is not writable"
  mkdir -p "$state_dir" || die "cannot create $state_dir"
  prepare_task_work_root
  prepare_task_outbox_root
  prepare_linechain_txn_dir
  chmod 0750 "$LATTICE_HOME" 2>/dev/null || true
  apply_service_identity_permissions
}

check_linechain_txn_dir() {
  refuse_system_dir LATTICE_LINECHAIN_TXN_DIR "$linechain_txn_dir"
  [ ! -L "$linechain_txn_dir" ] || die "LATTICE_LINECHAIN_TXN_DIR must not be a symlink: $linechain_txn_dir"
  if [ -e "$linechain_txn_dir" ] && [ ! -d "$linechain_txn_dir" ]; then
    die "LATTICE_LINECHAIN_TXN_DIR must be a directory: $linechain_txn_dir"
  fi
}

prepare_linechain_txn_dir() {
  mkdir -p "$linechain_txn_dir" || die "cannot create LATTICE_LINECHAIN_TXN_DIR=$linechain_txn_dir"
  chmod 0700 "$linechain_txn_dir" 2>/dev/null || true
}

prepare_task_work_root() {
  [ -n "${LATTICE_TASK_WORK_ROOT:-}" ] || return 0
  mkdir -p "$LATTICE_TASK_WORK_ROOT" || die "cannot create LATTICE_TASK_WORK_ROOT=$LATTICE_TASK_WORK_ROOT"
  chmod 0700 "$LATTICE_TASK_WORK_ROOT" 2>/dev/null || true
}

task_outbox_leaf=""
check_task_outbox_root() {
  [ -n "${LATTICE_TASK_OUTBOX_DIR:-}" ] || return 0
  refuse_system_dir LATTICE_TASK_OUTBOX_DIR "$LATTICE_TASK_OUTBOX_DIR"
  [ ! -L "$LATTICE_TASK_OUTBOX_DIR" ] || die "LATTICE_TASK_OUTBOX_DIR must not traverse symlinks: $LATTICE_TASK_OUTBOX_DIR"
  if [ -e "$LATTICE_TASK_OUTBOX_DIR" ] && [ ! -d "$LATTICE_TASK_OUTBOX_DIR" ]; then
    die "LATTICE_TASK_OUTBOX_DIR must be a directory: $LATTICE_TASK_OUTBOX_DIR"
  fi
  current="$LATTICE_TASK_OUTBOX_DIR"
  while [ "$current" != "/" ]; do
    if [ -L "$current" ]; then
      root_owned_link="$(find "$current" -prune -user root -print 2>/dev/null || true)"
      [ "$root_owned_link" = "$current" ] || die "LATTICE_TASK_OUTBOX_DIR must not traverse a non-root-owned symlink: $current"
    fi
    current="${current%/*}"
    [ -n "$current" ] || current="/"
  done
  task_outbox_leaf="$LATTICE_TASK_OUTBOX_DIR/task-outbox"
  if [ -e "$task_outbox_leaf" ] || [ -L "$task_outbox_leaf" ]; then
    [ ! -L "$task_outbox_leaf" ] && [ -d "$task_outbox_leaf" ] || die "task outbox leaf must be a real directory: $task_outbox_leaf"
  fi
  [ -d "$LATTICE_TASK_OUTBOX_DIR" ] || return 0
  case "$LATTICE_TASK_OUTBOX_DIR/" in
    "$LATTICE_HOME/"*|"$state_dir/"*) ;;
    *)
      secure_base="$(find "$LATTICE_TASK_OUTBOX_DIR" -prune -user root ! -perm -022 -print 2>/dev/null || true)"
      [ "$secure_base" = "$LATTICE_TASK_OUTBOX_DIR" ] || \
        die "external LATTICE_TASK_OUTBOX_DIR must be root-owned and not group/world writable: $LATTICE_TASK_OUTBOX_DIR"
      ;;
  esac
}

prepare_task_outbox_root() {
  [ -n "${LATTICE_TASK_OUTBOX_DIR:-}" ] || return 0
  mkdir -p "$LATTICE_TASK_OUTBOX_DIR" || die "cannot create LATTICE_TASK_OUTBOX_DIR=$LATTICE_TASK_OUTBOX_DIR"
  check_task_outbox_root # again, now that it exists
  [ -d "$task_outbox_leaf" ] || mkdir "$task_outbox_leaf" || die "cannot create task outbox leaf=$task_outbox_leaf"
  chmod 0700 "$task_outbox_leaf" || die "cannot secure task outbox leaf=$task_outbox_leaf"
}

# ---- service helpers (systemd / openrc / procd / launchd) -----------------
# procd is OpenWrt's init: PID 1 is /sbin/procd and services are
# /etc/rc.common scripts with USE_PROCD=1.
svc_kind() {
  if [ "$os" = "darwin" ]; then echo launchd; return; fi
  if have systemctl && [ -d /run/systemd/system ]; then echo systemd; return; fi
  if [ -x /sbin/procd ] && [ -f /etc/rc.common ]; then echo procd; return; fi
  if have rc-service && have rc-update; then echo openrc; return; fi
  echo none
}

svc_stop() {
  case "$(svc_kind)" in
    systemd) systemctl stop "$service_name" 2>/dev/null || true ;;
    openrc)  rc-service "$service_name" stop 2>/dev/null || true ;;
    procd)   [ ! -x "$procd_path" ] || "$procd_path" stop 2>/dev/null || true ;;
    launchd) launchctl bootout system "$plist_path" 2>/dev/null || launchctl unload "$plist_path" 2>/dev/null || true ;;
  esac
}

svc_status() {
  case "$(svc_kind)" in
    systemd) systemctl --no-pager --lines=15 status "$service_name" ;;
    openrc)  rc-service "$service_name" status ;;
    procd)   "$procd_path" status 2>/dev/null || ubus call service list "{\"name\":\"$service_name\"}" ;;
    launchd) launchctl print "system/$plist_label" 2>/dev/null || launchctl list "$plist_label" ;;
    *) die "no supported service manager found (need systemd, openrc, procd, or launchd)" ;;
  esac
}

svc_restart() {
  case "$(svc_kind)" in
    systemd) systemctl restart "$service_name" ;;
    openrc)  rc-service "$service_name" restart ;;
    procd)   "$procd_path" restart ;;
    launchd) launchctl kickstart -k "system/$plist_label" 2>/dev/null || { launchctl bootout system "$plist_path" 2>/dev/null || true; launchctl bootstrap system "$plist_path"; } ;;
    *) die "no supported service manager found (need systemd, openrc, procd, or launchd)" ;;
  esac
}

# svc_run COMMAND... keeps what the command prints in a file and shows it when
# the command fails, so that it does not depend on a reader of the installer's
# output. OpenRC starts the agent as its own child, which must not inherit the
# signals that the swap below ignores.
svc_run() {
  if ( [ "$kind" != openrc ] || trap - HUP INT TERM PIPE; exec "$@" ) >"$tmp_dir/service.log" 2>&1 </dev/null; then return 0; fi
  cat "$tmp_dir/service.log" >&2 || :
  return 1
}

# svc_pid prints the process ID of the running agent, and nothing when the
# service manager has none.
svc_pid() {
  case "$kind" in
    systemd) systemctl show -p MainPID "$service_name" 2>/dev/null | sed -n 's/^MainPID=\([1-9][0-9]*\)$/\1/p' ;;
    openrc)
      # supervise-daemon writes its own ID and starts the agent again itself.
      openrc_pid="$(cat "/run/${service_name}.pid" 2>/dev/null)" || return 0
      if have supervise-daemon && have pgrep; then pgrep -P "$openrc_pid" | sed -n '1p'; elif kill -0 "$openrc_pid" 2>/dev/null; then echo "$openrc_pid"; fi ;;
    procd) ubus call service list "{\"name\":\"$service_name\"}" 2>/dev/null | sed -n 's/.*"pid": *\([0-9][0-9]*\).*/\1/p' | sed -n '1p' ;;
    launchd) launchctl print "system/$plist_label" 2>/dev/null | sed -n 's/^[[:space:]]*pid = \([0-9][0-9]*\)$/\1/p' | sed -n '1p' ;;
  esac
}

# svc_watch succeeds when the agent runs as one and the same process for 30
# seconds. The service manager would start one that exits again, under another
# ID. The first process has 9 seconds to appear.
svc_watch() {
  log "watching the service for 30 seconds ..."
  first_pid=""
  waited=0
  while [ "$waited" -lt 30 ]; do
    sleep 3
    waited=$((waited + 3))
    pid="$(svc_pid)" || pid=""
    if [ -n "$first_pid" ]; then
      [ "$pid" = "$first_pid" ] || return 1
    elif [ -n "$pid" ]; then
      first_pid="$pid"
      waited=0
    elif [ "$waited" -ge 9 ]; then
      return 1
    fi
  done
}

# svc_start enables and starts the service and fails when it does not stay up.
# It runs where set -e does not apply, so every step is checked.
svc_start() {
  case "$kind" in
    systemd)
      svc_run systemctl daemon-reload || return 1
      systemctl reset-failed "$service_name" 2>/dev/null || true
      svc_run systemctl enable --now "$service_name" || return 1
      ;;
    openrc)
      svc_run rc-update add "$service_name" default || return 1
      svc_run rc-service "$service_name" restart || return 1
      ;;
    procd)
      svc_run "$procd_path" enable || return 1
      svc_run "$procd_path" restart || return 1
      ;;
    launchd)
      # bootout returns before the old process is gone, and bootstrap fails
      # until it is.
      waited=0
      while [ "$waited" -lt 25 ] && launchctl print "system/$plist_label" >/dev/null 2>&1; do
        sleep 1
        waited=$((waited + 1))
      done
      launchctl bootstrap system "$plist_path" 2>/dev/null || svc_run launchctl load -w "$plist_path" || return 1
      ;;
    none) return 0 ;;
  esac
  svc_watch
}

# ---- status / restart --------------------------------------------------------
if [ "$action" = "status" ]; then
  svc_status
  exit $?
fi
if [ "$action" = "restart" ]; then
  svc_restart
  ok "$service_name restarted ($(svc_kind))"
  exit 0
fi

# ---- uninstall -------------------------------------------------------------
if [ "$action" = "uninstall" ]; then
  log "stopping service ..."
  svc_stop
  case "$(svc_kind)" in
    systemd) systemctl disable "$service_name" 2>/dev/null || true; rm -f "$unit_path" "$unit_path.d/10-lattice-keepalive.conf"; systemctl daemon-reload 2>/dev/null || true ;;
    openrc)  rc-update del "$service_name" 2>/dev/null || true; rm -f "$openrc_path" ;;
    procd)   [ ! -x "$procd_path" ] || "$procd_path" disable 2>/dev/null || true; rm -f "$procd_path" ;;
    launchd) rm -f "$plist_path" ;;
  esac
  rm -f "$bin_path" "$env_path"
  for place in "$bin_path" "$env_path" "$unit_path" "$openrc_path" "$plist_path" "$unit_path.d/10-lattice-keepalive.conf"; do
    rm -f "$place.lattice-old" "$place.lattice-swap"
  done
  ok "lattice-agent uninstalled. Kept $LATTICE_HOME (incl. backups/state); remove it manually if desired."
  exit 0
fi

# ---- install: validate enrollment inputs -----------------------------------
kind="$(svc_kind)"
case "$kind" in
  systemd) service_file="$unit_path" ;;
  openrc)  service_file="$openrc_path" ;;
  procd)   service_file="$procd_path" ;;
  launchd) service_file="$plist_path" ;;
  *)       service_file="" ;;
esac
case "$kind" in openrc|procd) restore_missing "$service_file" ;; esac
# An agent without its settings may have been a private one. A unit that names
# the env file as optional ran without it.
if [ -z "$given_level" ]; then
  settings_gone=""
  if [ "$kind" != launchd ] && [ ! -f "$env_path" ] && [ -f "$service_file" ] && grep -F "$env_path" "$service_file" | grep -Fvq "=-$env_path"; then settings_gone=1; fi
  if [ -z "$loaded_env${carried_LATTICE_NODE_ID:-}" ] && { [ -e "$bin_path" ] || [ -f "$service_file" ]; }; then settings_gone=1; fi
  [ -z "$settings_gone" ] || die "an agent is installed here but its settings are gone: $env_path is missing, so its level is not known. Put the file back, or give this run LATTICE_LEVEL together with LATTICE_SERVER, LATTICE_NODE_ID and LATTICE_NODE_TOKEN"
  # An init script is a shell script that this run replaces.
  case "$kind" in openrc|procd) if [ -f "$service_file" ] && grep '^[^#]*LATTICE_LEVEL' "$service_file" >/dev/null; then unsure_level "$service_file"; fi ;; esac
fi
if [ -z "$server" ] || [ -z "$node_id" ] || [ -z "$token" ]; then
  die "set LATTICE_SERVER, LATTICE_NODE_ID, and LATTICE_NODE_TOKEN (copy the enroll command from the dashboard)"
fi
refuse_line_breaks
# The agent refuses to start on any other value.
case "${LATTICE_LEVEL:-open}" in
  open|observe|private) ;;
  *) die "LATTICE_LEVEL must be open, observe or private: $LATTICE_LEVEL" ;;
esac
check_directories

# ---- install: download sources and expected digests ------------------------
# The control plane renders two optional variables into the enrollment
# command; without them the installer downloads and verifies as it always has.
#
#   LATTICE_AGENT_SHA256   "os/arch=<64 lowercase hex> ..."
#   LATTICE_AGENT_SOURCES  "m=<base> r=<base> ..."  (tried in this order)
#
# m= is a mirror holding <base>/<version>/<os>/<arch>/<sha256>, with <version>
# the tag without its leading v. r= is a release base holding
# <base>/lattice-agent-<os>-<arch> and SHA256SUMS. Without LATTICE_AGENT_SOURCES
# the one source is the GitHub release. The digest is the table's entry for
# this platform; when the table is unset or has no such entry, it comes from
# SHA256SUMS on the first r= source, as before. A mirror must never supply the
# digest it is checked against, so m= sources are used only with a rendered
# digest. Both values are checked character by character and split on spaces
# only; nothing in them is evaluated.
artifact="lattice-agent-${os}-${arch}"
platform="$os/$arch"
# Both go into the release URL, which is split on spaces with the sources, so
# a space or another character a URL path does not need would add a source.
case "$repo" in
  */*/*|/*|*/|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*) die "LATTICE_AGENT_REPO must be owner/repo: $repo" ;;
  */*) ;;
  *) die "LATTICE_AGENT_REPO must be owner/repo: $repo" ;;
esac
case "$version" in
  ""|.*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-]*) die "LATTICE_AGENT_VERSION must be latest or a release tag: $version" ;;
esac
if [ "$version" = "latest" ]; then
  base="https://github.com/${repo}/releases/latest/download"
else
  base="https://github.com/${repo}/releases/download/${version}"
fi
split_ifs="$IFS"
expected_sha=""
if [ -n "${LATTICE_AGENT_SHA256:-}" ]; then
  sha_seen=" "
  IFS=' '
  set -f
  for entry in $LATTICE_AGENT_SHA256; do
    case "$entry" in
      *=*) ;;
      *) die "LATTICE_AGENT_SHA256 entry is not os/arch=<sha256>: $entry" ;;
    esac
    sha_key="${entry%%=*}"
    sha_value="${entry#*=}"
    case "$sha_key" in
      */*/*|/*|*/|*[!abcdefghijklmnopqrstuvwxyz0123456789/]*) sha_key="" ;;
    esac
    case "$sha_key" in
      */*) ;;
      *) die "LATTICE_AGENT_SHA256 entry has a malformed os/arch: $entry" ;;
    esac
    case "$sha_value" in
      *[!0123456789abcdef]*) die "LATTICE_AGENT_SHA256 digest must be 64 lowercase hex characters: $entry" ;;
    esac
    [ "${#sha_value}" -eq 64 ] || die "LATTICE_AGENT_SHA256 digest must be 64 lowercase hex characters: $entry"
    case "$sha_seen" in
      *" $sha_key "*) die "LATTICE_AGENT_SHA256 lists $sha_key twice" ;;
    esac
    sha_seen="$sha_seen$sha_key "
    if [ "$sha_key" = "$platform" ]; then expected_sha="$sha_value"; fi
  done
  IFS="$split_ifs"
  set +f
  if [ -z "$expected_sha" ]; then
    log "LATTICE_AGENT_SHA256 has no digest for $platform; skipping mirrors and verifying against SHA256SUMS"
  fi
fi

sources="${LATTICE_AGENT_SOURCES:-}"
sources_label="LATTICE_AGENT_SOURCES"
if [ -z "$sources" ]; then
  sources="r=$base"
  sources_label="the release URL from LATTICE_AGENT_REPO and LATTICE_AGENT_VERSION"
fi
mirror_version="${version#v}"
fetch_list=""
sums_base=""
IFS=' '
set -f
for src in $sources; do
  case "$src" in
    m=https://?*|r=https://?*) ;;
    *) die "$sources_label: a source must be m=https://<base> or r=https://<base>: $src" ;;
  esac
  src_base="${src#?=}"
  case "$src_base" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~:/+-]*)
      die "$sources_label: a base may hold only the characters A-Z a-z 0-9 . _ ~ : / + -: $src" ;;
  esac
  src_base="${src_base%/}"
  case "$src" in
    r=*)
      [ -n "$sums_base" ] || sums_base="$src_base"
      fetch_list="$fetch_list r=$src_base/$artifact"
      ;;
    *)
      if [ -z "$expected_sha" ]; then
        log "skipping mirror $src_base: a mirror is used only with a digest for $platform in LATTICE_AGENT_SHA256"
      elif [ "$version" = "latest" ]; then
        log "skipping mirror $src_base: a mirror needs an exact LATTICE_AGENT_VERSION, not latest"
      else
        case "$mirror_version" in
          ""|.*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-]*)
            die "LATTICE_AGENT_VERSION cannot name a mirror path: $version" ;;
        esac
        fetch_list="$fetch_list m=$src_base/$mirror_version/$os/$arch/$expected_sha"
      fi
      ;;
  esac
done
IFS="$split_ifs"
set +f
[ -n "$fetch_list" ] || die "$sources_label leaves no source to download from (every mirror was skipped, see above)"

# download tool (curl preferred, wget fallback). No total time limit, so a new
# machine on a slow line can finish; a connect timeout and a stall cutoff
# (curl: under 1 KiB/s for 60 s; wget: 60 s without data) end a dead source
# instead. Every fetch continues the file it is given, and a caller that wants
# a fresh file removes it first. A mirror (m) never follows a redirect, so it
# cannot send root on this machine to an address of its choosing; a release
# base (r) follows redirects, HTTPS only, as GitHub's release downloads need.
# A mirror is optional and the release follows it, so a mirror fetch is also
# cut after 600 s: one that trickles bytes just above the stall cutoff cannot
# hold the install, and what it delivered is kept for the next source. wget
# has no total limit of its own, so without a working timeout command the
# mirrors are skipped.
if have curl; then
  dl_tool="curl"
  fetch() {
    if [ "$1" = m ]; then
      curl -fsS --proto '=https' --tlsv1.2 --max-time 600 --connect-timeout 20 --speed-limit 1024 --speed-time 60 -C - -o "$2" "$3"
    else
      curl -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' --connect-timeout 20 --speed-limit 1024 --speed-time 60 -C - -o "$2" "$3"
    fi
  }
elif have wget; then
  dl_tool="wget"
  wget_bound=0
  if have timeout && timeout 5 true >/dev/null 2>&1; then wget_bound=1; fi
  fetch() {
    if [ "$1" = m ]; then
      timeout 600 wget --https-only -q --max-redirect=0 --connect-timeout=20 --read-timeout=60 --tries=2 -c -O "$2" "$3"
    else
      wget --https-only -q --connect-timeout=20 --read-timeout=60 --tries=2 -c -O "$2" "$3"
    fi
  }
else die "need curl or wget to download the agent"; fi
# Every fetch runs under a file-size limit of 131072 blocks, so a source that
# streams without end cannot fill the disk and the walk moves past it. That is
# 64 MiB where the shell counts 512-byte blocks (dash, busybox ash, bash 4 and
# later as sh) and 128 MiB under macOS's bash 3.2, which counts 1024; the agent
# binary is about 14 MiB. XFSZ is ignored so the overrun is a write error, not
# a core dump.
# yagni: a fixed cap; raise it if the agent binary ever nears 64 MiB.
# A shell that cannot set the cap fetches a release anyway, as before, but
# never a mirror, which is optional and the one source the cap is for.
fetch_capped() {
  ( trap '' XFSZ
    if ! ulimit -f 131072 2>/dev/null && [ "$1" = m ]; then exit 1; fi
    fetch "$@" )
}
# mirror_skip says why this machine cannot use a mirror at all, or is empty:
# a mirror is fetched only under the size cap and, with wget, under timeout.
mirror_skip=""
if ! ( ulimit -f 131072 ) 2>/dev/null; then
  mirror_skip="this shell cannot cap the download's size"
elif [ "$dl_tool" = wget ] && [ "$wget_bound" = 0 ]; then
  mirror_skip="no working timeout command to bound a wget fetch"
fi

# checksum tool (sha256sum on Linux, shasum on macOS/BSD, sha256 on FreeBSD)
if have sha256sum; then sha256_file() { sha256sum "$1" | awk '{ print $1 }'; }
elif have shasum;   then sha256_file() { shasum -a 256 "$1" | awk '{ print $1 }'; }
elif have sha256;   then sha256_file() { sha256 -q "$1"; }
else die "need sha256sum, shasum, or sha256 to verify release checksums"; fi

if [ -n "$run_user" ] && [ "$kind" != "systemd" ]; then
  die "LATTICE_AGENT_RUN_USER is supported only for systemd installs"
fi
if [ -n "$run_user" ]; then
  validate_account_name "$run_user" "LATTICE_AGENT_RUN_USER"
  # As prepare_service_identity settles it; the unit names it before that runs.
  [ -n "$run_group" ] || run_group="$(id -gn "$run_user" 2>/dev/null || printf '%s' "$run_user")"
fi
check_target LATTICE_AGENT_BIN "$bin_path"
check_target LATTICE_AGENT_ENV "$env_path"
[ -z "$service_file" ] || check_target "the service file" "$service_file"

# ---- download + verify + install binary ------------------------------------
settings_sum() {
  for file in "$env_path" "$service_file"; do [ ! -f "$file" ] || sha256_file "$file"; done
}
settings_read="$(settings_sum)"
tmp_dir="$(mktemp -d)"
keepalive_dropin=""
swapping=0
locked=0
drop_staged() {
  rm -f "$2.lattice-new"
  [ "$swapping" = 1 ] || rm -f "$2.lattice-swap"
}
cleanup_install() {
  rm -rf "$tmp_dir"
  # Without the lock the files beside the installed ones are another run's.
  [ "$locked" = 1 ] || return 0
  each_file drop_staged
  rm -rf "$lock_dir"
}
# each_file FUNCTION calls it with the name and place of every file.
each_file() {
  each_rc=0
  "$1" binary "$bin_path" || each_rc=1
  "$1" env "$env_path" || each_rc=1
  [ -z "$service_file" ] || "$1" service "$service_file" || each_rc=1
  [ -z "$keepalive_dropin" ] || "$1" dropin "$keepalive_dropin" || each_rc=1
  return "$each_rc"
}
trap cleanup_install EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 141' PIPE
part="$tmp_dir/$artifact"
if [ -n "$expected_sha" ]; then
  log "expected sha256 for $platform from LATTICE_AGENT_SHA256: $expected_sha"
else
  fetch_capped r "$tmp_dir/SHA256SUMS" "$sums_base/SHA256SUMS" 2>/dev/null || \
    die "SHA256SUMS not available; refusing to install without checksum manifest"
  expected_sha="$(awk -v name="$artifact" '$2 == name { print tolower($1); n++ } END { if (n != 1) exit 1 }' "$tmp_dir/SHA256SUMS")" || \
    die "SHA256SUMS has no single entry for $artifact; refusing to install"
  case "$expected_sha" in
    ""|*[!0123456789abcdef]*) die "SHA256SUMS entry for $artifact is not a sha256 digest" ;;
  esac
  [ "${#expected_sha}" -eq 64 ] || die "SHA256SUMS entry for $artifact is not a sha256 digest"
fi

# Walk the sources in order into one partial file, each fetch continuing it,
# so a source that fails keeps the progress honest sources made. A source can
# also splice wrong bytes onto honest ones, which only the finished file's
# digest shows. So a mismatch deletes the partial and starts a second round in
# which each source in order fetches a fresh file from byte zero and is
# verified on its own; the first that verifies wins. The second round also
# runs when nothing verified after a source continued another's partial: bytes
# past the real end make every later resume fail without a mismatch.
nl='
'
fetch_report=""
fetch_mismatch=0
fetch_resumed=0
fetch_ok=0
# try_source ROUND KIND=URL: 0 verified, 1 digest mismatch (file removed),
# 2 download failed (partial kept).
try_source() {
  try_kind="${2%%=*}"
  try_url="${2#?=}"
  if [ "$try_kind" = m ] && [ -n "$mirror_skip" ]; then
    log "round $1: skipping mirror $try_url: $mirror_skip"
    fetch_report="$fetch_report${nl}  round $1, $try_url: skipped ($mirror_skip)"
    return 2
  fi
  log "round $1: downloading $artifact ($version) from $try_url ..."
  if [ -s "$part" ]; then fetch_resumed=1; fi
  if fetch_capped "$try_kind" "$part" "$try_url"; then
    try_got="$(sha256_file "$part")"
    if [ "$try_got" = "$expected_sha" ]; then
      fetch_report="$fetch_report${nl}  round $1, $try_url: verified"
      return 0
    fi
    rm -f "$part"
    fetch_mismatch=1
    log "round $1: $try_url delivered a file with the wrong digest; deleted it"
    fetch_report="$fetch_report${nl}  round $1, $try_url: digest mismatch (got ${try_got:-nothing})"
    return 1
  else
    try_rc=$?
  fi
  log "round $1: $try_url failed ($dl_tool exit $try_rc)"
  fetch_report="$fetch_report${nl}  round $1, $try_url: download failed ($dl_tool exit $try_rc)"
  return 2
}
for src in $fetch_list; do
  fetch_rc=0
  try_source 1 "$src" || fetch_rc=$?
  case "$fetch_rc" in
    0) fetch_ok=1; break ;;
    1) break ;;
  esac
done
if [ "$fetch_ok" != 1 ] && { [ "$fetch_mismatch" = 1 ] || [ "$fetch_resumed" = 1 ]; }; then
  log "second round: each source again from byte zero, each verified on its own"
  for src in $fetch_list; do
    rm -f "$part"
    if try_source 2 "$src"; then fetch_ok=1; break; fi
  done
fi
if [ "$fetch_ok" != 1 ]; then
  [ "$fetch_mismatch" != 1 ] || \
    die "checksum verification failed: no source delivered $artifact with sha256 $expected_sha:$fetch_report"
  die "download failed: no source delivered $artifact:$fetch_report"
fi
ok "checksum verified (sha256 $expected_sha)"

# ---- env file (0600; holds the token, NOT passed on the command line) ------
quote_env() { printf "%s" "$1" | sed "s/'/'\\\\''/g; s/^/'/; s/\$/'/"; }
xml_escape() {
  printf "%s" "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&apos;/g"
}
# Every file is written in $tmp_dir first, then copied beside its place, and
# moved there only while the service is stopped.
new_env="$tmp_dir/env"
new_service="$tmp_dir/service"
new_dropin="$tmp_dir/dropin"
saved_umask="$(umask)"
umask 077
cat >"$new_env" <<EOF || die "cannot write to $tmp_dir"
LATTICE_HOME=$(quote_env "$LATTICE_HOME")
LATTICE_SERVER=$(quote_env "$server")
LATTICE_NODE_ID=$(quote_env "$node_id")
LATTICE_NODE_TOKEN=$(quote_env "$token")
LATTICE_LOG_STATE_DIR=$(quote_env "$state_dir")
LATTICE_AGENT_RUN_USER=$(quote_env "$run_user")
LATTICE_AGENT_RUN_GROUP=$(quote_env "$run_group")
LATTICE_AGENT_CREATE_USER=$(quote_env "$create_run_user")
LATTICE_AGENT_ALLOW_EXEC=$(quote_env "${LATTICE_AGENT_ALLOW_EXEC-0}")
LATTICE_AGENT_ALLOW_ROOT_EXEC=$(quote_env "${LATTICE_AGENT_ALLOW_ROOT_EXEC-0}")
LATTICE_NO_EXEC=$(quote_env "${LATTICE_NO_EXEC-0}")
LATTICE_NO_BEACON=$(quote_env "${LATTICE_NO_BEACON-0}")
LATTICE_NO_PREFETCH=$(quote_env "${LATTICE_NO_PREFETCH-0}")
LATTICE_TASK_CGROUP_ROOT=$(quote_env "${LATTICE_TASK_CGROUP_ROOT:-}")
LATTICE_TASK_CGROUP_MEMORY_MAX=$(quote_env "${LATTICE_TASK_CGROUP_MEMORY_MAX-536870912}")
LATTICE_TASK_CGROUP_PIDS_MAX=$(quote_env "${LATTICE_TASK_CGROUP_PIDS_MAX-64}")
LATTICE_TASK_CGROUP_CPU_MAX=$(quote_env "${LATTICE_TASK_CGROUP_CPU_MAX-100000 100000}")
LATTICE_TASK_WORK_ROOT=$(quote_env "${LATTICE_TASK_WORK_ROOT:-}")
LATTICE_TASK_OUTBOX_DIR=$(quote_env "${LATTICE_TASK_OUTBOX_DIR:-}")
LATTICE_LINECHAIN_TXN_DIR=$(quote_env "$linechain_txn_dir")
LATTICE_AGENT_ALLOW_TERMINAL=$(quote_env "${LATTICE_AGENT_ALLOW_TERMINAL-0}")
LATTICE_TERMINAL_TRANSPORT=$(quote_env "${LATTICE_TERMINAL_TRANSPORT-poll}")
LATTICE_IP_MODE=$(quote_env "${LATTICE_IP_MODE-auto}")
LATTICE_IP_RESOLVERS=$(quote_env "${LATTICE_IP_RESOLVERS:-}")
LATTICE_IP_SCRIPT=$(quote_env "${LATTICE_IP_SCRIPT:-}")
LATTICE_PUBLIC_IP=$(quote_env "${LATTICE_PUBLIC_IP:-}")
LATTICE_PUBLIC_IP6=$(quote_env "${LATTICE_PUBLIC_IP6:-}")
LATTICE_SSH_ALERTS=$(quote_env "${LATTICE_SSH_ALERTS-0}")
LATTICE_LOG_PATH_ALLOW=$(quote_env "${LATTICE_LOG_PATH_ALLOW:-}")
LATTICE_NO_LOG_TAIL=$(quote_env "${LATTICE_NO_LOG_TAIL-0}")
LATTICE_SINGBOX_DISCOVER=$(quote_env "${LATTICE_SINGBOX_DISCOVER-0}")
LATTICE_SINGBOX_BIN=$(quote_env "${LATTICE_SINGBOX_BIN-sb}")
LATTICE_PROXY_USAGE_FILE=$(quote_env "${LATTICE_PROXY_USAGE_FILE:-}")
LATTICE_PROXY_USAGE_URL=$(quote_env "${LATTICE_PROXY_USAGE_URL:-}")
LATTICE_PROXY_USAGE_XRAY_API=$(quote_env "${LATTICE_PROXY_USAGE_XRAY_API:-}")
LATTICE_PROXY_USAGE_XRAY_BIN=$(quote_env "${LATTICE_PROXY_USAGE_XRAY_BIN:-}")
LATTICE_PROXY_USAGE_XRAY_PATTERN=$(quote_env "${LATTICE_PROXY_USAGE_XRAY_PATTERN:-}")
LATTICE_FALLBACK_SERVERS=$(quote_env "${LATTICE_FALLBACK_SERVERS:-}")
LATTICE_WG_RERESOLVE_INTERVAL=$(quote_env "${LATTICE_WG_RERESOLVE_INTERVAL:-}")
LATTICE_ACCEPT_PUSHED_FALLBACKS=$(quote_env "${LATTICE_ACCEPT_PUSHED_FALLBACKS-0}")
EOF
# Without a level nothing is written, so that one set elsewhere still counts.
# The agent takes none for open.
if [ -n "${LATTICE_LEVEL+set}" ]; then
  printf 'LATTICE_LEVEL=%s\n' "$(quote_env "$LATTICE_LEVEL")" >>"$new_env" || die "cannot write to $tmp_dir"
fi
# Every other setting carried from the existing install, as it was. A value
# given to this run wins, as it does for the settings above.
kept_keys=""
for key in $carried_keys; do
  if grep -q "^$key=" "$new_env"; then continue; fi
  effective_value "$key"
  printf '%s=%s\n' "$key" "$(quote_env "$value")" >>"$new_env" || die "cannot write to $tmp_dir"
  kept_keys="$kept_keys $key"
done
[ -z "$kept_keys" ] || log "kept existing settings:$kept_keys"
kept_plist_entries() {
  if [ -n "${LATTICE_LEVEL+set}" ]; then printf '    <key>LATTICE_LEVEL</key><string>%s</string>\n' "$(xml_escape "$LATTICE_LEVEL")"; fi
  for key in $kept_keys; do
    effective_value "$key"
    printf '    <key>%s</key><string>%s</string>\n' "$key" "$(xml_escape "$value")"
  done
}

# ---- the boot service ------------------------------------------------------
service_mode=0644
case "$kind" in
  systemd)
    unit_identity=""
    if [ -n "$run_user" ]; then
      unit_identity="User=$run_user
Group=$run_group"
    fi
    # A path of plain characters stays without quotes, as earlier versions of
    # this installer read it.
    unit_bin="$(printf '%s' "$bin_path" | sed 's/[\\"]/\\&/g; s/%/%%/g')"
    case "$bin_path" in *[!A-Za-z0-9_./+@:-]*) unit_bin="\"$unit_bin\"" ;; esac
    cat >"$new_service" <<EOF || die "cannot write to $tmp_dir"
[Unit]
Description=Lattice node agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
$unit_identity
EnvironmentFile=$(printf '%s' "$env_path" | sed 's/%/%%/g')
ExecStart=$unit_bin
Delegate=yes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    # Keepalive drop-in for a binary that advertises sd-notify-v1. It grants
    # the agent a notify socket; the agent then arms a 120 s watchdog itself
    # (WATCHDOG_USEC=) and pets it only while its own loops make progress, so
    # an unreachable control plane never restarts it and a wedged loop does.
    # The runtime directory holds the health marker an agent update's
    # dead-man timer reads. The unit stays Type=simple without WatchdogSec,
    # so an older binary installed under this drop-in later runs as before.
    # Agent updates write the same file.
    keepalive_dropin_dir="$unit_path.d"
    keepalive_dropin="$keepalive_dropin_dir/10-lattice-keepalive.conf"
    cat >"$new_dropin" <<EOF || die "cannot write to $tmp_dir"
# Written by the Lattice agent installer or an agent update.
[Service]
NotifyAccess=main
RuntimeDirectory=$service_name
RuntimeDirectoryMode=0700
EOF
    ;;
  openrc)
    # supervise-daemon restarts a crashed agent, as systemd's Restart=always
    # and launchd's KeepAlive do; command_background alone left it down.
    # OpenRC older than 0.21 has no supervise-daemon and keeps the old form.
    if have supervise-daemon; then
      openrc_supervision='supervisor=supervise-daemon
respawn_delay=10
respawn_max=0'
    else
      openrc_supervision='command_background=true'
    fi
    cat >"$new_service" <<EOF || die "cannot write to $tmp_dir"
#!/sbin/openrc-run
name="lattice-agent"
command="$bin_path"
$openrc_supervision
pidfile="/run/${service_name}.pid"
output_log="$state_dir/agent.log"
error_log="$state_dir/agent.log"
start_pre() { set -a; . "$env_path"; set +a; }
depend() { need net; }
EOF
    service_mode=0755
    ;;
  procd)
    # OpenWrt: procd respawns a crashed agent (respawn retry 0 is unlimited)
    # and sends its output to logd, which keeps it in RAM instead of wearing
    # the flash. The token stays in the 0600 env file: the command line names
    # only the env file and the binary.
    cat >"$new_service" <<EOF || die "cannot write to $tmp_dir"
#!/bin/sh /etc/rc.common
# Written by the Lattice agent installer.
USE_PROCD=1
START=99
STOP=10

start_service() {
	procd_open_instance "$service_name"
	procd_set_param command /bin/sh -c 'set -a; . "\$1"; set +a; exec "\$2"' sh "$env_path" "$bin_path"
	procd_set_param respawn 3600 10 0
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
EOF
    service_mode=0755
    ;;
  launchd)
    # launchd: token lives in EnvironmentVariables (plist is 0600), not argv.
    # Every value is XML-escaped so enrollment commands with URL query
    # delimiters or generated token punctuation cannot corrupt the plist.
    cat >"$new_service" <<EOF || die "cannot write to $tmp_dir"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$(xml_escape "$plist_label")</string>
  <key>ProgramArguments</key><array><string>$(xml_escape "$bin_path")</string></array>
  <key>EnvironmentVariables</key><dict>
    <key>LATTICE_HOME</key><string>$(xml_escape "$LATTICE_HOME")</string>
    <key>LATTICE_SERVER</key><string>$(xml_escape "$server")</string>
    <key>LATTICE_NODE_ID</key><string>$(xml_escape "$node_id")</string>
    <key>LATTICE_NODE_TOKEN</key><string>$(xml_escape "$token")</string>
    <key>LATTICE_LOG_STATE_DIR</key><string>$(xml_escape "$state_dir")</string>
    <key>LATTICE_AGENT_ALLOW_EXEC</key><string>$(xml_escape "${LATTICE_AGENT_ALLOW_EXEC-0}")</string>
    <key>LATTICE_AGENT_ALLOW_ROOT_EXEC</key><string>$(xml_escape "${LATTICE_AGENT_ALLOW_ROOT_EXEC-0}")</string>
    <key>LATTICE_NO_EXEC</key><string>$(xml_escape "${LATTICE_NO_EXEC-0}")</string>
    <key>LATTICE_NO_BEACON</key><string>$(xml_escape "${LATTICE_NO_BEACON-0}")</string>
    <key>LATTICE_NO_PREFETCH</key><string>$(xml_escape "${LATTICE_NO_PREFETCH-0}")</string>
    <key>LATTICE_TASK_CGROUP_ROOT</key><string>$(xml_escape "${LATTICE_TASK_CGROUP_ROOT:-}")</string>
    <key>LATTICE_TASK_CGROUP_MEMORY_MAX</key><string>$(xml_escape "${LATTICE_TASK_CGROUP_MEMORY_MAX-536870912}")</string>
    <key>LATTICE_TASK_CGROUP_PIDS_MAX</key><string>$(xml_escape "${LATTICE_TASK_CGROUP_PIDS_MAX-64}")</string>
    <key>LATTICE_TASK_CGROUP_CPU_MAX</key><string>$(xml_escape "${LATTICE_TASK_CGROUP_CPU_MAX-100000 100000}")</string>
    <key>LATTICE_TASK_WORK_ROOT</key><string>$(xml_escape "${LATTICE_TASK_WORK_ROOT:-}")</string>
    <key>LATTICE_TASK_OUTBOX_DIR</key><string>$(xml_escape "${LATTICE_TASK_OUTBOX_DIR:-}")</string>
    <key>LATTICE_LINECHAIN_TXN_DIR</key><string>$(xml_escape "$linechain_txn_dir")</string>
    <key>LATTICE_AGENT_ALLOW_TERMINAL</key><string>$(xml_escape "${LATTICE_AGENT_ALLOW_TERMINAL-0}")</string>
    <key>LATTICE_TERMINAL_TRANSPORT</key><string>$(xml_escape "${LATTICE_TERMINAL_TRANSPORT-poll}")</string>
    <key>LATTICE_IP_MODE</key><string>$(xml_escape "${LATTICE_IP_MODE-auto}")</string>
    <key>LATTICE_IP_RESOLVERS</key><string>$(xml_escape "${LATTICE_IP_RESOLVERS:-}")</string>
    <key>LATTICE_IP_SCRIPT</key><string>$(xml_escape "${LATTICE_IP_SCRIPT:-}")</string>
    <key>LATTICE_PUBLIC_IP</key><string>$(xml_escape "${LATTICE_PUBLIC_IP:-}")</string>
    <key>LATTICE_PUBLIC_IP6</key><string>$(xml_escape "${LATTICE_PUBLIC_IP6:-}")</string>
    <key>LATTICE_SSH_ALERTS</key><string>$(xml_escape "${LATTICE_SSH_ALERTS-0}")</string>
    <key>LATTICE_LOG_PATH_ALLOW</key><string>$(xml_escape "${LATTICE_LOG_PATH_ALLOW:-}")</string>
    <key>LATTICE_NO_LOG_TAIL</key><string>$(xml_escape "${LATTICE_NO_LOG_TAIL-0}")</string>
    <key>LATTICE_SINGBOX_DISCOVER</key><string>$(xml_escape "${LATTICE_SINGBOX_DISCOVER-0}")</string>
    <key>LATTICE_SINGBOX_BIN</key><string>$(xml_escape "${LATTICE_SINGBOX_BIN-sb}")</string>
    <key>LATTICE_PROXY_USAGE_FILE</key><string>$(xml_escape "${LATTICE_PROXY_USAGE_FILE:-}")</string>
    <key>LATTICE_PROXY_USAGE_URL</key><string>$(xml_escape "${LATTICE_PROXY_USAGE_URL:-}")</string>
    <key>LATTICE_PROXY_USAGE_XRAY_API</key><string>$(xml_escape "${LATTICE_PROXY_USAGE_XRAY_API:-}")</string>
    <key>LATTICE_PROXY_USAGE_XRAY_BIN</key><string>$(xml_escape "${LATTICE_PROXY_USAGE_XRAY_BIN:-}")</string>
    <key>LATTICE_PROXY_USAGE_XRAY_PATTERN</key><string>$(xml_escape "${LATTICE_PROXY_USAGE_XRAY_PATTERN:-}")</string>
    <key>LATTICE_FALLBACK_SERVERS</key><string>$(xml_escape "${LATTICE_FALLBACK_SERVERS:-}")</string>
    <key>LATTICE_WG_RERESOLVE_INTERVAL</key><string>$(xml_escape "${LATTICE_WG_RERESOLVE_INTERVAL:-}")</string>
    <key>LATTICE_ACCEPT_PUSHED_FALLBACKS</key><string>$(xml_escape "${LATTICE_ACCEPT_PUSHED_FALLBACKS-0}")</string>
$(kept_plist_entries)
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$(xml_escape "$state_dir")/agent.log</string>
  <key>StandardErrorPath</key><string>$(xml_escape "$state_dir")/agent.log</string>
</dict>
</plist>
EOF
    service_mode=0600
    ;;
esac
if [ "$kind" != launchd ] && [ -n "$service_file" ] && [ -f "$service_file" ]; then
  not_kept "$service_file" "$(unit_others "$service_file" "$new_service" "$carried_keys")"
fi

# ---- new files beside their places -----------------------------------------
# Nothing the running service uses changes until all of them are complete.
same_file() { [ -f "$2" ] && [ "$(sha256_file "$1")" = "$(sha256_file "$2")" ]; }

# stage_file NEW PLACE MODE puts a complete copy of NEW beside PLACE.
stage_file() {
  rm -f "$2.lattice-new"
  { cp "$1" "$2.lattice-new" && chmod "$3" "$2.lattice-new" && same_file "$1" "$2.lattice-new"; } || \
    die "cannot write a complete $2.lattice-new (is the disk full?); the running install is unchanged"
}

if [ ! -d "$LATTICE_HOME" ]; then
  log "creating $LATTICE_HOME ..."
  mkdir -p "$LATTICE_HOME" || die "cannot create $LATTICE_HOME (insufficient permissions?)"
fi
# One installer at a time. The owner of the lock is written with the start of
# its process, so that a later process with the same number is not taken for it.
lock_dir="$LATTICE_HOME/.lattice-install.lock"
process_id() {
  if [ -r "/proc/$1/stat" ]; then
    start="$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '$1 != "Z" { print $20 }')"
    [ -z "$start" ] || echo "$1 $start $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
  else
    start="$(LC_ALL=C TZ=UTC0 ps -o lstart= -p "$1" 2>/dev/null | tr -s ' ' '-')" || start=""
    if [ -n "$start" ] || kill -0 "$1" 2>/dev/null; then echo "$1 $start"; fi
  fi
}
take_lock() {
  if ! mkdir "$lock_dir" 2>/dev/null; then
    [ -d "$lock_dir" ] || die "cannot create $lock_dir; the running install is unchanged"
    owner="$(cat "$lock_dir/owner" 2>/dev/null)" || owner=""
    if [ -z "$owner" ]; then # made a moment ago, or by a run that ended right there
      sleep 2
      owner="$(cat "$lock_dir/owner" 2>/dev/null)" || owner=""
    fi
    if [ -n "$owner" ] && [ "$owner" = "$(process_id "${owner%% *}")" ]; then
      die "another installer is running (process ${owner%% *}); run this one again when it has ended"
    fi
    # Of several runs that find the owner gone, one can make this directory.
    { mkdir "$lock_dir/after-$(printf '%s' "$owner" | tr -dc 'A-Za-z0-9')" 2>/dev/null &&
      [ "$(cat "$lock_dir/owner" 2>/dev/null)" = "$owner" ]; } || \
      die "another installer is taking over the lock; run this one again, and remove $lock_dir if none is running"
    log "taking over the lock of an installer that is gone"
  fi
  process_id "$$" >"$lock_dir/owner" || die "cannot write to $lock_dir"
  locked=1
}
take_lock
[ "$settings_read" = "$(settings_sum)" ] || die "the installed settings changed while this run was downloading; run it again"

# A swap that was cut off left PLACE.lattice-swap. What is installed is complete
# all the same, because files are only ever renamed over each other.
cut_off=""
keep_cut_off() {
  if [ -e "$2.lattice-swap" ] || [ -L "$2.lattice-swap" ]; then cut_off="$cut_off $2.lattice-old"; rename_over "$2.lattice-swap" "$2.lattice-old"; fi
}
each_file keep_cut_off || die "cannot rename the files an earlier run left (*.lattice-swap); the running install is unchanged"
[ -z "$cut_off" ] || log "an earlier run was cut off while it changed the files. The installed ones are complete and are the old version of this run; those before them are now:$cut_off"
stage_file "$tmp_dir/$artifact" "$bin_path" 0755
stage_file "$new_env" "$env_path" 0600
if [ -z "$run_user" ]; then
  chown 0:0 "$env_path.lattice-new" || die "cannot make root the owner of $env_path"
fi
[ -z "$service_file" ] || stage_file "$new_service" "$service_file" "$service_mode"
if [ -n "$keepalive_dropin" ]; then
  if "$bin_path.lattice-new" -compat-json 2>/dev/null | grep -Fq '"sd-notify-v1"'; then
    mkdir -p "$keepalive_dropin_dir" || die "cannot create $keepalive_dropin_dir"
    stage_file "$new_dropin" "$keepalive_dropin" 0644
  fi
fi
umask "$saved_umask"

prepare_service_identity
prepare_directories
{ same_file "$tmp_dir/$artifact" "$bin_path.lattice-new" && same_file "$new_env" "$env_path.lattice-new"; } || \
  die "the new files changed after they were written; the running install is unchanged"

# ---- swap ------------------------------------------------------------------
# The installed files get a second name, PLACE.lattice-swap, and the new ones
# are renamed over them, so that PLACE is a complete file at every moment.
# fresh holds the names of the files that were not installed before.
fresh=""
had_old=0
keep_installed() {
  if [ ! -e "$2" ] && [ ! -L "$2" ]; then
    fresh="$fresh $1"
    return 0
  fi
  case "$1" in binary|service) had_old=1 ;; esac
  link_or_copy "$2" "$2.lattice-swap"
}
put_in_place() {
  if [ -e "$2.lattice-new" ]; then mv -f "$2.lattice-new" "$2"; return; fi
  [ "$1" = dropin ] && rm -f "$2" # the new binary has no use for it
}
put_back() {
  case " $fresh " in *" $1 "*) rm -f "$2"; return ;; esac
  rename_over "$2.lattice-swap" "$2"
}
# keep_old renames the second names once the new version runs. They stay until
# the next install that ends well.
kept_old=""
keep_old() {
  if [ -e "$2.lattice-swap" ] || [ -L "$2.lattice-swap" ]; then
    rename_over "$2.lattice-swap" "$2.lattice-old" && kept_old="$kept_old $2.lattice-old"
  fi
}

# From here to the end the run goes on without its terminal or a reader of its
# output. The commands it starts ignore the same signals.
trap '' HUP INT TERM PIPE
each_file keep_installed || die "cannot keep the installed files as *.lattice-swap (is the disk full?); the running install is unchanged"
sync || :
log "stopping the service and moving the new files in place ..."
swapping=1
svc_stop
if ! each_file put_in_place; then
  start_failed="the new files could not be moved in place"
elif ! svc_start; then
  start_failed="the new version did not start"
else
  start_failed=""
fi
if [ -n "$start_failed" ] && [ "$had_old" = 0 ]; then
  die "$start_failed; its files are under $LATTICE_HOME"
fi
if [ -n "$start_failed" ]; then
  log "$start_failed; putting the previous install back ..."
  svc_stop
  each_file put_back || die "$start_failed, and the previous files could not all be put back; they end in .lattice-swap"
  if svc_start; then die "$start_failed; the previous install is back and running"; fi
  die "$start_failed; the previous install is back but did not start either"
fi
each_file keep_old || log "warning: some old files are still named *.lattice-swap"
ok "installed binary -> $bin_path"
ok "wrote env -> $env_path"
[ -z "$kept_old" ] || log "the old files are kept until the next install that ends well:$kept_old"
if [ "$kind" = none ]; then
  die "no supported service manager found (need systemd, openrc, procd, or launchd). Binary is at $bin_path; run it manually with the env in $env_path."
fi
ok "$kind service enabled (boot autostart) + started"
[ "$kind" != systemd ] || systemctl --no-pager --lines=15 status "$service_name" || true

ok "lattice-agent ${version} installed under $LATTICE_HOME for node ${node_id}"
log "status: sh install.sh --status    restart: sh install.sh --restart"
