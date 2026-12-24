package services

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/applyskel"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// The scripts of a trial. They keep their state in /run/lattice-trials:
//
//	lock               held while a trial starts or is promoted
//	active/<unit>.id   the trial that has the unit
//	status/<unit>.json what became of the last trial, for the agent to report
//	<trial>/           revert.sh, watch.sh and promote.sh, and decided.lock
//
// Whoever makes decided.lock decides about the trial, and nobody after that does.
// What has to happen without the agent runs under PID 1: everything that an order
// starts ends with the order.

// ShellQuote makes one word of a value for sh.
func ShellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'" }

func scriptSum(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

// WriteFile writes content as it is to file, a word of sh.
func WriteFile(file, content string) string {
	end := "LATTICE_" + scriptSum(content)[:24]
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return "cat > " + file + " <<'" + end + "'\n" + content + end + "\n"
}

// ScriptHead begins a script that says what it does as "<what>: ...".
func ScriptHead(what string) string {
	return `set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
say() { echo "` + what + `: $*"; }
fail() { say "$*" >&2; exit 1; }
need() { for c in "$@"; do command -v "$c" >/dev/null 2>&1 || fail "$c is missing on this node"; done; }
`
}

// ProbeFunctions asks a port of this machine. bash can open a connection by
// itself, so a node needs neither curl nor nc for it.
//
//	probe_tcp PORT
//	probe_http PORT PATH HOST [FILE] [HEADER]   prints the status; FILE has a bearer token
//	between STATUS FIRST LAST
const ProbeFunctions = `probe_tcp() { timeout 4 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' probe "$1" 2>/dev/null; }
probe_http() {
  timeout 6 bash -c '
    exec 3<>"/dev/tcp/127.0.0.1/$1" || exit 1
    {
      printf "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: lattice-check\r\n" "$2" "$3"
      [ -z "${4:-}" ] || printf "Authorization: Bearer %s\r\n" "$(cat "$4")"
      [ -z "${5:-}" ] || printf "%s\r\n" "$5"
      printf "Connection: close\r\n\r\n"
    } >&3
    IFS=" " read -r _ code _ <&3
    printf "%s" "$code"' probe "$@" 2>/dev/null || printf 0
}
between() {
  case "$1" in [1-5][0-9][0-9]) ;; *) return 1 ;; esac
  [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}
`

func checkFunction(c *model.ServiceLocalCheck) string {
	switch {
	case c == nil:
		return "check() { :; }\n"
	case c.Kind == "tcp":
		return ProbeFunctions + fmt.Sprintf("check() { probe_tcp %d; }\n", c.Port)
	}
	first, last := c.ExpectStatus, c.ExpectStatus
	if first == 0 {
		first, last = 200, 399
	}
	return ProbeFunctions + fmt.Sprintf("check() { between \"$(probe_http %d %s 127.0.0.1:%d)\" %d %d; }\n", c.Port, ShellQuote(c.Path), c.Port, first, last)
}

// trialVars is what every script of a trial knows.
func trialVars(t store.ServiceTrial) string {
	dropin := ""
	if t.Spec.Mode == TrialModeDropin {
		dropin = path.Dir(trialFile(t))
	}
	return fmt.Sprintf(`T=%s
U=%s
FILE=%s
DROPIN_DIR=%s
INSTALL=%s
BASE=/run/lattice-trials
D="$BASE/$T"
status() {
  printf '{"trial_id":"%%s","state":"%%s","reason":"%%s","at":"%%s"}\n' "$T" "$1" "$2" "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" > "$BASE/status/$U.json.$T"
  mv -f "$BASE/status/$U.json.$T" "$BASE/status/$U.json"
}
prop() { systemctl show -p "$1" --value -- "$U"; }
mine() { [ "$(cat "$BASE/active/$U.id" 2>/dev/null)" = "$T" ]; }
# PID 1 runs it, so that it comes to its end even if the agent does not.
revert() { systemd-run --quiet --wait --collect --unit="lattice-trial-end-$T" /bin/sh "$D/revert.sh" "$1"; }
`, ShellQuote(t.ID), ShellQuote(t.Spec.Unit), ShellQuote(trialFile(t)), ShellQuote(dropin), ShellQuote(t.Spec.InstallPath))
}

// revertScript brings back what ran before. It can be started any number of times
// and at any time: a timer of an earlier trial finds another id and does nothing.
func revertScript(t store.ServiceTrial) string {
	return `#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
` + trialVars(t) + `REASON=${1:-operator_request}
mine || exit 0
mkdir "$D/decided.lock" 2>/dev/null || exit 0
rm -f "$FILE" "/run/systemd/system/` + trialRevertUnit(t.ID) + `"
[ -z "$DROPIN_DIR" ] || rmdir "$DROPIN_DIR" 2>/dev/null
systemctl daemon-reload
systemctl reset-failed "$U" 2>/dev/null
if [ "$(cat "$D/prior_active" 2>/dev/null)" = 1 ]; then
  systemctl restart "$U"
else
  systemctl stop "$U" 2>/dev/null
fi
[ ! -e "$D/installed" ] || rm -f "$INSTALL"
status reverted "$REASON"
rm -f "$BASE/active/$U.id"
systemctl stop "lattice-trial-timer-$T.timer" 2>/dev/null
# The watcher runs this script itself when the check fails.
[ "$REASON" = check_failed ] || systemctl stop "lattice-trial-watch-$T.service" 2>/dev/null
exit 0
`
}

func watchScript(t store.ServiceTrial) string {
	return `#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
` + trialVars(t) + checkFunction(t.Spec.LocalCheck) + fmt.Sprintf(`END=$(( $(date +%%s) + %d ))
while [ ! -e "$D/decided.lock" ] && [ "$(date +%%s)" -lt "$END" ]; do
  sleep 5
  if ! systemctl is-active --quiet "$U" || ! check; then
    exec /bin/sh "$D/revert.sh" check_failed
  fi
done
`, t.Spec.TrialSec)
}

// TrialScript starts a trial. The timer that ends it is armed before the service
// is touched, and the old version stops before systemd reads the new file: systemd
// would otherwise watch the old process with the rules of the new unit, and take
// its end for that of the trial.
func TrialScript(t store.ServiceTrial) string {
	r := t.Spec
	keys := strings.Join(directives(trialUnit(t)), "|")
	pre := ScriptHead("lattice-trial") + trialVars(t) + checkFunction(r.LocalCheck) + `need systemctl systemd-run flock timeout bash sha256sum df awk
[ -d /run/systemd/system ] || fail "systemd does not run this node"
mkdir -p "$BASE/active" "$BASE/status"
exec 9>"$BASE/lock"
flock -w 30 9 || fail "another trial is being started or promoted on this node"
[ ! -e "$BASE/active/$U.id" ] || fail "another trial of $U has not ended"
[ "$(prop Id)" = "$U" ] || fail "$U is another name of $(prop Id)"
free_kib() { df -Pk /run | awk 'NR==2 {print $4}'; }
room() { [ "$(free_kib)" -ge 24576 ] || fail "/run has less than 24 MiB free"; }
room
`
	if r.Mode == TrialModeUnit {
		pre += `for f in "/etc/systemd/system/$U" "$FILE"; do
  [ ! -e "$f" ] && [ ! -L "$f" ] || fail "$f exists, and a unit in /run cannot take its place; try a drop-in"
done
`
	} else {
		pre += `[ "$(prop LoadState)" = loaded ] || fail "$U does not exist on this node; try a whole unit"
[ ! -e "/etc/systemd/system/$U.d/90-lattice-trial.conf" ] || fail "/etc/systemd/system/$U.d/90-lattice-trial.conf would hide the trial"
[ ! -e "$FILE" ] || fail "$FILE exists"
`
	}
	// A drop-in whose name comes later wins over the one of the trial.
	pre += `for d in /etc /run /usr/local/lib /usr/lib; do
  for f in "$d/systemd/system/$U.d"/*.conf; do
    [ -e "$f" ] || continue
    case "${f##*/}" in 9[1-9]*) fail "$f would override the trial" ;; esac
    if expr "x${f##*/}" \> x90-lattice-trial.conf >/dev/null && grep -Eq '^[[:space:]]*(` + keys + `)[[:space:]]*=' "$f"; then
      fail "$f sets again what the trial sets"
    fi
  done
done
mkdir "$D" 2>/dev/null || fail "this trial was started before"
`
	undo := `if [ -e "$D/armed" ]; then
revert apply_failed || say "the revert did not run"
if [ -e "$FILE" ]; then
  rm -f "$FILE" "/run/systemd/system/` + trialRevertUnit(t.ID) + `"
  [ -z "$DROPIN_DIR" ] || rmdir "$DROPIN_DIR" 2>/dev/null || true
  systemctl daemon-reload
  systemctl reset-failed "$U" 2>/dev/null || true
  if [ "$(cat "$D/prior_active" 2>/dev/null)" = 1 ]; then systemctl restart "$U" || true; else systemctl stop "$U" 2>/dev/null || true; fi
  [ ! -e "$D/installed" ] || rm -f "$INSTALL"
fi
else
[ ! -e "$D/installed" ] || rm -f "$INSTALL"
rm -rf "$D"
fi`
	body := ""
	if r.ArtifactURL != "" {
		body += fmt.Sprintf(`[ ! -e "$INSTALL" ] && [ ! -L "$INSTALL" ] || fail "$INSTALL exists; install a new version under a path of its own"
MOST=$(( ($(free_kib) - 24576) * 1024 ))
URL=%s
# The checksum decides about the file, however the transfer ended.
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 120 -- "$URL" | head -c "$MOST" > "$D/artifact"
else
  need wget
  timeout 120 wget -q --https-only -T 20 -O - -- "$URL" | head -c "$MOST" > "$D/artifact"
fi
printf '%%s  %%s\n' %s "$D/artifact" | sha256sum -c - >/dev/null 2>&1 || fail "the artifact is not the one with this SHA256, or it does not fit into /run"
room
(umask 022; mkdir -p "${INSTALL%%/*}"; cp "$D/artifact" "$INSTALL.$T"; chmod 0755 "$INSTALL.$T")
touch "$D/installed"
mv -f "$INSTALL.$T" "$INSTALL"
rm -f "$D/artifact"
`, ShellQuote(r.ArtifactURL), ShellQuote(r.ArtifactSHA256))
	}
	revertUnit := "[Unit]\nDescription=Lattice: end the trial of " + r.Unit + "\n\n[Service]\nType=oneshot\nExecStart=/bin/sh /run/lattice-trials/" + t.ID + "/revert.sh unit_failed\n"
	body += WriteFile(`"$D/revert.sh"`, revertScript(t)) + WriteFile(`"$D/watch.sh"`, watchScript(t)) +
		WriteFile(`"/run/systemd/system/`+trialRevertUnit(t.ID)+`"`, revertUnit) + fmt.Sprintf(`PRIOR=0
if systemctl is-active --quiet "$U"; then PRIOR=1; fi
PRIOR_PID=$(prop MainPID)
echo "$PRIOR" > "$D/prior_active"
echo "$T" > "$BASE/active/$U.id"
touch "$D/armed"
status active ""
ARMED=$(date +%%s)
systemd-run --quiet --unit="lattice-trial-timer-$T" --on-active=%ds --timer-property=AccuracySec=1s /bin/sh "$D/revert.sh" deadline_expired
systemctl stop "$U" 2>/dev/null || true
[ -z "$DROPIN_DIR" ] || mkdir -p "$DROPIN_DIR"
`, r.TrialSec) + WriteFile(`"$FILE.new"`, trialUnit(t)) + `chmod 0644 "$FILE.new"
[ ! -e "$D/decided.lock" ] || fail "the trial of $U ended while $U was stopping"
mv -f "$FILE.new" "$FILE"
systemctl daemon-reload
printf '%s %s ' "$(prop FragmentPath)" "$(prop DropInPaths)" | grep -Fq "$FILE " || fail "systemd does not read $FILE"
[ "$(prop Restart)" = no ] || fail "another file makes systemd start $U again, so its end would go unnoticed"
[ ! -e "$D/decided.lock" ] || fail "the trial of $U ended"
systemctl start "$U" || fail "$U does not start: $(prop Result)"
N=0
while :; do
  sleep 1
  systemctl is-active --quiet "$U" || fail "$U did not keep running: $(prop Result)"
  if check; then break; fi
  N=$((N + 1))
  [ "$N" -lt 20 ] || fail "the check of $U does not pass"
  sleep 1
done
PID=$(prop MainPID)
[ "$(prop ActiveState)" = active ] && [ "${PID:-0}" != 0 ] && [ "$PID" != "$PRIOR_PID" ] || fail "the new version of $U does not run"
# With the old version back, everything above holds as well.
[ ! -e "$D/decided.lock" ] || fail "the trial of $U ended"
systemd-run --quiet --collect --unit="lattice-trial-watch-$T" /bin/sh "$D/watch.sh"
say "armed=$ARMED now=$(date +%s)"
`
	return pre + applyskel.WrapPOSIXExitGuard(undo, body)
}

// PromoteScript keeps the version of the trial. It never restarts the service.
func PromoteScript(t store.ServiceTrial) string {
	to := permanentFile(t)
	undo := `if [ -e "$D/writing" ]; then
if [ -e "$BACKUP" ]; then cp -p "$BACKUP" "$TO" || rm -f "$TO"; else rm -f "$TO"; fi
fi
rmdir "$D/decided.lock" 2>/dev/null || true
revert promote_failed || say "the revert did not run"`
	body := `systemctl is-active --quiet "$U" || fail "$U does not run"
check || fail "the check of $U does not pass"
[ -e "$FILE" ] || fail "$FILE is gone"
PID=$(prop MainPID)
(umask 077; mkdir -p "${BACKUP%/*}")
mkdir -p "${TO%/*}"
if [ -e "$TO" ]; then cp -p "$TO" "$BACKUP"; chmod 0600 "$BACKUP"; fi
` + WriteFile(`"$TO.new"`, permanentUnit(t.Spec)) + `chmod 0644 "$TO.new"
touch "$D/writing"
mv -f "$TO.new" "$TO"
rm -f "$FILE" "/run/systemd/system/` + trialRevertUnit(t.ID) + `"
[ -z "$DROPIN_DIR" ] || rmdir "$DROPIN_DIR" 2>/dev/null || true
systemctl daemon-reload
printf '%s %s ' "$(prop FragmentPath)" "$(prop DropInPaths)" | grep -Fq "$TO " || fail "systemd does not read $TO"
`
	if t.Spec.Enable {
		body += "systemctl enable \"$U\"\n"
	}
	body += `systemctl is-active --quiet "$U" && [ "$(prop MainPID)" = "$PID" ] || fail "$U did not keep running"
`
	// The directories of systemd are readable by everyone.
	script := ScriptHead("lattice-promote") + "umask 022\n" + trialVars(t) + checkFunction(t.Spec.LocalCheck) +
		"TO=" + ShellQuote(to) + "\nBACKUP=" + ShellQuote("/var/lib/lattice/backups/systemd/"+path.Base(to)+"."+t.ID) + `
exec 9>"$BASE/lock"
flock -w 30 9 || fail "another trial is being started or promoted on this node"
mine || fail "the trial is over"
mkdir "$D/decided.lock" 2>/dev/null || fail "the trial is over"
` + applyskel.WrapPOSIXExitGuard(undo, body) + `status promoted ""
rm -f "$BASE/active/$U.id"
systemctl stop "lattice-trial-timer-$T.timer" "lattice-trial-watch-$T.service" 2>/dev/null || true
say "$U stays, with $TO"
`
	return ScriptHead("lattice-promote") + trialVars(t) + `need systemd-run
[ -d "$D" ] && mine || fail "the trial is over"
` + WriteFile(`"$D/promote.sh"`, script) + `systemd-run --quiet --wait --pipe --collect --unit="lattice-trial-promote-$T" /bin/sh "$D/promote.sh"
`
}

// RevertScript ends a trial for an operator. A trial that ended by itself in the
// meantime is as good.
func RevertScript(t store.ServiceTrial) string {
	return ScriptHead("lattice-revert") + trialVars(t) + `over() { grep -Fq "\"trial_id\":\"$T\",\"state\":\"reverted\"" "$BASE/status/$U.json" 2>/dev/null; }
if ! over; then
  [ -r "$D/revert.sh" ] && mine || fail "the trial is not active on this node"
  revert operator_request || say "the revert did not run"
  N=0
  while ! over; do
    N=$((N + 1))
    [ "$N" -lt 45 ] || fail "the trial of $U was decided otherwise"
    sleep 1
  done
fi
say "$U is as it was before the trial"
`
}

// TrialArmed reads from the output of TrialScript when the trial began and when it
// ended its start, by the clock of the node.
func TrialArmed(stdout string) (began, ended int64, ok bool) {
	at := strings.LastIndex(stdout, "armed=")
	if at < 0 {
		return 0, 0, false
	}
	n, err := fmt.Sscanf(stdout[at:], "armed=%d now=%d", &began, &ended)
	return began, ended, err == nil && n == 2 && began > 0 && ended >= began
}
