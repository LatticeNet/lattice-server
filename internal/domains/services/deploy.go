package services

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// A trial deploy runs a new version of a systemd unit from /run for a while. The
// node itself ends it: when the service stops, when its check fails, and when
// nobody promoted it in time, whether or not it can reach the control plane.
// deploy_script.go has what runs on the node.

const (
	TrialModeUnit   = "unit"
	TrialModeDropin = "dropin"

	defaultTrialSec = 180
	minTrialSec     = 30
	maxTrialSec     = 600

	// trialGrace is how long after its end a trial may still be about to report.
	trialGrace = 15 * time.Second

	maxUnitContent = 64 << 10
	maxUnitLine    = 4096
	maxUnitEnv     = 64
	maxReason      = 500

	// ReasonRejected: nobody approved the trial, or its order never reached the node.
	ReasonRejected = "not_approved"
	// ReasonApplyFailed: the trial could not be started.
	ReasonApplyFailed = "apply_failed"
	// ReasonDeadline is what the node reports as well when the time is up.
	ReasonDeadline = "deadline_expired"
	// ReasonOperator: an operator ended the trial.
	ReasonOperator = "operator_request"
)

var (
	trialUnitRE   = regexp.MustCompile(`^[a-zA-Z0-9_@][a-zA-Z0-9_.@-]*\.service$`)
	envNameRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	unitUserRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	checkPathRE   = regexp.MustCompile(`^/[A-Za-z0-9._~/%?&=+,:@-]{0,255}$`)
	installPathRE = regexp.MustCompile(`^/(opt|srv|usr/local|var/lib)/[A-Za-z0-9._/@+-]{1,200}$`)
	sha256RE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	directiveRE   = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z]+)[ \t]*=`)
)

// protectedUnits would cut the operator or the control plane off from the node.
var protectedUnits = []string{"lattice-agent.service", "ssh.service", "sshd.service"}

// FieldProblem is a field of a request that cannot be used.
type FieldProblem struct{ Field, Problem string }

func (e *FieldProblem) Error() string { return e.Field + " " + e.Problem }

func problem(field, format string, args ...any) error {
	return &FieldProblem{field, fmt.Sprintf(format, args...)}
}

// Trial is what the answers about a service say about its last trial.
type Trial struct {
	TrialID      string                   `json:"trial_id"`
	ApprovalID   string                   `json:"approval_id"`
	Status       string                   `json:"status"`
	Mode         string                   `json:"mode"`
	TrialSec     int                      `json:"trial_sec"`
	StartedAt    *time.Time               `json:"started_at,omitempty"`
	ExpiresAt    *time.Time               `json:"expires_at,omitempty"`
	LocalCheck   *model.ServiceLocalCheck `json:"local_check,omitempty"`
	RevertReason string                   `json:"revert_reason,omitempty"`
}

// TrialReport is what the node says about the last trial of a unit.
type TrialReport struct{ ID, State, Reason string }

// ViewTrial weighs what the server recorded about a trial against what the node
// reports and against the time. closed says that nothing will come of the
// approval of a trial that is still pending.
func ViewTrial(t store.ServiceTrial, seen TrialReport, closed bool, now time.Time) Trial {
	v := Trial{TrialID: t.ID, ApprovalID: t.ApprovalID, Status: t.Status, Mode: t.Spec.Mode, TrialSec: t.Spec.TrialSec,
		LocalCheck: t.Spec.LocalCheck, RevertReason: t.RevertReason}
	if !t.StartedAt.IsZero() {
		v.StartedAt, v.ExpiresAt = &t.StartedAt, &t.ExpiresAt
	}
	if t.Status != store.TrialPendingApproval && t.Status != store.TrialActive {
		return v
	}
	switch {
	case seen.ID == t.ID && seen.State == store.TrialReverted:
		v.Status, v.RevertReason = store.TrialReverted, seen.Reason
	case seen.ID == t.ID && seen.State == store.TrialPromoted:
		v.Status = store.TrialPromoted
	case t.Status == store.TrialActive && now.After(t.ExpiresAt.Add(trialGrace)):
		v.Status, v.RevertReason = store.TrialReverted, ReasonDeadline
	case t.Status == store.TrialPendingApproval && seen.ID == t.ID && seen.State == store.TrialActive:
		v.Status = store.TrialActive // the result of the order is still on its way
	case t.Status == store.TrialPendingApproval && closed:
		v.Status, v.RevertReason = store.TrialFailed, ReasonRejected
	}
	return v
}

// Running reports a trial that waits for its approval or runs.
func (t Trial) Running() bool {
	return t.Status == store.TrialPendingApproval || t.Status == store.TrialActive
}

// TrialSeen reads what the node reports about the trial of one service.
func TrialSeen(ctx context.Context, host Host, serviceID string) (TrialReport, error) {
	r, err := readNodeOf(ctx, host, serviceID)
	if err != nil {
		return TrialReport{}, err
	}
	if s := r.row(serviceID); s != nil {
		return s.TrialReport, nil
	}
	return TrialReport{}, nil
}

// ErrTrialUnit answers a proposal for a unit that no trial may touch.
var ErrTrialUnit = errors.New("this unit cannot be tried: the node would be out of reach without it")

// CheckTrialUnit refuses names that are no plain service and the protected ones.
func CheckTrialUnit(unit string) error {
	switch {
	case !trialUnitRE.MatchString(unit) || len(unit) > 128:
		return problem("unit", "must be the name of a systemd service, such as web.service")
	case strings.HasSuffix(unit, "@.service"):
		return problem("unit", "is a template; name an instance of it")
	case slices.Contains(protectedUnits, unit), strings.HasPrefix(unit, "lattice-trial-"):
		return ErrTrialUnit
	}
	return nil
}

// NormalizeTrial checks a proposal and fills in every default, so that what is
// shown and signed is all there is.
func NormalizeTrial(r model.ServiceTrialProposalRequest) (model.ServiceTrialProposalRequest, error) {
	r.Unit, r.Mode, r.User, r.Reason = strings.TrimSpace(r.Unit), strings.TrimSpace(r.Mode), strings.TrimSpace(r.User), strings.TrimSpace(r.Reason)
	r.ExecStart, r.WorkingDirectory = strings.TrimSpace(r.ExecStart), strings.TrimSpace(r.WorkingDirectory)
	r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = strings.TrimSpace(r.ArtifactURL), strings.ToLower(strings.TrimSpace(r.ArtifactSHA256)), strings.TrimSpace(r.InstallPath)
	r.UnitContent = strings.TrimSpace(strings.ReplaceAll(r.UnitContent, "\r\n", "\n"))
	if err := CheckTrialUnit(r.Unit); err != nil {
		return r, err
	}
	if r.Mode != TrialModeUnit && r.Mode != TrialModeDropin {
		return r, problem("mode", "must be unit or dropin")
	}
	switch {
	case len(r.UnitContent) > maxUnitContent:
		return r, problem("unit_content", "must be at most %d KiB", maxUnitContent>>10)
	case !utf8.ValidString(r.UnitContent) || strings.ContainsFunc(r.UnitContent, func(c rune) bool {
		return (c != '\n' && c != '\t') && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c))
	}):
		return r, problem("unit_content", "must be plain text")
	case strings.HasSuffix(r.UnitContent, `\`):
		return r, problem("unit_content", "must not end in the middle of a line")
	case r.UnitContent != "" && !strings.HasPrefix(firstDirective(r.UnitContent), "["):
		return r, problem("unit_content", "must begin with a section such as [Service]")
	case mentionsProtectedUnit(r.UnitContent):
		return r, ErrTrialUnit
	}
	for field, value := range map[string]string{"exec_start": r.ExecStart, "working_directory": r.WorkingDirectory} {
		if len(value) > maxUnitLine || hasControl(value) || strings.HasSuffix(value, `\`) {
			return r, problem(field, "must be one line of plain text")
		}
	}
	if r.WorkingDirectory != "" && !strings.HasPrefix(r.WorkingDirectory, "/") {
		return r, problem("working_directory", "must be an absolute path")
	}
	if r.User != "" && !unitUserRE.MatchString(r.User) {
		return r, problem("user", "must be the name or number of a user")
	}
	if len(r.Environment) > maxUnitEnv {
		return r, problem("environment", "must have at most %d variables", maxUnitEnv)
	}
	for name, value := range r.Environment {
		if !envNameRE.MatchString(name) || len(name) > 128 || len(value) > maxUnitLine || hasControl(value) {
			return r, problem("environment", "has a variable that is not one line of plain text")
		}
	}
	for _, limit := range []struct {
		field      string
		value, max int
	}{{"memory_max_mb", r.MemoryMaxMB, 16 << 20}, {"cpu_quota_pct", r.CPUQuotaPct, 100_000}, {"cpu_weight", r.CPUWeight, 10_000}, {"io_max_mbps", r.IOMaxMbps, 100_000}} {
		if limit.value < 0 || limit.value > limit.max {
			return r, problem(limit.field, "must be between 1 and %d", limit.max)
		}
	}
	if r.Mode == TrialModeUnit && r.ExecStart == "" && !hasDirective(r.UnitContent, "ExecStart") {
		return r, problem("unit_content", "or exec_start must say what the unit runs")
	}
	if r.Mode == TrialModeDropin && r.UnitContent == "" && serviceLines(r) == "" {
		return r, problem("unit_content", "is empty and no other setting is given, so the trial would change nothing")
	}
	if r.TrialSec == 0 {
		r.TrialSec = defaultTrialSec
	}
	if r.TrialSec < minTrialSec || r.TrialSec > maxTrialSec {
		return r, problem("trial_sec", "must be between %d and %d", minTrialSec, maxTrialSec)
	}
	if err := CheckReason(&r.Reason); err != nil {
		return r, err
	}
	if err := checkArtifact(r); err != nil {
		return r, err
	}
	var err error
	r.LocalCheck, err = normalizeCheck(r.LocalCheck)
	return r, err
}

func firstDirective(content string) string {
	for line := range strings.Lines(content) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && line[0] != ';' {
			return line
		}
	}
	return ""
}

func hasControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(c rune) bool {
		return unicode.IsControl(c) || unicode.Is(unicode.Cf, c)
	})
}

func mentionsProtectedUnit(content string) bool {
	for _, p := range protectedUnits {
		if strings.Contains(content, p) {
			return true
		}
	}
	return false
}

func hasDirective(content, name string) bool { return slices.Contains(directives(content), name) }

// directives lists the settings that a unit file makes.
func directives(content string) []string {
	var out []string
	for _, m := range directiveRE.FindAllStringSubmatch(content, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func checkArtifact(r model.ServiceTrialProposalRequest) error {
	if r.ArtifactURL == "" {
		if r.ArtifactSHA256 != "" || r.InstallPath != "" {
			return problem("artifact_url", "is missing")
		}
		return nil
	}
	u, err := url.Parse(r.ArtifactURL)
	switch {
	case err != nil, u.Scheme != "https", u.Hostname() == "", hasControl(r.ArtifactURL), strings.Contains(r.ArtifactURL, " "), len(r.ArtifactURL) > 2048:
		return problem("artifact_url", "must be an https URL")
	case u.User != nil:
		return problem("artifact_url", "must not carry credentials: the plan shows it")
	case !sha256RE.MatchString(r.ArtifactSHA256):
		return problem("artifact_sha256", "must be the SHA256 of the artifact, 64 hexadecimal digits")
	case !installPathRE.MatchString(r.InstallPath), path.Clean(r.InstallPath) != r.InstallPath, strings.Contains(r.InstallPath, "/systemd/"):
		return problem("install_path", "must be a file below /usr/local, /opt, /srv or /var/lib")
	}
	return nil
}

func normalizeCheck(c *model.ServiceLocalCheck) (*model.ServiceLocalCheck, error) {
	if c == nil {
		return nil, nil
	}
	out := *c
	if out.Port < 1 || out.Port > 65535 {
		return nil, problem("local_check.port", "must be between 1 and 65535")
	}
	switch out.Kind {
	case "tcp":
		if out.Path != "" || out.ExpectStatus != 0 {
			return nil, problem("local_check.kind", "tcp takes no path and no status")
		}
	case "http":
		out.Path = cmp.Or(out.Path, "/")
		if !checkPathRE.MatchString(out.Path) {
			return nil, problem("local_check.path", "must be the path of a URL on this machine")
		}
		if out.ExpectStatus != 0 && (out.ExpectStatus < 100 || out.ExpectStatus > 599) {
			return nil, problem("local_check.expect_status", "must be a status of HTTP")
		}
	default:
		return nil, problem("local_check.kind", "must be http or tcp")
	}
	return &out, nil
}

// serviceLines are the settings that have a field of their own in the request.
func serviceLines(r model.ServiceTrialProposalRequest) string {
	var b strings.Builder
	if r.ExecStart != "" {
		// Without the empty one systemd adds a second command, or refuses the unit.
		fmt.Fprintf(&b, "ExecStart=\nExecStart=%s\n", r.ExecStart)
	}
	if r.WorkingDirectory != "" {
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", r.WorkingDirectory)
	}
	if r.User != "" {
		fmt.Fprintf(&b, "User=%s\n", r.User)
	}
	for _, name := range slices.Sorted(maps.Keys(r.Environment)) {
		fmt.Fprintf(&b, "Environment=\"%s=%s\"\n", name, strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(r.Environment[name]))
	}
	for _, limit := range []struct {
		value  int
		format string
	}{{r.MemoryMaxMB, "MemoryMax=%dM\n"}, {r.CPUQuotaPct, "CPUQuota=%d%%\n"}, {r.CPUWeight, "CPUWeight=%d\n"},
		{r.IOMaxMbps, "IOReadBandwidthMax=/ %dM\n"}, {r.IOMaxMbps, "IOWriteBandwidthMax=/ %dM\n"}} {
		if limit.value > 0 {
			fmt.Fprintf(&b, limit.format, limit.value)
		}
	}
	return b.String()
}

// permanentUnit is the file that a promotion writes. A new unit starts again after
// a failure unless it says otherwise; a drop-in leaves that to its unit.
func permanentUnit(r model.ServiceTrialProposalRequest) string {
	var b strings.Builder
	switch {
	case r.UnitContent != "":
		b.WriteString(r.UnitContent + "\n")
	case r.Mode == TrialModeUnit:
		fmt.Fprintf(&b, "[Unit]\nDescription=%s\nAfter=network-online.target\nWants=network-online.target\n\n[Install]\nWantedBy=multi-user.target\n", strings.TrimSuffix(r.Unit, ".service"))
	}
	lines := serviceLines(r)
	if r.Mode == TrialModeUnit && !hasDirective(r.UnitContent, "Restart") {
		lines += "Restart=on-failure\n"
	}
	if lines != "" {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("[Service]\n" + lines)
	}
	return b.String()
}

// trialUnit is the file in /run. The last assignment wins, so what makes it a
// trial stands at the end.
func trialUnit(t store.ServiceTrial) string {
	return permanentUnit(t.Spec) + fmt.Sprintf("\n[Unit]\nOnFailure=%s\n\n[Service]\nRestart=no\n", trialRevertUnit(t.ID))
}

func trialRevertUnit(trialID string) string { return "lattice-trial-revert-" + trialID + ".service" }

func trialFile(t store.ServiceTrial) string {
	if t.Spec.Mode == TrialModeDropin {
		return "/run/systemd/system/" + t.Spec.Unit + ".d/90-lattice-trial.conf"
	}
	return "/run/systemd/system/" + t.Spec.Unit
}

// permanentFile is where a promotion writes. The drop-ins of several promotions
// add up in their order, and all of them come before the one of a trial.
func permanentFile(t store.ServiceTrial) string {
	if t.Spec.Mode == TrialModeDropin {
		return "/etc/systemd/system/" + t.Spec.Unit + ".d/90-lattice-" + t.CreatedAt.UTC().Format("20060102T150405Z") + ".conf"
	}
	return "/etc/systemd/system/" + t.Spec.Unit
}

func describeCheck(c *model.ServiceLocalCheck) string {
	switch {
	case c == nil:
		return "none; the service only has to keep running"
	case c.Kind == "tcp":
		return fmt.Sprintf("tcp 127.0.0.1:%d accepts a connection", c.Port)
	case c.ExpectStatus != 0:
		return fmt.Sprintf("http://127.0.0.1:%d%s answers %d", c.Port, c.Path, c.ExpectStatus)
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s answers 200 to 399", c.Port, c.Path)
}

// addedFile shows a file as a diff against none.
func addedFile(name, content string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "--- /dev/null\n+++ %s\n", name)
	for line := range strings.Lines(content) {
		b.WriteString("+" + strings.TrimSuffix(line, "\n") + "\n")
	}
	return b.String()
}

type planLine struct{ key, value string }

func planHeader(title string, lines ...planLine) string {
	var b strings.Builder
	b.WriteString("# " + title + "\n")
	for _, l := range lines {
		if l.value != "" {
			fmt.Fprintf(&b, "%s: %s\n", l.key, l.value)
		}
	}
	return b.String()
}

// TrialPlan is what an operator approves. It is made of the trial alone, so it
// can be made again and compared before anything runs, and it names the script.
func TrialPlan(t store.ServiceTrial) string {
	r := t.Spec
	limit := strconv.Itoa(r.TrialSec)
	enable := ""
	if r.Enable {
		enable = "true"
	}
	return planHeader("Lattice service trial",
		planLine{"action", "service.trial"}, planLine{"trial_id", t.ID}, planLine{"node_id", t.NodeID}, planLine{"unit", r.Unit}, planLine{"mode", r.Mode},
		planLine{"trial_sec", limit}, planLine{"local_check", describeCheck(r.LocalCheck)},
		planLine{"artifact_url", r.ArtifactURL}, planLine{"artifact_sha256", r.ArtifactSHA256}, planLine{"install_path", r.InstallPath},
		planLine{"enable_on_promotion", enable}, planLine{"script_sha256", scriptSum(TrialScript(t))}) +
		"\nThe service stops and starts again with this file, which is gone after a reboot.\n" +
		"The node goes back to what ran before, also without the control plane, when the service stops, when the\n" +
		"check fails, or when nobody promoted the trial within " + limit + " seconds. Data that the service changed stays changed.\n\n" +
		addedFile(trialFile(t), trialUnit(t))
}

// PromotePlan is what an operator approves to keep a trial.
func PromotePlan(t store.ServiceTrial) string {
	name, note, enable := "", "", ""
	if t.Promote != nil {
		name, note = t.Promote.Name, strings.ReplaceAll(t.Promote.Note, "\n", " ")
	}
	if t.Spec.Enable {
		enable = "true"
	}
	return planHeader("Lattice service promotion",
		planLine{"action", "service.promote"}, planLine{"trial_id", t.ID}, planLine{"node_id", t.NodeID}, planLine{"unit", t.Spec.Unit}, planLine{"mode", t.Spec.Mode},
		planLine{"local_check", describeCheck(t.Spec.LocalCheck)}, planLine{"enable", enable}, planLine{"declared_name", name}, planLine{"note", note},
		planLine{"script_sha256", scriptSum(PromoteScript(t))}) +
		"\nThe service keeps running. The file in /run is replaced by this one, and the service is declared as it runs then.\n" +
		"If the service does not run or its check fails, the node goes back to what ran before the trial.\n\n" +
		addedFile(permanentFile(t), permanentUnit(t.Spec))
}

// RevertPlan is what an operator approves to end a trial early.
func RevertPlan(t store.ServiceTrial) string {
	return planHeader("Lattice service revert",
		planLine{"action", "service.revert"}, planLine{"trial_id", t.ID}, planLine{"node_id", t.NodeID}, planLine{"unit", t.Spec.Unit},
		planLine{"script_sha256", scriptSum(RevertScript(t))}) +
		"\nThe trial ends now: " + trialFile(t) + " is removed, and the service starts again as it was before,\n" +
		"or stops if it did not run then.\n"
}

// Vouch reads a service and returns what declares it in the ledger as it runs now.
// It serves plans that an operator approved, so there is no hash of what was shown:
// the plan named the change. What the agent has not reported yet shows as a
// difference until the service is signed again. foresee corrects the snapshot
// where the plan knows better than the last report.
func Vouch(ctx context.Context, host Host, serviceID string, foresee func(*store.ServiceSnapshot)) (func(l *store.ServiceLedger, name, note, by string, now time.Time) store.ServiceDeclaration, error) {
	r, err := readNodeOf(ctx, host, serviceID)
	if err != nil {
		return nil, err
	}
	nodeID, key, _ := SplitID(serviceID)
	supervisor, local, _ := strings.Cut(key, "/")
	s := r.row(serviceID)
	if s == nil {
		s = &Service{ID: serviceID, NodeID: nodeID, Supervisor: supervisor, LocalName: local}
	}
	return func(l *store.ServiceLedger, name, note, by string, now time.Time) store.ServiceDeclaration {
		snapshot := s.propose(*l).ServiceSnapshot
		if s.Up() {
			snapshot.Listen = portsOf(s.Ports).list()
		}
		if foresee != nil {
			foresee(&snapshot)
		}
		var named, noted *string
		if name != "" {
			named = &name
		}
		if note != "" {
			noted = &note
		}
		d := sign(l, s, snapshot, named, noted, by, now)
		r.decide(l, LedgerKey(serviceID))
		return d
	}, nil
}

// PromotedSnapshot corrects a report from during the trial: the unit was in /run
// then and is in /etc now.
func PromotedSnapshot(t store.ServiceTrial) func(*store.ServiceSnapshot) {
	return func(s *store.ServiceSnapshot) {
		if t.Spec.Mode == TrialModeUnit {
			s.Origin, s.Enabled = originLocal, "static"
			if strings.Contains(permanentUnit(t.Spec), "[Install]") {
				s.Enabled = "disabled"
			}
		}
		if t.Spec.Enable {
			s.Enabled = unitEnabled
		}
	}
}

// CheckReason trims the reason of a proposal and refuses one that is no line.
func CheckReason(reason *string) error {
	*reason = strings.TrimSpace(*reason)
	if utf8.RuneCountInString(*reason) > maxReason || hasControl(*reason) {
		return problem("reason", "must be one line of at most %d characters", maxReason)
	}
	return nil
}
