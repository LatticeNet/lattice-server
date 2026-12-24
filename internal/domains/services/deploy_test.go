package services

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// trialScripts is every script of a trial.
func trialScripts(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, change := range map[string]func(*model.ServiceTrialProposalRequest){
		"drop-in": func(r *model.ServiceTrialProposalRequest) { r.MemoryMaxMB = 64 },
		"unit": func(r *model.ServiceTrialProposalRequest) {
			r.Mode, r.Enable, r.LocalCheck = TrialModeUnit, true, &model.ServiceLocalCheck{Kind: "http", Port: 80, Path: "/up?a=1&b=%20"}
			r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = "https://dl.example.org/app?v='1'", strings.Repeat("ab", 32), "/opt/app/app-1"
		},
	} {
		tr := boxTrial(t, "trial_"+strings.ReplaceAll(name, "-", ""), change)
		out[name+" trial"], out[name+" promote"], out[name+" revert"] = TrialScript(tr), PromoteScript(tr), RevertScript(tr)
		out[name+" revert.sh"], out[name+" watch.sh"] = revertScript(tr), watchScript(tr)
	}
	return out
}

func scriptsParse(t *testing.T, scripts map[string]string) {
	t.Helper()
	for name, script := range scripts {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
}

func TestTrialScriptsParse(t *testing.T) { scriptsParse(t, trialScripts(t)) }

func TestNormalizeTrialRefuses(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		field  string
		change func(*model.ServiceTrialProposalRequest)
	}{
		"no service":           {"unit", func(r *model.ServiceTrialProposalRequest) { r.Unit = "web.timer" }},
		"a path":               {"unit", func(r *model.ServiceTrialProposalRequest) { r.Unit = "../web.service" }},
		"an option":            {"unit", func(r *model.ServiceTrialProposalRequest) { r.Unit = "--now.service" }},
		"a template":           {"unit", func(r *model.ServiceTrialProposalRequest) { r.Unit = "web@.service" }},
		"no mode":              {"mode", func(r *model.ServiceTrialProposalRequest) { r.Mode = "" }},
		"nothing to run":       {"unit_content", func(r *model.ServiceTrialProposalRequest) { r.Mode, r.ExecStart = "unit", "" }},
		"nothing to change":    {"unit_content", func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "" }},
		"no section":           {"unit_content", func(r *model.ServiceTrialProposalRequest) { r.UnitContent = "ExecStart=/bin/true" }},
		"half a line":          {"unit_content", func(r *model.ServiceTrialProposalRequest) { r.UnitContent = "[Service]\nExecStart=/bin/true \\" }},
		"a second line":        {"exec_start", func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "/bin/true\nUser=root" }},
		"a relative directory": {"working_directory", func(r *model.ServiceTrialProposalRequest) { r.WorkingDirectory = "srv" }},
		"a user with a line":   {"user", func(r *model.ServiceTrialProposalRequest) { r.User = "a\nb" }},
		"a variable with =":    {"environment", func(r *model.ServiceTrialProposalRequest) { r.Environment = map[string]string{"A=B": "c"} }},
		"a value of two lines": {"environment", func(r *model.ServiceTrialProposalRequest) { r.Environment = map[string]string{"A": "b\nc"} }},
		"negative memory":      {"memory_max_mb", func(r *model.ServiceTrialProposalRequest) { r.MemoryMaxMB = -1 }},
		"too short":            {"trial_sec", func(r *model.ServiceTrialProposalRequest) { r.TrialSec = 29 }},
		"too long":             {"trial_sec", func(r *model.ServiceTrialProposalRequest) { r.TrialSec = 601 }},
		"http": {"artifact_url", func(r *model.ServiceTrialProposalRequest) {
			r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = "http://x.org/a", sum, "/opt/a"
		}},
		"a user in the URL": {"artifact_url", func(r *model.ServiceTrialProposalRequest) {
			r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = "https://u:p@x.org/a", sum, "/opt/a"
		}},
		"no checksum": {"artifact_sha256", func(r *model.ServiceTrialProposalRequest) { r.ArtifactURL, r.InstallPath = "https://x.org/a", "/opt/a" }},
		"a system path": {"install_path", func(r *model.ServiceTrialProposalRequest) {
			r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = "https://x.org/a", sum, "/usr/bin/sudo"
		}},
		"a way out": {"install_path", func(r *model.ServiceTrialProposalRequest) {
			r.ArtifactURL, r.ArtifactSHA256, r.InstallPath = "https://x.org/a", sum, "/opt/../etc/x"
		}},
		"a path without a URL": {"artifact_url", func(r *model.ServiceTrialProposalRequest) { r.InstallPath = "/opt/a" }},
		"no port":              {"local_check.port", func(r *model.ServiceTrialProposalRequest) { r.LocalCheck = &model.ServiceLocalCheck{Kind: "tcp"} }},
		"a check of a kind": {"local_check.kind", func(r *model.ServiceTrialProposalRequest) {
			r.LocalCheck = &model.ServiceLocalCheck{Kind: "udp", Port: 1}
		}},
		"a check of a host": {"local_check.path", func(r *model.ServiceTrialProposalRequest) {
			r.LocalCheck = &model.ServiceLocalCheck{Kind: "http", Port: 1, Path: "http://x.org/"}
		}},
		"a status that is none": {"local_check.expect_status", func(r *model.ServiceTrialProposalRequest) {
			r.LocalCheck = &model.ServiceLocalCheck{Kind: "http", Port: 1, ExpectStatus: 99}
		}},
	} {
		r := model.ServiceTrialProposalRequest{NodeID: "n", Unit: "web.service", Mode: TrialModeDropin, ExecStart: "/bin/true"}
		tc.change(&r)
		var field *FieldProblem
		if _, err := NormalizeTrial(r); !errors.As(err, &field) || field.Field != tc.field {
			t.Errorf("%s: %v, want a problem with %s", name, err, tc.field)
		}
	}
	for _, unit := range []string{"lattice-agent.service", "ssh.service", "sshd.service", "lattice-trial-revert-x.service"} {
		if err := CheckTrialUnit(unit); !errors.Is(err, ErrTrialUnit) {
			t.Errorf("%s: %v", unit, err)
		}
	}
}

func TestATrialUnitEndsWithItsOwnRules(t *testing.T) {
	tr := boxTrial(t, "trial_1", func(r *model.ServiceTrialProposalRequest) {
		r.Mode, r.ExecStart, r.UnitContent = TrialModeUnit, "", "[Service]\nExecStart=/bin/a\nRestart=always\nOnFailure=x"
		r.Environment, r.CPUQuotaPct = map[string]string{"B": `50% "of" \`, "A": "1"}, 150
	})
	const want = "[Service]\nExecStart=/bin/a\nRestart=always\nOnFailure=x\n\n[Service]\nEnvironment=\"A=1\"\nEnvironment=\"B=50%% \\\"of\\\" \\\\\"\nCPUQuota=150%\n"
	if got := permanentUnit(tr.Spec); got != want {
		t.Errorf("permanent:\n%s", got)
	}
	if got := trialUnit(tr); got != want+"\n[Unit]\nOnFailure=lattice-trial-revert-trial_1.service\n\n[Service]\nRestart=no\n" {
		t.Errorf("trial:\n%s", got)
	}
	if plan := TrialPlan(tr); plan != TrialPlan(tr) || !strings.Contains(plan, "+++ /run/systemd/system/web.service\n") || !strings.Contains(plan, "+Restart=no\n") {
		t.Errorf("plan:\n%s", plan)
	}
}

func TestViewTrialWeighsTheNodeAndTheClock(t *testing.T) {
	began := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	active := store.ServiceTrial{ID: "trial_1", Status: store.TrialActive, StartedAt: began, ExpiresAt: began.Add(3 * time.Minute)}
	pending := store.ServiceTrial{ID: "trial_1", Status: store.TrialPendingApproval}
	for name, tc := range map[string]struct {
		trial          store.ServiceTrial
		seen           TrialReport
		closed         bool
		after          time.Duration
		status, reason string
	}{
		"active":                         {active, TrialReport{}, false, time.Minute, store.TrialActive, ""},
		"the node reverted it":           {active, TrialReport{"trial_1", "reverted", "check_failed"}, false, time.Minute, store.TrialReverted, "check_failed"},
		"another trial was reverted":     {active, TrialReport{"trial_0", "reverted", "check_failed"}, false, time.Minute, store.TrialActive, ""},
		"the time is up in silence":      {active, TrialReport{"trial_1", "active", ""}, false, time.Hour, store.TrialReverted, ReasonDeadline},
		"promoted, and the result is on": {active, TrialReport{"trial_1", "promoted", ""}, false, time.Hour, store.TrialPromoted, ""},
		"waiting":                        {pending, TrialReport{}, false, time.Hour, store.TrialPendingApproval, ""},
		"rejected":                       {pending, TrialReport{}, true, time.Hour, store.TrialFailed, ReasonRejected},
		"started, no result yet":         {pending, TrialReport{"trial_1", "active", ""}, true, time.Minute, store.TrialActive, ""},
	} {
		if v := ViewTrial(tc.trial, tc.seen, tc.closed, began.Add(tc.after)); v.Status != tc.status || v.RevertReason != tc.reason {
			t.Errorf("%s: %s %q", name, v.Status, v.RevertReason)
		}
	}
}
