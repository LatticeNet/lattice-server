package services

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// systemdBox is a container with systemd as its first process.
type systemdBox struct {
	t    *testing.T
	name string
}

// newSystemdBox needs LATTICE_SYSTEMD_IMAGE, an image that boots systemd and has
// bash. Nothing in the box is Lattice: what ends a trial there ends it without an
// agent and without a control plane.
func newSystemdBox(t *testing.T) *systemdBox {
	t.Helper()
	image := os.Getenv("LATTICE_SYSTEMD_IMAGE")
	if image == "" {
		t.Skip("LATTICE_SYSTEMD_IMAGE names no image with systemd")
	}
	b := &systemdBox{t, fmt.Sprintf("lattice-trial-%d", time.Now().UnixNano())}
	out, err := exec.Command("docker", "run", "-d", "--rm", "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/tmp", "--name", b.name, image, "/sbin/init").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", b.name).Run() })
	b.until(30*time.Second, "systemd is up", func() bool {
		out, _ := b.sh(`systemctl is-system-running`)
		return strings.Contains(out, "running") || strings.Contains(out, "degraded")
	})
	b.must(`cat > /etc/systemd/system/web.service <<'X'
[Service]
ExecStart=/bin/sleep 1111
Restart=always
X
systemctl daemon-reload; systemctl start web.service`)
	return b
}

func (b *systemdBox) sh(script string) (string, error) {
	cmd := exec.Command("docker", "exec", "-i", b.name, "sh")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (b *systemdBox) must(script string) string {
	b.t.Helper()
	out, err := b.sh(script)
	if err != nil {
		b.t.Fatalf("%v: %s\n%s", err, out, tailOf(b.logs()))
	}
	return strings.TrimSpace(out)
}

func (b *systemdBox) logs() string {
	out, _ := b.sh(`journalctl --no-pager -n 40 2>&1; find /run/lattice-trials -type f | head -30`)
	return out
}

func tailOf(s string) string { return s[max(0, len(s)-6000):] }

func (b *systemdBox) until(within time.Duration, what string, ok func() bool) time.Duration {
	b.t.Helper()
	begin := time.Now()
	for time.Since(begin) < within {
		if ok() {
			return time.Since(begin)
		}
		time.Sleep(200 * time.Millisecond)
	}
	b.t.Fatalf("not within %s: %s\n%s", within, what, tailOf(b.logs()))
	return 0
}

// runs is the command line of the main process of the unit.
func (b *systemdBox) runs(unit string) string {
	out, _ := b.sh(`P=$(systemctl show -p MainPID --value ` + unit + `); [ "$P" != 0 ] && tr '\0' ' ' < /proc/$P/cmdline`)
	return strings.TrimSpace(out)
}

func (b *systemdBox) pid(unit string) string {
	return b.must(`systemctl show -p MainPID --value ` + unit)
}

func (b *systemdBox) state(unit string) string {
	out, _ := b.sh(`cat /run/lattice-trials/status/` + unit + `.json`)
	return out
}

func (b *systemdBox) backWithin(within time.Duration, reason string) {
	b.t.Helper()
	took := b.until(within, "the old version is back because of "+reason, func() bool {
		return strings.Contains(b.state("web.service"), `"state":"reverted","reason":"`+reason+`"`) && b.runs("web.service") == "/bin/sleep 1111"
	})
	b.t.Logf("%s: back after %s", reason, took.Round(100*time.Millisecond))
	if left := b.must(`ls -d /run/systemd/system/web.service* /run/systemd/system/lattice-trial-revert-* /run/lattice-trials/active/web.service.id 2>/dev/null || true`); left != "" {
		b.t.Errorf("%s leaves %s", reason, left)
	}
}

func boxTrial(t *testing.T, id string, change func(*model.ServiceTrialProposalRequest)) store.ServiceTrial {
	t.Helper()
	r := model.ServiceTrialProposalRequest{NodeID: "n", Unit: "web.service", Mode: TrialModeDropin, ExecStart: "/bin/sleep 2222", TrialSec: 60}
	change(&r)
	spec, err := NormalizeTrial(r)
	if err != nil {
		t.Fatal(err)
	}
	return store.ServiceTrial{ID: id, NodeID: "n", Service: "systemd/" + spec.Unit, Spec: spec, CreatedAt: time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)}
}

func TestSystemdTrialEndsWithoutTheControlPlane(t *testing.T) {
	b := newSystemdBox(t)
	apply := func(tr store.ServiceTrial, running string) {
		t.Helper()
		out := b.must(TrialScript(tr))
		if _, _, ok := TrialArmed(out); !ok {
			t.Errorf("the script says %q", out)
		}
		if got := b.runs(tr.Spec.Unit); got != running {
			t.Fatalf("after the start %q runs, not %q", got, running)
		}
		if got := b.state(tr.Spec.Unit); !strings.Contains(got, `"trial_id":"`+tr.ID+`","state":"active"`) {
			t.Fatalf("status = %s", got)
		}
	}

	t.Run("the service fails", func(t *testing.T) {
		apply(boxTrial(t, "trial_fail", func(*model.ServiceTrialProposalRequest) {}), "/bin/sleep 2222")
		b.must(`kill -9 $(systemctl show -p MainPID --value web.service)`)
		b.backWithin(5*time.Second, "unit_failed")
	})
	t.Run("the service ends without a failure", func(t *testing.T) {
		apply(boxTrial(t, "trial_exit0", func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "/bin/sleep 6" }), "/bin/sleep 6")
		b.backWithin(16*time.Second, "check_failed")
	})
	t.Run("the check fails later", func(t *testing.T) {
		b.must(`cat > /usr/local/bin/serve <<'X'
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1) or die;
while (my $c = $s->accept) {
  my $l = <$c>;
  while (my $h = <$c>) { last if $h eq "\r\n" }
  print $c "HTTP/1.1 ", ($l =~ m{^GET /up\?x=1 } && !-e "/tmp/broken" ? "204 No Content" : "500 Broken"), "\r\n\r\n";
  close $c;
}
X`)
		apply(boxTrial(t, "trial_check", func(r *model.ServiceTrialProposalRequest) {
			r.ExecStart, r.LocalCheck = "/usr/bin/perl /usr/local/bin/serve", &model.ServiceLocalCheck{Kind: "http", Port: 8099, Path: "/up?x=1", ExpectStatus: 204}
		}), "/usr/bin/perl /usr/local/bin/serve")
		time.Sleep(7 * time.Second)
		if got := b.runs("web.service"); got != "/usr/bin/perl /usr/local/bin/serve" {
			t.Fatalf("a passing check ended the trial: %q", got)
		}
		b.must(`touch /tmp/broken`)
		b.backWithin(8*time.Second, "check_failed")
	})
	t.Run("nobody promotes it, and a newer trial is left alone", func(t *testing.T) {
		if b.runs("web.service") != "/bin/sleep 1111" {
			t.Fatal("an earlier trial is still there")
		}
		old := boxTrial(t, "trial_old", func(r *model.ServiceTrialProposalRequest) { r.TrialSec = 30 })
		apply(old, "/bin/sleep 2222")
		b.must(RevertScript(old))
		b.backWithin(5*time.Second, ReasonOperator)
		next := boxTrial(t, "trial_new", func(r *model.ServiceTrialProposalRequest) { r.ExecStart, r.TrialSec = "/bin/sleep 3333", 30 })
		apply(next, "/bin/sleep 3333")
		b.must(`sh /run/lattice-trials/trial_old/revert.sh deadline_expired`)
		if got := b.runs("web.service"); got != "/bin/sleep 3333" {
			t.Fatalf("a timer of the old trial ended the new one: %q", got)
		}
		b.backWithin(36*time.Second, ReasonDeadline)
	})
	t.Run("it does not start", func(t *testing.T) {
		for id, change := range map[string]func(*model.ServiceTrialProposalRequest){
			"trial_missing": func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "/nonexistent" },
			"trial_exit1":   func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "/bin/false" },
			"trial_port": func(r *model.ServiceTrialProposalRequest) {
				r.LocalCheck = &model.ServiceLocalCheck{Kind: "tcp", Port: 8098}
			},
		} {
			if out, err := b.sh(TrialScript(boxTrial(t, id, change))); err == nil {
				t.Errorf("%s: no failure: %s", id, out)
			}
			b.until(10*time.Second, id+" is reverted", func() bool {
				return strings.Contains(b.state("web.service"), id+`","state":"reverted"`) && b.runs("web.service") == "/bin/sleep 1111"
			})
		}
	})
	t.Run("files that would hide the trial", func(t *testing.T) {
		pid := b.pid("web.service")
		refused := func(what string, tr store.ServiceTrial) {
			t.Helper()
			if out, err := b.sh(TrialScript(tr)); err == nil || !strings.Contains(out, what) {
				t.Errorf("want a refusal about %q, got %v %s", what, err, out)
			}
			if b.pid("web.service") != pid {
				t.Errorf("%s: the service was touched", what)
			}
		}
		refused("/etc/systemd/system/web.service exists", boxTrial(t, "trial_etc", func(r *model.ServiceTrialProposalRequest) { r.Mode = TrialModeUnit }))
		b.must(`mkdir -p /etc/systemd/system/web.service.d; printf '[Service]\nExecStart=\nExecStart=/bin/sleep 1\n' > /etc/systemd/system/web.service.d/override.conf`)
		refused("override.conf sets again", boxTrial(t, "trial_over", func(*model.ServiceTrialProposalRequest) {}))
		b.must(`mv /etc/systemd/system/web.service.d/override.conf /etc/systemd/system/web.service.d/95-x.conf; echo > /etc/systemd/system/web.service.d/95-x.conf`)
		refused("95-x.conf would override", boxTrial(t, "trial_95", func(*model.ServiceTrialProposalRequest) {}))
		b.must(`rm -r /etc/systemd/system/web.service.d`)
	})
}

func TestSystemdPromotionKeepsTheProcess(t *testing.T) {
	b := newSystemdBox(t)
	t.Run("drop-in", func(t *testing.T) {
		tr := boxTrial(t, "trial_keep", func(r *model.ServiceTrialProposalRequest) { r.MemoryMaxMB = 64 })
		b.must(TrialScript(tr))
		pid := b.pid("web.service")
		b.must(PromoteScript(tr))
		if got := b.pid("web.service"); got != pid {
			t.Fatalf("the process changed from %s to %s", pid, got)
		}
		if got := b.must(`systemctl show -p Restart -p MemoryMax --value web.service`); got != "always\n67108864" {
			t.Errorf("the unit has %q", got)
		}
		if got := b.state("web.service"); !strings.Contains(got, `"state":"promoted"`) {
			t.Errorf("status = %s", got)
		}
		b.must(`sh /run/lattice-trials/trial_keep/revert.sh deadline_expired`)
		b.must(`systemctl daemon-reload; systemctl restart web.service`)
		if got := b.runs("web.service"); got != "/bin/sleep 2222" {
			t.Errorf("after a restart %q runs", got)
		}
		if out, err := b.sh(PromoteScript(tr)); err == nil || !strings.Contains(out, "the trial is over") {
			t.Errorf("a second promotion: %v %s", err, out)
		}
		if out, err := b.sh(TrialScript(tr)); err == nil || !strings.Contains(out, "started before") {
			t.Errorf("the same trial again: %v %s", err, out)
		}
	})
	t.Run("whole unit", func(t *testing.T) {
		tr := boxTrial(t, "trial_unit", func(r *model.ServiceTrialProposalRequest) {
			r.Unit, r.Mode, r.Enable = "fresh.service", TrialModeUnit, true
		})
		b.must(TrialScript(tr))
		pid := b.pid("fresh.service")
		b.must(PromoteScript(tr))
		if got := b.must(`systemctl show -p MainPID -p Restart -p FragmentPath --value fresh.service; systemctl is-enabled fresh.service`); got != pid+"\non-failure\n/etc/systemd/system/fresh.service\nenabled" &&
			got != "on-failure\n"+pid+"\n/etc/systemd/system/fresh.service\nenabled" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("a new unit goes away again", func(t *testing.T) {
		tr := boxTrial(t, "trial_gone", func(r *model.ServiceTrialProposalRequest) { r.Unit, r.Mode = "brief.service", TrialModeUnit })
		b.must(TrialScript(tr))
		b.must(RevertScript(tr))
		b.must(RevertScript(tr)) // a second time changes nothing
		if got := b.must(`systemctl show -p LoadState -p ActiveState --value brief.service`); got != "not-found\ninactive" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("a promotion of what does not run", func(t *testing.T) {
		tr := boxTrial(t, "trial_dead", func(r *model.ServiceTrialProposalRequest) { r.ExecStart = "/bin/sleep 4444" })
		b.must(TrialScript(tr))
		// Stopped by hand it neither fails nor passes the promotion.
		b.must(`systemctl stop web.service`)
		if out, err := b.sh(PromoteScript(tr)); err == nil {
			t.Errorf("no failure: %s", out)
		}
		b.until(10*time.Second, "the version before the trial is back", func() bool { return b.runs("web.service") == "/bin/sleep 2222" })
		if got := b.must(`ls /etc/systemd/system/web.service.d`); strings.Count(got, "\n") != 0 {
			t.Errorf("drop-ins: %q", got)
		}
	})
}

func (b *systemdBox) shellcheck(scripts map[string]string) {
	b.t.Helper()
	if _, err := b.sh(`command -v shellcheck`); err != nil {
		b.t.Skip("the image has no shellcheck")
	}
	for name, script := range scripts {
		// SC2016 is about the scripts in quotes, and SC2034 about names that not every script uses.
		if out, err := b.sh("shellcheck -s sh -S warning -e SC2016,SC2034 - <<'END_OF_SCRIPT'\n" + script + "\nEND_OF_SCRIPT\n"); err != nil {
			b.t.Errorf("%s: %s", name, out)
		}
	}
}

func TestSystemdTrialScriptsPassShellcheck(t *testing.T) {
	newSystemdBox(t).shellcheck(trialScripts(t))
}
