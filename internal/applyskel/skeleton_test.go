package applyskel

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWrapPOSIXExitGuardUnderDashHappyFailureAndSignalPaths(t *testing.T) {
	shBin := "/bin/sh"
	if p, err := exec.LookPath("dash"); err == nil {
		shBin = p
	}

	t.Run("happy path commits without firing rollback", func(t *testing.T) {
		script := "set -e\n" +
			"rollback() { echo ROLLBACK_FIRED; }\n" +
			"cleanup_watchdog() { echo CLEANUP_WD; }\n" +
			WrapPOSIXExitGuard("rollback\ncleanup_watchdog", "echo APPLY_OK\n") +
			"echo DONE\n"
		out, err := exec.Command(shBin, "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%s failed on happy path: %v\nout=%s", shBin, err, string(out))
		}
		text := string(out)
		if strings.Contains(text, "ROLLBACK_FIRED") || strings.Contains(text, "bad trap") {
			t.Fatalf("unexpected rollback or bad trap on happy path: %s", text)
		}
		if !strings.Contains(text, "APPLY_OK") || !strings.Contains(text, "DONE") {
			t.Fatalf("missing expected output: %s", text)
		}
	})

	t.Run("injected failure triggers rollback under dash set -e", func(t *testing.T) {
		script := "set -e\n" +
			"rollback() { echo ROLLBACK_FIRED; }\n" +
			"cleanup_watchdog() { echo CLEANUP_WD; }\n" +
			WrapPOSIXExitGuard("rollback\ncleanup_watchdog", "echo BEFORE_FAIL\nfalse\necho UNREACHABLE\n")
		out, err := exec.Command(shBin, "-c", script).CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit on injected failure, out=%s", string(out))
		}
		text := string(out)
		if strings.Contains(text, "bad trap") {
			t.Fatalf("dash rejected trap syntax: %s", text)
		}
		if !strings.Contains(text, "ROLLBACK_FIRED") || !strings.Contains(text, "CLEANUP_WD") {
			t.Fatalf("rollback did not execute on failure: %s", text)
		}
		if strings.Contains(text, "UNREACHABLE") {
			t.Fatalf("execution continued past failure: %s", text)
		}
	})

	t.Run("SIGTERM rolls back once and never continues to commit", func(t *testing.T) {
		script := "set -e\n" +
			"rollback() { echo ROLLBACK_FIRED; }\n" +
			"cleanup_watchdog() { echo CLEANUP_WD; }\n" +
			WrapPOSIXExitGuard("rollback\ncleanup_watchdog", "echo BEFORE_TERM\nkill -TERM $$\necho COMMIT_UNREACHABLE\n") +
			"echo AFTER_GUARD_UNREACHABLE\n"
		out, err := exec.Command(shBin, "-c", script).CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit on SIGTERM, out=%s", string(out))
		}
		text := string(out)
		if strings.Count(text, "ROLLBACK_FIRED") != 1 {
			t.Fatalf("expected exactly 1 ROLLBACK_FIRED on SIGTERM, got:\n%s", text)
		}
		if strings.Contains(text, "COMMIT_UNREACHABLE") || strings.Contains(text, "AFTER_GUARD_UNREACHABLE") {
			t.Fatalf("execution continued after SIGTERM: %s", text)
		}
	})
}
