package sshguard

import (
	"strings"
	"testing"
)

func TestMaskKnockSequence(t *testing.T) {
	p := Profile{
		NodeID: "node-a", SSHPort: 58394, KeepLegacyPort: true, Hardening: DefaultHardening(), MgmtSources: []string{"203.0.113.5"},
		Address: "192.0.2.10", ConfirmWindowSec: 900,
		Knock: &KnockPolicy{Ports: []int{23853, 36932, 24556}, PreviousPorts: []int{41000, 42000, 43000}, SeqTimeoutSec: 15, OpenFor: "12h"},
	}
	plan, err := RenderArmPlan(p, "Node A")
	if err != nil {
		t.Fatal(err)
	}
	masked := MaskKnockSequence(plan)
	for _, port := range []string{"23853", "36932", "24556", "41000", "42000", "43000"} {
		if !strings.Contains(plan, port) {
			t.Fatalf("the plan does not carry %s, so this proves nothing", port)
		}
		if strings.Contains(masked, port) {
			t.Errorf("%s is still in the masked plan", port)
		}
	}
	for _, kept := range []string{"58394", "203.0.113.5", "192.0.2.10", "PasswordAuthentication no", "seq_timeout   = 15", "12h"} {
		if !strings.Contains(masked, kept) {
			t.Errorf("the masked plan lost %q", kept)
		}
	}
	if strings.Count(masked, "\n") != strings.Count(plan, "\n") {
		t.Error("masking changed the plan's lines")
	}

	p.Knock = nil
	if plan, err = RenderArmPlan(p, "Node A"); err != nil {
		t.Fatal(err)
	}
	if MaskKnockSequence(plan) != plan {
		t.Error("a plan without a sequence changed")
	}
}

func TestMaskKnockSequenceWithholdsWhatItCannotRead(t *testing.T) {
	for _, plan := range []string{
		planHeader + "\n\nknock: true\n\nports 23853 36932 24556\n",
		planHeader + "\n\n```" + fenceKnockd + "\nseq: 23853\n```\n",
	} {
		if got := MaskKnockSequence(plan); strings.Contains(got, "23853") {
			t.Errorf("shown: %q", got)
		}
	}
	// An older spelling of the protocol is masked too.
	if got := MaskKnockSequence("knock: true\n  sequence = 7000,8000:tcp\nknock host 7000 8000"); strings.Contains(got, "7000") || strings.Contains(got, "8000") {
		t.Errorf("shown: %q", got)
	}
}
