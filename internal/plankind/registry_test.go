package plankind

import (
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestRegistryRejectsTimeoutShorterThanWatchdogAndMissingDecisionScope(t *testing.T) {
	reg := NewRegistry()

	// Missing DecisionExtraScope must fail closed.
	if err := reg.Register(Spec{
		Plugin:          "wireguard",
		ApplyTimeoutSec: 120,
		UsesWatchdog:    true,
	}); err == nil {
		t.Fatal("expected missing DecisionExtraScope to be rejected")
	}

	// Timeout <= WatchdogWindowSec (the historical 30s < 60s WireGuard bug) must fail closed.
	if err := reg.Register(Spec{
		Plugin:             "wireguard",
		DecisionExtraScope: "wireguard:admin",
		ApplyTimeoutSec:    30,
		UsesWatchdog:       true,
		WatchdogWindowSec:  60,
	}); err == nil {
		t.Fatal("expected timeout shorter than watchdog window to be rejected")
	}

	// Valid WireGuard spec registers and resolves cleanly.
	if err := reg.Register(Spec{
		Plugin:             "wireguard",
		DecisionExtraScope: "wireguard:admin",
		ApplyTimeoutSec:    120,
		UsesWatchdog:       true,
		WatchdogWindowSec:  60,
		RequiresPlanHash:   true,
	}); err != nil {
		t.Fatalf("unexpected registration error: %v", err)
	}

	got, ok := reg.Lookup(model.Approval{Plugin: "wireguard", Action: "apply-config"})
	if !ok || got.ApplyTimeoutSec != 120 || got.DecisionExtraScope != "wireguard:admin" {
		t.Fatalf("unexpected lookup result: ok=%v spec=%+v", ok, got)
	}
}
