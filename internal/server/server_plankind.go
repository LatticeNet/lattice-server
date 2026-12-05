package server

import (
	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/plankind"
)

const changeSetApprovalPlugin = "changeset"

var defaultPlanKindRegistry = buildDefaultPlanKindRegistry()

func buildDefaultPlanKindRegistry() *plankind.Registry {
	reg := plankind.NewRegistry()

	// NetGuard vs legacy nft share plugin "nft" with distinct authoring/decision scopes.
	reg.MustRegister(plankind.Spec{
		Plugin:             "nft",
		Action:             netGuardApprovalAction,
		DecisionExtraScope: "netguard:admin",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             "nft",
		DecisionExtraScope: "-",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             "nftpolicy",
		DecisionExtraScope: "netpolicy:admin",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	// WireGuard now gets explicit wireguard:admin decision symmetry and a 120s
	// apply timeout safely above its 60s dead-man rollback watchdog.
	reg.MustRegister(plankind.Spec{
		Plugin:             "wireguard",
		DecisionExtraScope: "wireguard:admin",
		ApplyTimeoutSec:    120,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             "selfdns",
		DecisionExtraScope: "dns:admin",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             sshGuardPlugin,
		DecisionExtraScope: "sshguard:admin",
		ApplyTimeoutSec:    600,
		UsesWatchdog:       true,
		WatchdogWindowSec:  applyWatchdogWindowSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             agentUpdatePlugin,
		DecisionExtraScope: "node:admin",
		ApplyTimeoutSec:    600,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             model.AgentMirrorsApprovalPlugin,
		DecisionExtraScope: "node:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             proxyCorePlugin,
		DecisionExtraScope: "proxy:admin",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		NamesIdentities:    true,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             singBoxLineUserPlugin,
		DecisionExtraScope: "vpncore:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		NamesIdentities:    true,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             singBoxLineMetaPlugin,
		DecisionExtraScope: "vpncore:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             singBoxManagedLinePlugin,
		DecisionExtraScope: "vpncore:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		NamesIdentities:    true,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             lineChainPlugin,
		DecisionExtraScope: "-",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             "cftunnel",
		DecisionExtraScope: "tunnel:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             witnessPlugin,
		DecisionExtraScope: "notify:admin",
		ApplyTimeoutSec:    witnessApplyTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             model.BeaconApprovalPlugin,
		DecisionExtraScope: "monitor:admin",
		ApplyTimeoutSec:    networkApplyTaskTimeoutSec,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             subStorePlanApprovalPlugin,
		DecisionExtraScope: "proxy:admin",
		ApplyTimeoutSec:    defaultTaskTimeoutSec,
		NamesIdentities:    true,
		RequiresPlanHash:   true,
	})
	reg.MustRegister(plankind.Spec{
		Plugin:             changeSetApprovalPlugin,
		DecisionExtraScope: "node:admin",
		ApplyTimeoutSec:    300,
		RequiresPlanHash:   true,
	})

	return reg
}
