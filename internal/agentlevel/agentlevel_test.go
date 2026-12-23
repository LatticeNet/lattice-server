package agentlevel

import (
	"slices"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestCleanKeepsOnlyWhatIsKnown(t *testing.T) {
	got := Clean(model.AgentLevelReport{Level: "observe", Withheld: []string{"metrics", "made\nup", "metrics"}, Frozen: true})
	want := append(model.AgentWithheldAt(model.AgentLevelObserve), model.AgentWithheldMetrics)
	slices.Sort(want)
	if got.Level != "observe" || !got.Frozen || !slices.Equal(got.Withheld, want) {
		t.Fatalf("got %+v, want withheld %v", got, want)
	}
	// A private node withholds everything, whether or not it lists it.
	if got := Clean(model.AgentLevelReport{Level: "private"}); !slices.Equal(got.Withheld, model.AgentWithheldAt(model.AgentLevelPrivate)) {
		t.Fatalf("private without a list: %+v", got)
	}
	if got := Clean(model.AgentLevelReport{Level: "signed", Withheld: []string{"tasks"}}); got.Level != "" || !slices.Equal(got.Withheld, []string{"tasks"}) {
		t.Fatalf("a level this server does not know: %+v", got)
	}
	if got := Clean(model.AgentLevelReport{}); got.Level != "" || len(got.Withheld) != 0 {
		t.Fatalf("an agent older than levels: %+v", got)
	}
}

func TestApplyForgetsWhatIsWithheld(t *testing.T) {
	n := model.Node{
		ID: "n", PublicIP: "8.8.8.8", PublicIPv6: "2606:4700::1", InternalIP: "10.0.0.2", InternalIPv6: "fd00::2", WireGuardIP: "10.66.0.2", WireGuardEndpoint: "8.8.8.8:51820",
		Geo: &model.NodeGeo{Source: "auto", Country: "DE"}, Metrics: model.Metrics{CPUPercent: 5},
		HostFacts: model.HostFacts{OS: "darwin", Hostname: "laptop", KernelVersion: "27"},
	}
	private := Apply(n, Clean(model.AgentLevelReport{Level: model.AgentLevelPrivate}))
	if private.PublicIP+private.PublicIPv6+private.InternalIP+private.InternalIPv6+private.WireGuardIP+private.WireGuardEndpoint != "" || private.Geo != nil || private.Metrics.CPUPercent != 0 {
		t.Fatalf("kept on a private node: %+v", private)
	}
	if private.HostFacts.OS != "darwin" || private.HostFacts.Hostname != "" || private.HostFacts.KernelVersion != "" {
		t.Fatalf("host facts of a private node: %+v", private.HostFacts)
	}
	observe := Apply(n, Clean(model.AgentLevelReport{Level: model.AgentLevelObserve}))
	if observe.PublicIP != n.PublicIP || observe.Geo == nil || observe.HostFacts.Hostname != "laptop" || observe.Metrics.CPUPercent != 5 {
		t.Fatalf("an observe node reports as before: %+v", observe)
	}
	n.Geo = &model.NodeGeo{Source: "operator", Country: "DE"}
	if got := Apply(n, Clean(model.AgentLevelReport{Level: model.AgentLevelPrivate})); got.Geo == nil {
		t.Fatal("a location the operator entered went away")
	}
}

func TestBeyondCountsOnlyWhatIsNew(t *testing.T) {
	n := model.Node{AgentWithheld: []string{"tasks", "terminal"}}
	if got := Beyond(n, Accepted{}); len(got) != 2 {
		t.Fatalf("nothing accepted yet: %v", got)
	}
	if got := Beyond(n, Accepted{Withheld: []string{"tasks"}}); !slices.Equal(got, []string{"terminal"}) {
		t.Fatalf("got %v", got)
	}
	if got := Beyond(model.Node{}, Accepted{Withheld: []string{"tasks"}}); len(got) != 0 {
		t.Fatalf("withholding less raised %v", got)
	}
}
