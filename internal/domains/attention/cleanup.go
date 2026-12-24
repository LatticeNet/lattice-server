package attention

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/domains/services"
	"github.com/LatticeNet/lattice-server/internal/graph"
)

// leftOverAge is how long ago a container exited or a certificate expired before
// it is listed.
const leftOverAge = 7 * day

// The kinds of CleanupItem.
const (
	CleanupCertificate = "certificate"
	CleanupContainer   = "container"
	CleanupProcess     = "process"
)

// CleanupItem is something that looks left over. It is never a message.
type CleanupItem struct {
	Kind     string `json:"kind"`
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Since    string `json:"since,omitempty"` // when it exited or expired, where that is known
	Detail   string `json:"detail"`
}

// Host is what Cleanup reads from the server.
type Host interface {
	Nodes() []model.Node
	NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error)
}

// Cleanup lists, on the nodes visible reports true for, the certificates that
// expired more than a week ago without a service seen using them, the containers
// that exited more than a week ago and the processes outside any service that
// listen beyond the machine. inUse is what Watch.InUse returns.
func Cleanup(ctx context.Context, host Host, now time.Time, inUse map[string]bool, visible func(nodeID string) bool) ([]CleanupItem, error) {
	nodes := slices.DeleteFunc(host.Nodes(), func(n model.Node) bool { return !visible(n.ID) })
	snap, err := host.NodeSnapshot(ctx, NodeIDs(nodes), EntityKinds...)
	if err != nil {
		return nil, fmt.Errorf("read clean-up candidates: %w", err)
	}
	l := newLedger(now, nodes, snap)
	items := []CleanupItem{}
	for _, c := range l.certs {
		if !c.Known || c.used() || inUse[c.ID] || c.left(now) >= -leftOverAge || !l.whole[[2]string{c.NodeID, services.SourceCerts}] {
			continue
		}
		items = append(items, CleanupItem{Kind: CleanupCertificate, NodeID: c.NodeID, ID: c.ID, Name: c.Name,
			Since: c.NotAfter.UTC().Format(time.RFC3339), Detail: "expired, no use seen"})
	}
	for i := range l.services {
		s := &l.services[i]
		item := CleanupItem{NodeID: s.NodeID, ID: s.ID, Name: s.LocalName}
		switch s.Supervisor {
		case services.SupervisorCompose, services.SupervisorContainer:
			// Agents that do not say when a container exited leave Since empty.
			since, err := time.Parse(time.RFC3339, s.Since)
			if s.Active != activeInactive || s.Sub != "exited" || err != nil || now.Sub(since) <= leftOverAge {
				continue
			}
			item.Kind, item.Since = CleanupContainer, s.Since
			item.Detail = fmt.Sprintf("%s, exit status %d", cmp.Or(s.Image, "unknown image"), s.ExitCode)
		case services.SupervisorProcess:
			if s.System || s.Health != services.HealthRunning ||
				(s.Exposure != services.ExposurePublic && s.Exposure != services.ExposurePrivate) {
				continue
			}
			item.Kind, item.Detail = CleanupProcess, "listens on "+firstOf(s.Ports)
		default:
			continue
		}
		items = append(items, item)
	}
	for i := range items {
		items[i].NodeName = l.nodeNames[items[i].NodeID]
	}
	slices.SortFunc(items, func(a, b CleanupItem) int {
		return cmp.Or(cmp.Compare(a.NodeName, b.NodeName), cmp.Compare(a.NodeID, b.NodeID),
			cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return items, nil
}

func NodeIDs(nodes []model.Node) []string {
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	return ids
}
