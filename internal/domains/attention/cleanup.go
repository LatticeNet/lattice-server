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
	"github.com/LatticeNet/lattice-server/internal/store"
)

const exitedContainerAge = 7 * day

// The kinds of CleanupItem.
const (
	CleanupCertificate = "certificate"
	CleanupContainer   = "container"
	CleanupProcess     = "process"
)

// CleanupItem is something nobody seems to need. It is never a message.
type CleanupItem struct {
	Kind     string `json:"kind"`
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Since    string `json:"since,omitempty"` // when it stopped being used, where that is known
	Detail   string `json:"detail"`
}

// Host is what Cleanup reads from the server.
type Host interface {
	Nodes() []model.Node
	NodeSnapshot(ctx context.Context, nodeIDs []string, kinds ...string) (graph.NodeSnapshot, error)
}

// Cleanup lists, on the nodes visible reports true for, the certificates that no
// service serves, the containers that exited more than a week ago and the
// processes outside any service that listen beyond the machine.
func Cleanup(ctx context.Context, host Host, now time.Time, visible func(nodeID string) bool) ([]CleanupItem, error) {
	nodes := slices.DeleteFunc(host.Nodes(), func(n model.Node) bool { return !visible(n.ID) })
	snap, err := host.NodeSnapshot(ctx, NodeIDs(nodes), EntityKinds...)
	if err != nil {
		return nil, fmt.Errorf("read clean-up candidates: %w", err)
	}
	l := newLedger(now, nodes, snap)
	items := []CleanupItem{}
	for _, c := range l.certs {
		if !c.known || c.affects().Status != store.AffectsNone {
			continue
		}
		detail := "expires " + c.fact.NotAfter.UTC().Format(time.DateOnly)
		if c.left(now) <= 0 {
			detail = "expired " + c.fact.NotAfter.UTC().Format(time.DateOnly)
		}
		if c.manager == managerCertbot && c.due(now) &&
			l.anyCertbot(c.nodeID, func(s *services.Service) bool { return s.Health == services.HealthFailed }) {
			detail += ", its renewal fails"
		}
		items = append(items, CleanupItem{Kind: CleanupCertificate, NodeID: c.nodeID, ID: c.id, Name: c.name, Detail: detail})
	}
	for i := range l.services {
		s := &l.services[i]
		item := CleanupItem{NodeID: s.NodeID, ID: s.ID, Name: s.LocalName}
		switch s.Supervisor {
		case services.SupervisorCompose, services.SupervisorContainer:
			// Agents that do not say when a container exited leave Since empty.
			since, err := time.Parse(time.RFC3339, s.Since)
			if s.Active != activeInactive || s.Sub != "exited" || err != nil || now.Sub(since) <= exitedContainerAge {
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
