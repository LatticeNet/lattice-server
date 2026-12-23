package attention

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	maxAffected   = 50 // stored with the incident
	maxWrittenOut = 5  // of a list, in a text
)

type dependants []store.IncidentAffected

func (d *dependants) add(kind, name, id string) {
	item := store.IncidentAffected{Kind: kind, Name: name, ID: id}
	if !slices.ContainsFunc(*d, func(have store.IncidentAffected) bool { return have.Kind == kind && have.Name == name }) {
		*d = append(*d, item)
	}
}

func (d *dependants) hostnames(names []string, id string) {
	for _, name := range names {
		d.add(store.AffectedHostname, name, id)
	}
}

// affects orders what was found. looked says that every place a dependant could
// be was looked at, which is what turns an empty answer into "none".
func (d dependants) affects(looked bool) store.IncidentAffects {
	if len(d) == 0 {
		status := store.AffectsUnknown
		if looked {
			status = store.AffectsNone
		}
		return store.IncidentAffects{Status: status, Items: []store.IncidentAffected{}}
	}
	rank := map[string]int{store.AffectedHostname: 0, store.AffectedService: 1, store.AffectedCapability: 2}
	slices.SortFunc(d, func(a, b store.IncidentAffected) int {
		return cmp.Or(cmp.Compare(rank[a.Kind], rank[b.Kind]), cmp.Compare(a.Name, b.Name))
	})
	return store.IncidentAffects{Status: store.AffectsNamed, Items: d[:min(len(d), maxAffected)]}
}

func affectsSentence(a store.IncidentAffects) string {
	switch a.Status {
	case store.AffectsNone:
		return "Nothing on the node uses it."
	case store.AffectsUnknown:
		return "It is not known what uses it."
	}
	names := make([]string, len(a.Items))
	for i, item := range a.Items {
		names[i] = item.Name
	}
	return "Affects: " + firstOf(names) + "."
}

func firstOf(names []string) string {
	text := strings.Join(names[:min(len(names), maxWrittenOut)], ", ")
	if more := len(names) - maxWrittenOut; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}
