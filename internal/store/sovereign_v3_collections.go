package store

import (
	"fmt"
	"sort"
	"strings"
	"time"

	sdkid "github.com/LatticeNet/lattice-sdk/id"
	"github.com/LatticeNet/lattice-sdk/model"
)

func (s *Store) ChangeSets() []model.ChangeSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ChangeSet, 0, len(s.state.ChangeSets))
	for _, cs := range s.state.ChangeSets {
		out = append(out, cs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) ChangeSet(id string) (model.ChangeSet, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, ok := s.state.ChangeSets[id]
	return cs, ok
}

func (s *Store) UpsertChangeSet(cs model.ChangeSet) (model.ChangeSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(cs.ID) == "" {
		cs.ID = sdkid.New(sdkid.PrefixChangeSet)
	}
	now := time.Now().UTC()
	if cs.CreatedAt.IsZero() {
		cs.CreatedAt = now
	}
	cs.UpdatedAt = now
	s.ensureMaps()
	s.state.ChangeSets[cs.ID] = cs
	return cs, s.Save()
}

func (s *Store) WGNetworks() []model.WGNetwork {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.WGNetwork, 0, len(s.state.WGNetworks))
	for _, n := range s.state.WGNetworks {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) WGNetwork(id string) (model.WGNetwork, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.state.WGNetworks[id]
	return n, ok
}

func (s *Store) UpsertWGNetwork(net model.WGNetwork) (model.WGNetwork, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(net.ID) == "" {
		net.ID = sdkid.New(sdkid.PrefixNetwork)
	}
	now := time.Now().UTC()
	if existing, ok := s.state.WGNetworks[net.ID]; ok {
		net.CreatedAt = existing.CreatedAt
		net.Version = existing.Version + 1
	} else {
		net.CreatedAt = now
		net.Version = 1
	}
	net.UpdatedAt = now
	s.state.WGNetworks[net.ID] = net
	return net, s.Save()
}

func wgMembershipKey(networkID, nodeID string) string {
	return networkID + "/" + nodeID
}

func (s *Store) WGMemberships(networkID string) []model.WGMembership {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.WGMembership
	for _, m := range s.state.WGMemberships {
		if networkID == "" || m.NetworkID == networkID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NetworkID != out[j].NetworkID {
			return out[i].NetworkID < out[j].NetworkID
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

func (s *Store) UpsertWGMembership(m model.WGMembership) (model.WGMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	m.NodeID = s.resolveNodeIDLocked(m.NodeID)
	if m.NetworkID == "" || m.NodeID == "" {
		return model.WGMembership{}, fmt.Errorf("network_id and node_id are required")
	}
	key := wgMembershipKey(m.NetworkID, m.NodeID)
	now := time.Now().UTC()
	if existing, ok := s.state.WGMemberships[key]; ok {
		m.CreatedAt = existing.CreatedAt
		m.Version = existing.Version + 1
	} else {
		m.CreatedAt = now
		m.Version = 1
	}
	m.UpdatedAt = now
	s.state.WGMemberships[key] = m
	return m, s.Save()
}

func (s *Store) DeleteWGMembership(networkID, nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.WGMemberships, wgMembershipKey(networkID, s.resolveNodeIDLocked(nodeID)))
	return s.Save()
}

func (s *Store) WGExternalPeers(networkID string) []model.WGExternalPeer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.WGExternalPeer
	for _, p := range s.state.WGExternalPeers {
		if networkID == "" || p.NetworkID == networkID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) UpsertWGExternalPeer(p model.WGExternalPeer) (model.WGExternalPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(p.ID) == "" {
		p.ID = sdkid.New("peer")
	}
	now := time.Now().UTC()
	if existing, ok := s.state.WGExternalPeers[p.ID]; ok {
		p.CreatedAt = existing.CreatedAt
	} else {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	s.state.WGExternalPeers[p.ID] = p
	return p, s.Save()
}

func (s *Store) DeleteWGExternalPeer(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.WGExternalPeers, id)
	return s.Save()
}

func (s *Store) WorkloadUnits() []model.WorkloadUnit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.WorkloadUnit, 0, len(s.state.WorkloadUnits))
	for _, u := range s.state.WorkloadUnits {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) UpsertWorkloadUnit(u model.WorkloadUnit) (model.WorkloadUnit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(u.ID) == "" {
		u.ID = sdkid.New(sdkid.PrefixWorkload)
	}
	if strings.TrimSpace(u.Slug) == "" {
		u.Slug = sdkid.NormalizeSlug(u.Name)
	}
	now := time.Now().UTC()
	if existing, ok := s.state.WorkloadUnits[u.ID]; ok {
		u.CreatedAt = existing.CreatedAt
		u.Version = existing.Version + 1
	} else {
		u.CreatedAt = now
		u.Version = 1
	}
	u.UpdatedAt = now
	s.state.WorkloadUnits[u.ID] = u
	return u, s.Save()
}

func (s *Store) DeleteWorkloadUnit(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.WorkloadUnits, id)
	return s.Save()
}

func (s *Store) ManagedDatabases() []model.ManagedDatabase {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ManagedDatabase, 0, len(s.state.ManagedDatabases))
	for _, db := range s.state.ManagedDatabases {
		out = append(out, db)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) UpsertManagedDatabase(db model.ManagedDatabase) (model.ManagedDatabase, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(db.ID) == "" {
		db.ID = sdkid.New(sdkid.PrefixDatabase)
	}
	if strings.TrimSpace(db.Slug) == "" {
		db.Slug = sdkid.NormalizeSlug(db.Name)
	}
	db.NodeID = s.resolveNodeIDLocked(db.NodeID)
	now := time.Now().UTC()
	if existing, ok := s.state.ManagedDatabases[db.ID]; ok {
		db.CreatedAt = existing.CreatedAt
		db.Version = existing.Version + 1
	} else {
		db.CreatedAt = now
		db.Version = 1
	}
	db.UpdatedAt = now
	s.state.ManagedDatabases[db.ID] = db
	return db, s.Save()
}

func (s *Store) DeleteManagedDatabase(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.ManagedDatabases, id)
	return s.Save()
}

func (s *Store) PublishedRoutes() []model.PublishedRoute {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.PublishedRoute, 0, len(s.state.PublishedRoutes))
	for _, r := range s.state.PublishedRoutes {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].PathPrefix < out[j].PathPrefix
	})
	return out
}

func (s *Store) UpsertPublishedRoute(r model.PublishedRoute) (model.PublishedRoute, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(r.ID) == "" {
		r.ID = sdkid.New(sdkid.PrefixRoute)
	}
	now := time.Now().UTC()
	if existing, ok := s.state.PublishedRoutes[r.ID]; ok {
		r.CreatedAt = existing.CreatedAt
		r.Version = existing.Version + 1
	} else {
		r.CreatedAt = now
		r.Version = 1
	}
	r.UpdatedAt = now
	s.state.PublishedRoutes[r.ID] = r
	return r, s.Save()
}

func (s *Store) DeletePublishedRoute(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.PublishedRoutes, id)
	return s.Save()
}

func (s *Store) RenewalReceipts() []model.RenewalReceipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.RenewalReceipt, 0, len(s.state.RenewalReceipts))
	for _, r := range s.state.RenewalReceipts {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PaidAt.After(out[j].PaidAt) })
	return out
}

func (s *Store) RecordRenewalReceipt(r model.RenewalReceipt) (model.RenewalReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(r.ID) == "" {
		r.ID = sdkid.New(sdkid.PrefixRenewalReceipt)
	}
	r.Currency = model.NormalizeCurrency(r.Currency)
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.PaidAt.IsZero() {
		r.PaidAt = now
	}
	s.state.RenewalReceipts[r.ID] = r
	if r.SubjectKind == "machine" {
		if mp, ok := s.state.MachineProfiles[r.SubjectID]; ok {
			mp.LastVerifiedPaid = r.PaidAt
			mp.LastReceiptID = r.ID
			if !r.NewExpiryDate.IsZero() {
				mp.NextRenewal = r.NewExpiryDate
			}
			mp.UpdatedAt = now
			s.state.MachineProfiles[r.SubjectID] = mp
		}
	} else if r.SubjectKind == "domain" || r.SubjectKind == "cloud_account" {
		if exp, ok := s.state.DeclaredExpiryItems[r.SubjectID]; ok {
			if !r.NewExpiryDate.IsZero() {
				exp.ExpiresAt = r.NewExpiryDate
			}
			exp.UpdatedAt = now
			s.state.DeclaredExpiryItems[r.SubjectID] = exp
		}
	}
	return r, s.Save()
}

func (s *Store) DeclaredExpiryItems() []model.DeclaredExpiryItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.DeclaredExpiryItem, 0, len(s.state.DeclaredExpiryItems))
	for _, item := range s.state.DeclaredExpiryItems {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(out[j].ExpiresAt) })
	return out
}

func (s *Store) UpsertDeclaredExpiryItem(item model.DeclaredExpiryItem) (model.DeclaredExpiryItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if strings.TrimSpace(item.ID) == "" {
		item.ID = sdkid.New(sdkid.PrefixExpiryItem)
	}
	now := time.Now().UTC()
	if existing, ok := s.state.DeclaredExpiryItems[item.ID]; ok {
		item.CreatedAt = existing.CreatedAt
	} else {
		item.CreatedAt = now
	}
	item.UpdatedAt = now
	s.state.DeclaredExpiryItems[item.ID] = item
	return item, s.Save()
}

func (s *Store) DeleteDeclaredExpiryItem(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.DeclaredExpiryItems, id)
	return s.Save()
}

func (s *Store) UpdateNodeReachability(nodeID string, reach *model.NodeReachability) (model.Node, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved := s.resolveNodeIDLocked(nodeID)
	n, ok := s.state.Nodes[resolved]
	if !ok {
		return model.Node{}, false, nil
	}
	if reach != nil {
		cp := *reach
		cp.UpdatedAt = time.Now().UTC()
		for i := range cp.PortForwardings {
			if strings.TrimSpace(cp.PortForwardings[i].ID) == "" {
				cp.PortForwardings[i].ID = sdkid.New(sdkid.PrefixPortForward)
			}
		}
		n.Reachability = &cp
	} else {
		n.Reachability = nil
	}
	s.state.Nodes[resolved] = n
	if s.runtimeBoltHot != nil {
		_ = s.runtimeBoltHot.UpsertNode(n)
	}
	return cloneNode(n), true, s.Save()
}

func (s *Store) UpdateNodeIdentityFields(nodeID string, displayName, slug, lifecycle, connectivity string, labels map[string]string, pillarRoles []string) (model.Node, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved := s.resolveNodeIDLocked(nodeID)
	n, ok := s.state.Nodes[resolved]
	if !ok {
		return model.Node{}, false, nil
	}
	if displayName != "" {
		if err := sdkid.ValidateDisplayName(displayName); err != nil {
			return model.Node{}, true, err
		}
		n.DisplayName = strings.TrimSpace(displayName)
	}
	if slug != "" {
		norm := sdkid.NormalizeSlug(slug)
		if !sdkid.ValidSlug(norm) {
			return model.Node{}, true, fmt.Errorf("invalid slug %q", slug)
		}
		if slugInUseLocked(s.state.Nodes, norm, resolved) {
			return model.Node{}, true, fmt.Errorf("slug %q is already in use", norm)
		}
		n.Slug = norm
	}
	if lifecycle != "" {
		switch lifecycle {
		case model.NodeLifecycleEnrolling, model.NodeLifecycleActive, model.NodeLifecycleCordoned, model.NodeLifecycleDraining, model.NodeLifecycleDecommissioned:
		default:
			return model.Node{}, true, fmt.Errorf("invalid node lifecycle %q", lifecycle)
		}
		n.Lifecycle = lifecycle
		n.Disabled = lifecycle == model.NodeLifecycleCordoned || lifecycle == model.NodeLifecycleDraining || lifecycle == model.NodeLifecycleDecommissioned
	}
	if connectivity != "" {
		n.ConnectivityProfile = connectivity
	}
	if labels != nil {
		if err := sdkid.ValidateLabels(labels); err != nil {
			return model.Node{}, true, err
		}
		n.Labels = labels
	}
	if pillarRoles != nil {
		n.PillarRoles = append([]string(nil), pillarRoles...)
	}
	s.state.Nodes[resolved] = n
	if s.runtimeBoltHot != nil {
		_ = s.runtimeBoltHot.UpsertNode(n)
	}
	return cloneNode(n), true, s.Save()
}

func (s *Store) EnsureWitnessLeaseState(seedGenerator func() string) (string, *model.WitnessMaintenanceLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.WitnessLeaseSeed == "" && seedGenerator != nil {
		s.state.WitnessLeaseSeed = seedGenerator()
		if err := s.Save(); err != nil {
			return "", nil, err
		}
	}
	var cp *model.WitnessMaintenanceLease
	if s.state.ActiveWitnessLease != nil {
		v := *s.state.ActiveWitnessLease
		cp = &v
	}
	return s.state.WitnessLeaseSeed, cp, nil
}

func (s *Store) SetActiveWitnessLease(lease *model.WitnessMaintenanceLease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lease == nil {
		s.state.ActiveWitnessLease = nil
	} else {
		cp := *lease
		s.state.ActiveWitnessLease = &cp
	}
	return s.Save()
}
