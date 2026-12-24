package server

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/agentlevel"
	"github.com/LatticeNet/lattice-server/internal/domains/placement"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const (
	// placementPoints is how many buckets of a window the load is read from.
	placementPoints = 288
	// placementTrafficPoints keeps the volume of a month in hours or finer.
	placementTrafficPoints = 800
	// scopePlacementInventory is what a caller needs on a node to learn its cost, its
	// volume and the region that an operator entered.
	scopePlacementInventory = "inventory:read"
)

// handlePlacement answers GET /api/placement: which of the nodes that the caller
// may read have room for a program, the best one first, and why the others do not.
// It says nothing about other nodes, not even that there are some.
func (s *Server) handlePlacement(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	rawValues, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid query string"))
		return
	}
	q, err := placement.ParseQuery(rawValues)
	if err != nil {
		if bad := (*placement.QueryError)(nil); errors.As(err, &bad) {
			err = fieldErrorf(bad.Field, "%s", bad.Error())
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	now := s.now().UTC()
	machines := []placement.Machine{}
	for _, n := range s.store.Nodes() {
		if !rbac.Allows(p.Principal, "node:read", n.ID) {
			continue
		}
		m, err := s.placementMachine(p, n, q.Window, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		machines = append(machines, m)
	}
	writeJSON(w, http.StatusOK, placement.Rank(q, now, machines))
}

func (s *Server) placementMachine(p principal, n model.Node, window string, now time.Time) (placement.Machine, error) {
	runtime := s.agentRuntimeSnapshot(n.ID)
	m := placement.Machine{Node: n, RunsTasks: runtime != nil && runtime.AllowExec && !runtime.NoExec}
	// What a node withholds now is not told from its history.
	measured := s.selfmon != nil && !agentlevel.Withholds(n, model.AgentWithheldMetrics)
	var h placement.History
	var err error
	if measured {
		if h, err = s.placementHistory(n.ID, now.Add(-placement.Windows[window]), now, placementPoints, seriesNodeCPU, seriesNodeMem, seriesNodeMemAnonSwap); err != nil {
			return m, err
		}
	}
	m.Load = placement.LoadOf(h, window, n.Metrics)
	if !rbac.Allows(p.Principal, scopePlacementInventory, n.ID) {
		m.Cost = placement.Cost{State: placement.StateRefused, Scope: scopePlacementInventory}
		m.Traffic = placement.Traffic{State: placement.StateRefused, Scope: scopePlacementInventory}
		return m, nil
	}
	cost := s.serviceCost(p, n.ID)
	m.Cost = placement.Cost{State: cost.State, Reason: cost.Reason, MonthlyCents: cost.MonthlyCents, Currency: cost.Currency, NextRenewal: cost.NextRenewal}
	profile, _ := s.store.MachineProfileForNode(n.ID)
	m.Region = profile.Region
	m.Traffic, err = s.placementTraffic(profile, n.ID, measured, now)
	return m, err
}

// placementTraffic takes the larger one of what the interfaces of the node counted
// and what its proxies did, because each of the two can have missed a part.
func (s *Server) placementTraffic(profile model.MachineProfile, nodeID string, measured bool, now time.Time) (placement.Traffic, error) {
	switch {
	case profile.TrafficLimitBytes <= 0:
		return placement.Traffic{State: placement.StateNone, Reason: serviceReasonNotEntered}, nil
	case !measured:
		return placement.Traffic{State: placement.StateNotKnown, Reason: placement.ReasonMetricsMissing}, nil
	}
	resetDay := max(profile.TrafficResetDay, 1)
	from := placement.CycleStart(now, resetDay)
	h, err := s.placementHistory(nodeID, from, now, placementTrafficPoints, seriesNodeRx, seriesNodeTx)
	if err != nil {
		return placement.Traffic{}, err
	}
	used := h.Volume(from, now)
	days, err := s.store.UsageDayNodeRows(nodeID, store.UsageDay(from), store.UsageDay(now))
	if err != nil {
		return placement.Traffic{}, err
	}
	var proxied int64
	for _, day := range days {
		for _, line := range day.Lines {
			proxied += line.Uplink + line.Downlink
		}
	}
	left := max(0, profile.TrafficLimitBytes-max(used, proxied))
	return placement.Traffic{State: placement.StateOK, Limit: profile.TrafficLimitBytes, Left: &left, ResetDay: resetDay}, nil
}

func (s *Server) placementHistory(nodeID string, from, to time.Time, points int, names ...string) (placement.History, error) {
	res, err := s.selfmon.db.Query(selfMonOwnerNodePrefix+nodeID, names, from, to, points)
	h := placement.History{Step: res.Step}
	into := map[string]*[]metricsdb.TimedPoint{
		seriesNodeCPU: &h.CPU, seriesNodeMem: &h.MemPercent, seriesNodeMemAnonSwap: &h.MemHeld, seriesNodeRx: &h.Received, seriesNodeTx: &h.Sent,
	}
	for _, series := range res.Series {
		*into[series.Name] = series.Points
	}
	return h, err
}
