package store

import (
	"slices"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

// lineChainOrdersStopped is the code of a line chain change that was cancelled
// before a node was handed it.
const lineChainOrdersStopped = "orders_stopped"

// The calls in this file take a node id and no function: they hold the store's
// lock, and whether a switch is on is itself read under that lock.

// waitingTargetsLocked are the targets of t that would be handed the task at
// their next poll with no switch on: nodeID alone, or every one when it is
// empty. A target that runs it, answered it or was handed it under a protocol
// that repeats the same lease does not wait.
func (s *Store) waitingTargetsLocked(t model.Task, now time.Time, nodeID string) []string {
	var out []string
	for _, target := range uniqueStrings(t.Targets) {
		if nodeID != "" && target != nodeID || !taskCanLeaseTarget(t, target, s.state.Results, s.state.TaskTargetStates, now, s.taskQueueDeadline) {
			continue
		}
		if _, leased := taskTargetLeaseStart(t, target); leased && s.durableTaskLocked(t) {
			continue
		}
		out = append(out, target)
	}
	return out
}

func (s *Store) durableTaskLocked(t model.Task) bool {
	approval, ok := s.state.Approvals[t.ApprovalID]
	return ok && (s.lineChainTaskLocked(t) || approval.Plugin == "nft" && approval.Action == NetGuardApplyAction)
}

// CountWaitingTasks counts the tasks that wait for nodeID, or for any node when
// it is empty.
func (s *Store) CountWaitingTasks(nodeID string) int {
	return s.countWaitingTasks(nodeID, false)
}

// CountRunnableTasks counts those of them that wait for a node no switch holds.
func (s *Store) CountRunnableTasks(nodeID string) int {
	return s.countWaitingTasks(nodeID, true)
}

func (s *Store) countWaitingTasks(nodeID string, runnable bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, n := time.Now().UTC(), 0
	for _, t := range s.state.Tasks {
		waiting := s.waitingTargetsLocked(t, now, nodeID)
		if runnable {
			waiting = slices.DeleteFunc(waiting, s.leasesStoppedLocked)
		}
		if len(waiting) > 0 {
			n++
		}
	}
	return n
}

// CancelWaitingTasks gives up what waits for nodeID, or for any node when it is
// empty, in one write, and returns the ids of the tasks it concerned. A task that another node runs
// or still waits for goes on there; only what waited is given up.
func (s *Store) CancelWaitingTasks(nodeID, reason string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	staged := s.state
	staged.Tasks = make(map[string]model.Task, len(s.state.Tasks))
	staged.TaskTargetStates = cloneTaskTargetStates(s.state.TaskTargetStates)
	var ids []string
	var chains []model.Task
	for id, t := range s.state.Tasks {
		waiting := s.waitingTargetsLocked(t, now, nodeID)
		if len(waiting) > 0 {
			ids = append(ids, id)
			for _, target := range waiting {
				key := taskResultReceiptKey(id, target)
				state := staged.TaskTargetStates[key]
				state.TaskID, state.NodeID, state.StalledReason, state.StalledAt = id, target, reason, now
				staged.TaskTargetStates[key] = state
			}
			open := slices.ContainsFunc(uniqueStrings(t.Targets), func(target string) bool {
				return !slices.Contains(waiting, target) &&
					taskTargetAwaitingResult(t, target, s.state.Results, s.state.TaskResultReceipts, s.state.TaskTargetStates, now, s.taskQueueDeadline)
			})
			if !open {
				t.Status, t.FinishedAt = model.TaskCancelled, now
				if s.lineChainTaskLocked(t) {
					chains = append(chains, t)
				}
			}
		}
		staged.Tasks[id] = t
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if err := stageCancelledLineChains(&staged, s.state, chains, reason, now); err != nil {
		return nil, err
	}
	slices.Sort(ids)
	committed, err := s.persistState(s.jsonPersistStateFrom(staged))
	if !committed {
		return nil, err
	}
	s.state = staged
	return ids, err
}

// stageCancelledLineChains ends the approval and the attempt of each line chain
// task as a change that no node was handed, with its audit evidence.
func stageCancelledLineChains(staged *State, current State, tasks []model.Task, reason string, now time.Time) error {
	if len(tasks) == 0 {
		return nil
	}
	staged.Approvals = make(map[string]model.Approval, len(current.Approvals))
	for id, approval := range current.Approvals {
		staged.Approvals[id] = approval
	}
	staged.LineChainAttempts = cloneLineChainAttempts(current.LineChainAttempts)
	var audits []model.AuditEvent
	for _, t := range tasks {
		approval := staged.Approvals[t.ApprovalID]
		approval.Status, approval.Stale, approval.StaleCode = model.ApprovalRejected, true, lineChainOrdersStopped
		approval.Reason, approval.UpdatedAt = reason, now
		staged.Approvals[approval.ID] = approval
		attempt := staged.LineChainAttempts[t.ApprovalID]
		attempt.Status, attempt.LastErrorCode, attempt.LastError, attempt.UpdatedAt = LineChainStatusFailed, lineChainOrdersStopped, reason, now
		staged.LineChainAttempts[t.ApprovalID] = attempt
		staged.LineChainGraphRevision++
		audits = append(audits, lineChainNotStartedAudit(approval, t, now, lineChainOrdersStopped, reason))
	}
	return stageLineChainAuditEvidence(staged, current, audits)
}

// TaskCancelReason is why the control plane cancelled the task before a node
// was handed it, or empty.
func (s *Store) TaskCancelReason(t model.Task) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.Status == model.TaskCancelled {
		for _, nodeID := range t.Targets {
			if reason := s.state.TaskTargetStates[taskResultReceiptKey(t.ID, nodeID)].StalledReason; reason != "" {
				return reason
			}
		}
	}
	return ""
}
