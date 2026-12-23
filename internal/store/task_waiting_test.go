package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/cutoff"
)

func TestCancelWaitingTasksEndsALineChainChangeNobodyWasHanded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	approval := model.Approval{ID: "approval-1", NodeID: "node-a", Plugin: "singbox-linechain", Service: "network/lines",
		Method: "chain_set_apply", Action: "apply-line-chain:digest", ArtifactDigest: "digest", RequestSHA256: "request", Plan: "{}", Status: model.ApprovalPending}
	attempt := LineChainAttempt{ApprovalID: approval.ID, Operation: LineChainOperationSet, SourceLineUUID: "source", SourceNodeID: "node-a",
		CandidateTargetLineUUID: "target", CandidateArtifactSHA256: "digest", RequestSHA256: "request"}
	if _, _, err := s.PlanLineChainApproval(attempt, approval); err != nil {
		t.Fatal(err)
	}
	approval.Status = model.ApprovalApproved
	if _, _, err := s.ApproveLineChain(approval, model.Task{ID: "task-1", ApprovalID: approval.ID, Targets: []string{"node-a"}, Script: "apply", Status: model.TaskQueued}); err != nil {
		t.Fatal(err)
	}
	if got := s.CountWaitingTasks("node-a"); got != 1 {
		t.Fatalf("%d wait", got)
	}
	if ids, err := s.CancelWaitingTasks("node-b", "why"); err != nil || len(ids) != 0 {
		t.Fatalf("another node's cancel took %v %v", ids, err)
	}
	if ids, err := s.CancelWaitingTasks("node-a", "why"); err != nil || len(ids) != 1 {
		t.Fatalf("cancelled %v %v", ids, err)
	}
	pending, err := s.PendingLineChainAuditEvidence()
	if err != nil || len(pending) != 1 {
		t.Fatalf("audit evidence %+v %v", pending, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []*Store{s, reopened} {
		task, _ := st.Task("task-1")
		if task.Status != model.TaskCancelled || st.TaskCancelReason(task) != "why" {
			t.Fatalf("task %s, reason %q", task.Status, st.TaskCancelReason(task))
		}
		got, _ := st.Approval(approval.ID)
		if got.Status != model.ApprovalRejected || got.StaleCode != lineChainOrdersStopped {
			t.Fatalf("approval %+v", got)
		}
		if chain := st.LineChainSnapshot().Attempts[approval.ID]; chain.Status != LineChainStatusFailed || chain.LastErrorCode != lineChainOrdersStopped {
			t.Fatalf("attempt %+v", chain)
		}
	}
	// The line is free for the next plan.
	approval.ID, approval.Status = "approval-2", model.ApprovalPending
	attempt.ApprovalID, attempt.PlanGraphRevision = approval.ID, s.LineChainSnapshot().Revision
	if _, _, err := s.PlanLineChainApproval(attempt, approval); err != nil {
		t.Fatalf("the line is still reserved: %v", err)
	}
}

func TestCountRunnableTasksLeavesOutWhatASwitchHolds(t *testing.T) {
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	for id, targets := range map[string][]string{"a": {"node-a"}, "b": {"node-b"}, "both": {"node-a", "node-b"}} {
		if err := s.CreateTask(model.Task{ID: id, Targets: targets, Status: model.TaskQueued, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetCutoff("node-a", &cutoff.Switch{Source: cutoff.SourceAPI}); err != nil {
		t.Fatal(err)
	}
	if all, run := s.CountWaitingTasks(""), s.CountRunnableTasks(""); all != 3 || run != 2 {
		t.Fatalf("waiting %d, runnable %d", all, run)
	}
	s.SetLeaseHold(func() bool { return true })
	if run := s.CountRunnableTasks(""); run != 0 {
		t.Fatalf("runnable under an outside hold: %d", run)
	}
	if leased, err := s.LeaseTasks("node-b", 3); err != nil || len(leased) != 0 {
		t.Fatalf("leased %v %v", leased, err)
	}
}
