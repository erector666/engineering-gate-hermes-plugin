package authorization

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/judge"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

func TestV5A1ReviewCreatesDaemonGrantAndConsumesOnce(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	repo := t.TempDir()
	target := filepath.Join(repo, "out.txt")
	if err := store.CreateSession(ctx, state.Session{ID: "s"}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTask(ctx, state.Task{ID: "t", SessionID: "s"}); err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTurn(ctx, state.Turn{ID: "u", SessionID: "s", TaskID: "t"}); err != nil {
		t.Fatal(err)
	}
	plan := judge.Plan{ID: "p", SessionID: "s", TaskID: "t", TurnID: "u", RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, TargetPath: target, Operation: judge.OperationWriteFile, RiskCeiling: "R1", Content: "x"}
	auth := NewV5A1(store, judge.StaticRunner{Decision: judge.Decision{Verdict: judge.VerdictApproved, JudgeID: "judge-test", RiskCeiling: "R1", ApprovedPaths: []string{target}}})
	auth.Now = func() time.Time { return time.UnixMilli(1000) }
	grant, err := auth.Review(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	if grant.CapabilityToken == "" || grant.LeaseNonce == "" || grant.PlanHash == "" {
		t.Fatalf("daemon did not create complete grant: %+v", grant)
	}
	match := state.V5GrantMatch{PlanHash: grant.PlanHash, SessionID: grant.SessionID, TaskID: grant.TaskID, TurnID: grant.TurnID, RepositoryRealpath: grant.RepositoryRealpath, WorkingDirectory: grant.WorkingDirectory, Scope: grant.Scope, TargetPath: grant.TargetPath, Operation: grant.Operation, RiskCeiling: grant.RiskCeiling, CapabilityToken: grant.CapabilityToken, LeaseNonce: grant.LeaseNonce, Content: "x"}
	if _, err := auth.Authorize(ctx, match); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authorize(ctx, match); err == nil {
		t.Fatal("replayed lease was accepted")
	}
}

func TestV5A1RejectsWorkerVerdictAndMismatch(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	repo := t.TempDir()
	for _, err := range []error{
		store.CreateSession(ctx, state.Session{ID: "s"}),
		store.CreateTask(ctx, state.Task{ID: "t", SessionID: "s"}),
		store.OpenTurn(ctx, state.Turn{ID: "u", SessionID: "s", TaskID: "t"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	plan := judge.Plan{ID: "p", SessionID: "s", TaskID: "t", TurnID: "u", RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, TargetPath: filepath.Join(repo, "x"), Operation: judge.OperationWriteFile, RiskCeiling: "R1"}
	auth := NewV5A1(store, judge.StaticRunner{Decision: judge.Decision{Verdict: judge.VerdictRejected, JudgeID: "judge-test"}})
	if _, err := auth.Review(ctx, plan); err == nil {
		t.Fatal("worker/Judge rejection did not fail closed")
	}
}
