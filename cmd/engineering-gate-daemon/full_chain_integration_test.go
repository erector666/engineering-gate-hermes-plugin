package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/authorization"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/judge"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/server"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
	"github.com/erector666/engineering-gate-hermes-plugin/shim"
)

func TestMain(m *testing.M) {
	if os.Getenv("ENGINEERING_GATE_JUDGE_HELPER") == "1" {
		var plan judge.Plan
		if json.NewDecoder(os.Stdin).Decode(&plan) != nil {
			os.Exit(2)
		}
		_ = json.NewEncoder(os.Stdout).Encode(judge.Decision{
			Verdict: judge.VerdictApproved, JudgeID: "integration-judge",
			Reason: "bounded test decision", RiskCeiling: plan.RiskCeiling,
			ApprovedPaths: []string{plan.TargetPath},
		})
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestV5A1FullChainSocketToFileExecutor(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	target := filepath.Join(repo, "exact.txt")
	socketPath := filepath.Join(t.TempDir(), "gate.sock")
	store, err := state.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, err := range []error{
		store.CreateSession(ctx, state.Session{ID: "session-1"}),
		store.CreateTask(ctx, state.Task{ID: "task-1", SessionID: "session-1"}),
		store.OpenTurn(ctx, state.Turn{ID: "turn-1", SessionID: "session-1", TaskID: "task-1"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	runner := judge.DirectRunner{Command: os.Args[0], Timeout: 2 * time.Second}
	authz := authorization.NewV5A1(store, runner)
	srv, err := server.New(server.Config{SocketPath: socketPath, Handler: authorization.NewV5A1Handler(authz)})
	if err != nil {
		t.Fatal(err)
	}
	oldHelper := os.Getenv("ENGINEERING_GATE_JUDGE_HELPER")
	if err := os.Setenv("ENGINEERING_GATE_JUDGE_HELPER", "1"); err != nil {
		t.Fatal(err)
	}
	defer os.Setenv("ENGINEERING_GATE_JUDGE_HELPER", oldHelper)
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ctx) }()
	defer func() { _ = srv.Close(); <-serveDone }()
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket did not appear")
		}
		time.Sleep(time.Millisecond)
	}
	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("socket mode = %o, want 0600", got)
	}

	content := "exact content\n"
	plan := shim.ReviewPlan{ID: "plan-1", SessionID: "session-1", TaskID: "task-1", TurnID: "turn-1", RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, TargetPath: target, Operation: string(shim.OpWriteFile), RiskCeiling: "R1", Content: content}
	client := shim.NewSocketClient(socketPath)
	grant, err := client.Review(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	hashContent := func(value string) string { sum := sha256.Sum256([]byte(value)); return hex.EncodeToString(sum[:]) }
	req := &shim.MutationRequest{Version: shim.ShimVersion, RequestID: "request-1", SessionID: plan.SessionID, TaskID: plan.TaskID, TurnID: plan.TurnID, Operation: shim.OpWriteFile, Capability: grant.Capability, PlanHash: grant.PlanHash, LeaseNonce: grant.LeaseNonce, Risk: grant.Risk, ContentHash: hashContent(content), RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, Path: target, Spec: &shim.Spec{WriteFile: &shim.WriteFileSpec{Content: []byte(content)}}}
	gate := shim.NewShim(client, shim.NewFileExecutor())
	if _, err := gate.Mutate(ctx, req); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Fatalf("content = %q, want %q", data, content)
	}

	if _, err := gate.Mutate(ctx, req); err == nil {
		t.Fatal("replay was accepted")
	}
	changed := *req
	changed.RequestID = "request-changed"
	changed.PlanHash = grant.PlanHash + "changed"
	changed.ContentHash = hashContent("changed content\n")
	changed.Spec = &shim.Spec{WriteFile: &shim.WriteFileSpec{Content: []byte("changed content\n")}}
	if _, err := gate.Mutate(ctx, &changed); err == nil {
		t.Fatal("changed-content plan hash was accepted")
	}

	grant2, err := client.Review(ctx, shim.ReviewPlan{ID: "plan-2", SessionID: plan.SessionID, TaskID: plan.TaskID, TurnID: plan.TurnID, RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, TargetPath: filepath.Join(repo, "second.txt"), Operation: string(shim.OpWriteFile), RiskCeiling: "R1", Content: "second"})
	if err != nil {
		t.Fatal(err)
	}
	authz.Now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	expired := &shim.MutationRequest{Version: shim.ShimVersion, RequestID: "request-expired", SessionID: plan.SessionID, TaskID: plan.TaskID, TurnID: plan.TurnID, Operation: shim.OpWriteFile, Capability: grant2.Capability, PlanHash: grant2.PlanHash, LeaseNonce: grant2.LeaseNonce, Risk: grant2.Risk, ContentHash: hashContent("second"), RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo, Path: grant2.Path, Spec: &shim.Spec{WriteFile: &shim.WriteFileSpec{Content: []byte("second")}}}
	if _, err := gate.Mutate(ctx, expired); err == nil {
		t.Fatal("expired grant was accepted")
	}
	nonWrite := *req
	nonWrite.RequestID = "request-non-write"
	nonWrite.Operation = shim.OpPatchFile
	nonWrite.Spec = &shim.Spec{PatchFile: &shim.PatchFileSpec{Hunks: []shim.Hunk{{StartLine: 1, Lines: []string{"x"}}}}}
	if _, err := gate.Mutate(ctx, &nonWrite); err == nil {
		t.Fatal("non-WRITE_FILE operation was accepted")
	}
}
