package authorization

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

const (
	sessionID = "sess-1"
	taskID    = "task-1"
	turnID    = "turn-1"
)

type fixture struct {
	svc          *Service
	now          time.Time
	token, nonce string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	store, err := state.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.CreateSession(ctx, state.Session{ID: sessionID}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTask(ctx, state.Task{ID: taskID, SessionID: sessionID}); err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTurn(ctx, state.Turn{ID: turnID, SessionID: sessionID, TaskID: taskID}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	svc := New(store)
	svc.Now = func() time.Time { return now }
	return fixture{svc: svc, now: now}
}

func (f *fixture) grant(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	decision, err := f.svc.RecordJudge(ctx, JudgeInput{ID: "decision-1", SessionID: sessionID, TaskID: taskID, TurnID: turnID, Verdict: "APPROVED", Risk: "R1", JudgeID: "trusted-judge"})
	if err != nil {
		t.Fatal(err)
	}
	capability, err := f.svc.DeclareCapability(ctx, CapabilityInput{ID: "capability-1", SessionID: sessionID, Name: "file mutation", AllowedOps: []protocol.Operation{protocol.OpMutationRecord}})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := f.svc.GrantLease(ctx, LeaseInput{ID: "lease-1", SessionID: sessionID, TaskID: taskID, TurnID: turnID, DecisionID: decision.ID, Scope: "/workspace", GrantedBy: "trusted-judge", ExpiresAt: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.token, f.nonce = capability.Token, lease.Nonce
}

func mutation(id, token, nonce, scope string) MutationInput {
	return MutationInput{ID: id, SessionID: sessionID, TaskID: taskID, TurnID: turnID, Operation: protocol.OpMutationRecord, CapabilityToken: token, LeaseNonce: nonce, Scope: scope, Target: "/workspace/file.txt", Risk: "R1"}
}

func TestTrustedPathAuthorizesExactlyOneMutation(t *testing.T) {
	f := newFixture(t)
	f.grant(t)
	ctx := context.Background()
	result, err := f.svc.AuthorizeMutation(ctx, mutation("mutation-1", f.token, f.nonce, "/workspace"))
	if err != nil {
		t.Fatal(err)
	}
	if result.LeaseID == "" || result.Nonce == "" || result.Status != "authorized" {
		t.Fatalf("missing authorization record: %+v", result)
	}
	if _, err := f.svc.AuthorizeMutation(ctx, mutation("mutation-2", f.token, f.nonce, "/workspace")); err == nil {
		t.Fatal("replayed lease was accepted")
	}
}

func TestRejectedJudgeCannotGrantLease(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	decision, err := f.svc.RecordJudge(ctx, JudgeInput{ID: "decision-rejected", SessionID: sessionID, TaskID: taskID, TurnID: turnID, Verdict: "REJECTED", Risk: "R1", JudgeID: "trusted-judge"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.GrantLease(ctx, LeaseInput{ID: "lease-rejected", SessionID: sessionID, TaskID: taskID, TurnID: turnID, DecisionID: decision.ID, Scope: "/workspace", GrantedBy: "trusted-judge", ExpiresAt: f.now.Add(time.Hour)}); err == nil {
		t.Fatal("rejected Judge decision minted a lease")
	}
}

func TestAuthorizationRejectsScopeCapabilityAndR4(t *testing.T) {
	f := newFixture(t)
	f.grant(t)
	ctx := context.Background()
	if _, err := f.svc.AuthorizeMutation(ctx, mutation("wrong-scope", f.token, f.nonce, "/other")); err == nil {
		t.Fatal("wrong scope was accepted")
	}
	if _, err := f.svc.AuthorizeMutation(ctx, mutation("wrong-cap", "cap_missing", f.nonce, "/workspace")); err == nil {
		t.Fatal("wrong capability was accepted")
	}
	r4 := mutation("r4", f.token, f.nonce, "/workspace")
	r4.Risk = "R4"
	if _, err := f.svc.AuthorizeMutation(ctx, r4); err == nil {
		t.Fatal("R4 mutation was accepted")
	}
}

func TestExpiredAndRevokedLeasesFailClosed(t *testing.T) {
	f := newFixture(t)
	f.grant(t)
	f.svc.Now = func() time.Time { return f.now.Add(2 * time.Hour) }
	if _, err := f.svc.AuthorizeMutation(context.Background(), mutation("expired", f.token, f.nonce, "/workspace")); err == nil {
		t.Fatal("expired lease was accepted")
	}
	g := newFixture(t)
	g.grant(t)
	if err := g.svc.RevokeLease(context.Background(), g.nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.AuthorizeMutation(context.Background(), mutation("revoked", g.token, g.nonce, "/workspace")); err == nil {
		t.Fatal("revoked lease was accepted")
	}
}

func TestConcurrentLeaseConsumptionIsSingleUse(t *testing.T) {
	f := newFixture(t)
	f.grant(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.svc.AuthorizeMutation(ctx, mutation("concurrent-"+string(rune('a'+i)), f.token, f.nonce, "/workspace")); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("expected exactly one successful consumer, got %d", successes)
	}
}

func TestStrictInputsRejectSelfIssuedAuthorityShape(t *testing.T) {
	f := newFixture(t)
	if _, err := f.svc.RecordJudge(context.Background(), JudgeInput{ID: "decision-bad", SessionID: sessionID, TaskID: taskID, TurnID: turnID, Verdict: "APPROVED!", Risk: "R1", JudgeID: "trusted-judge"}); err == nil {
		t.Fatal("near-miss verdict was accepted")
	}
	if _, err := f.svc.DeclareCapability(context.Background(), CapabilityInput{ID: "cap-ping", SessionID: sessionID, Name: "ping", AllowedOps: []protocol.Operation{protocol.OpPing}}); err == nil {
		t.Fatal("ping capability was accepted as a mutation capability")
	}
}
