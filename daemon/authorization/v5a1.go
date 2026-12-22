package authorization

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/judge"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

const V5A1LeaseTTL = 2 * time.Minute

// V5A1Service is the daemon-owned review and lease authority. No socket
// payload can provide a decision, capability, or lease; Review obtains the
// decision only from Runner and creates both bearer values itself.
type V5A1Service struct {
	Store  *state.Store
	Runner judge.Runner
	Now    func() time.Time
}

func NewV5A1(store *state.Store, runner judge.Runner) *V5A1Service {
	return &V5A1Service{Store: store, Runner: runner}
}

func (s *V5A1Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *V5A1Service) Review(ctx context.Context, input judge.Plan) (state.V5Grant, error) {
	if s == nil || s.Store == nil || s.Runner == nil {
		return state.V5Grant{}, fmt.Errorf("authorization: review authority unavailable")
	}
	plan, hash, err := judge.ValidatePlan(input)
	if err != nil {
		return state.V5Grant{}, err
	}
	sess, err := s.Store.GetSession(ctx, plan.SessionID)
	if err != nil {
		return state.V5Grant{}, fmt.Errorf("authorization: session *** %w", err)
	}
	task, err := s.Store.GetTask(ctx, plan.TaskID)
	if err != nil || task.SessionID != sess.ID {
		if err == nil {
			err = fmt.Errorf("task/session mismatch")
		}
		return state.V5Grant{}, fmt.Errorf("authorization: task *** %w", err)
	}
	turn, err := s.Store.GetTurn(ctx, plan.TurnID)
	if err != nil || turn.SessionID != sess.ID || turn.TaskID != task.ID || turn.Status != "open" {
		if err == nil {
			err = fmt.Errorf("turn relationship or status mismatch")
		}
		return state.V5Grant{}, fmt.Errorf("authorization: turn *** %w", err)
	}
	decision, err := s.Runner.Review(ctx, plan)
	if err != nil {
		return state.V5Grant{}, fmt.Errorf("authorization: judge unavailable: %w", err)
	}
	if err := judge.ValidateDecision(plan, decision); err != nil {
		return state.V5Grant{}, err
	}
	if decision.Verdict != judge.VerdictApproved {
		return state.V5Grant{}, fmt.Errorf("authorization: plan not approved: %s", decision.Verdict)
	}
	now := s.now()
	contentSum := sha256.Sum256([]byte(plan.Content))
	grant := state.V5Grant{
		ID:                 randomID("grant"),
		PlanHash:           hash,
		ContentHash:        hex.EncodeToString(contentSum[:]),
		SessionID:          plan.SessionID,
		TaskID:             plan.TaskID,
		TurnID:             plan.TurnID,
		RepositoryRealpath: plan.RepositoryRealpath,
		WorkingDirectory:   plan.WorkingDirectory,
		Scope:              plan.Scope,
		TargetPath:         plan.TargetPath,
		Operation:          judge.OperationWriteFile,
		RiskCeiling:        plan.RiskCeiling,
		CapabilityToken:    randomID("cap"),
		LeaseNonce:         randomID("lease"),
		JudgeID:            decision.JudgeID,
		Verdict:            decision.Verdict,
		Reason:             decision.Reason,
		Status:             "granted",
		CreatedAt:          now.UnixMilli(),
		ExpiresAt:          now.Add(V5A1LeaseTTL).UnixMilli(),
	}
	if err := s.Store.CreateV5Grant(ctx, grant); err != nil {
		return state.V5Grant{}, fmt.Errorf("authorization: persist grant: %w", err)
	}
	return grant, nil
}

func (s *V5A1Service) Authorize(ctx context.Context, match state.V5GrantMatch) (state.V5Grant, error) {
	if s == nil || s.Store == nil {
		return state.V5Grant{}, fmt.Errorf("authorization: authority unavailable")
	}
	if match.Operation != judge.OperationWriteFile {
		return state.V5Grant{}, fmt.Errorf("authorization: only WRITE_FILE is enabled")
	}
	return s.Store.ConsumeV5Grant(ctx, match, s.now().UnixMilli())
}

func randomID(prefix string) string {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("authorization: crypto/rand unavailable")
	}
	return prefix + "_" + hex.EncodeToString(raw[:])
}
