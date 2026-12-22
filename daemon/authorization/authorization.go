package authorization

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

const (
	MaxIDLen       = 256
	MaxScopeLen    = 4096
	MaxTargetLen   = 4096
	MaxReasonLen   = 4096
	MaxEvidenceLen = 64 * 1024
)

// Service is the trusted in-process authority boundary. It is intentionally
// not a protocol Handler: an untrusted socket peer cannot call these methods
// until a later server integration explicitly injects this service.
type Service struct {
	Store *state.Store
	Now   func() time.Time
}

func New(store *state.Store) *Service { return &Service{Store: store} }

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

type JudgeInput struct {
	ID, SessionID, TaskID, TurnID            string
	Verdict, Risk, JudgeID, Reason, Evidence string
}

type CapabilityInput struct {
	ID, SessionID, Name string
	AllowedOps          []protocol.Operation
	Metadata            string
}

type LeaseInput struct {
	ID, SessionID, TaskID, TurnID, DecisionID string
	Scope, GrantedBy                          string
	ExpiresAt                                 time.Time
}

type MutationInput struct {
	ID, SessionID, TaskID, TurnID                    string
	Operation                                        protocol.Operation
	CapabilityToken, LeaseNonce, Scope, Target, Risk string
}

func (s *Service) RecordJudge(ctx context.Context, in JudgeInput) (*state.TrustedJudgeDecision, error) {
	if err := validateIDs(in.ID, in.SessionID, in.TaskID, in.TurnID); err != nil {
		return nil, err
	}
	if in.Verdict != "APPROVED" && in.Verdict != "REJECTED" && in.Verdict != "NEEDS_CLARIFICATION" {
		return nil, fmt.Errorf("authorization: invalid verdict")
	}
	if !validRisk(in.Risk) {
		return nil, fmt.Errorf("authorization: invalid risk")
	}
	if !bounded(in.JudgeID, MaxIDLen) {
		return nil, fmt.Errorf("authorization: invalid judge id")
	}
	if len(in.Reason) > MaxReasonLen || len(in.Evidence) > MaxEvidenceLen {
		return nil, fmt.Errorf("authorization: judge field exceeds bound")
	}
	if in.Evidence == "" {
		in.Evidence = "[]"
	}
	if !json.Valid([]byte(in.Evidence)) {
		return nil, fmt.Errorf("authorization: evidence must be JSON")
	}
	approved := in.Verdict == "APPROVED"
	if approved && in.Risk == "R4" {
		return nil, fmt.Errorf("authorization: R4 decision cannot approve")
	}
	status := "rejected"
	if approved {
		status = "approved"
	}
	return s.Store.RecordTrustedJudgeDecision(ctx, state.TrustedJudgeDecision{
		ID: in.ID, SessionID: in.SessionID, TaskID: in.TaskID, TurnID: in.TurnID,
		Status: status, Verdict: in.Verdict, Approved: approved, Risk: in.Risk,
		JudgeID: in.JudgeID, Reason: in.Reason, Evidence: in.Evidence,
	})
}

func (s *Service) DeclareCapability(ctx context.Context, in CapabilityInput) (*state.TrustedCapability, error) {
	if err := validateIDs(in.ID, in.SessionID, in.Name); err != nil {
		return nil, err
	}
	if len(in.AllowedOps) == 0 || len(in.AllowedOps) > 64 {
		return nil, fmt.Errorf("authorization: invalid capability operation list")
	}
	allowed := make([]string, 0, len(in.AllowedOps))
	for _, op := range in.AllowedOps {
		if !op.Valid() || op == protocol.OpPing {
			return nil, fmt.Errorf("authorization: invalid capability operation %q", op)
		}
		allowed = append(allowed, string(op))
	}
	if len(in.Metadata) > MaxEvidenceLen {
		return nil, fmt.Errorf("authorization: capability metadata exceeds bound")
	}
	if in.Metadata == "" {
		in.Metadata = "{}"
	}
	if !json.Valid([]byte(in.Metadata)) {
		return nil, fmt.Errorf("authorization: capability metadata must be JSON")
	}
	return s.Store.RecordTrustedCapability(ctx, state.TrustedCapability{ID: in.ID, SessionID: in.SessionID, Name: in.Name, AllowedOps: allowed, Metadata: in.Metadata})
}

func (s *Service) GrantLease(ctx context.Context, in LeaseInput) (*state.TrustedLease, error) {
	if err := validateIDs(in.ID, in.SessionID, in.TaskID, in.TurnID, in.DecisionID); err != nil {
		return nil, err
	}
	if !bounded(in.Scope, MaxScopeLen) || !bounded(in.GrantedBy, MaxIDLen) {
		return nil, fmt.Errorf("authorization: invalid lease binding")
	}
	if !in.ExpiresAt.After(s.now()) {
		return nil, fmt.Errorf("authorization: lease must expire in the future")
	}
	return s.Store.GrantTrustedLease(ctx, state.TrustedLease{
		ID: in.ID, SessionID: in.SessionID, TaskID: in.TaskID, TurnID: in.TurnID,
		DecisionID: in.DecisionID, Scope: in.Scope, GrantedBy: in.GrantedBy,
		ExpiresAt: in.ExpiresAt.UnixMilli(),
	})
}

func (s *Service) RevokeLease(ctx context.Context, nonce string) error {
	if !bounded(nonce, MaxIDLen) {
		return fmt.Errorf("authorization: invalid lease nonce")
	}
	return s.Store.RevokeTrustedLease(ctx, nonce, s.now().UnixMilli())
}

func (s *Service) AuthorizeMutation(ctx context.Context, in MutationInput) (*state.AuthorizedMutation, error) {
	return nil, fmt.Errorf("authorization: legacy mutation path disabled; use V5A1")
}

func validateIDs(values ...string) error {
	for _, value := range values {
		if !bounded(value, MaxIDLen) {
			return fmt.Errorf("authorization: missing or oversized identity")
		}
	}
	return nil
}

func bounded(value string, max int) bool {
	return value != "" && len(value) <= max && strings.TrimSpace(value) == value
}

func validRisk(risk string) bool {
	return risk == "R0" || risk == "R1" || risk == "R2" || risk == "R3" || risk == "R4"
}
