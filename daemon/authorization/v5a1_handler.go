package authorization

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/judge"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/state"
)

// V5A1Handler is the production socket boundary for the isolated slice.
// Authority creation is reachable only through Review, which invokes the
// daemon-owned Runner. There is intentionally no decision/lease setter op.
type V5A1Handler struct {
	service *V5A1Service
}

func NewV5A1Handler(service *V5A1Service) *V5A1Handler {
	return &V5A1Handler{service: service}
}

func (h *V5A1Handler) Handle(ctx context.Context, req *protocol.Request) *protocol.Response {
	if req == nil {
		return protocol.ErrorResponse(&protocol.Request{}, protocol.NewError(protocol.ErrCodeInternal, "internal server error"))
	}
	switch req.Op {
	case protocol.OpPing:
		return h.ping(req)
	case protocol.OpPlanReview:
		return h.review(ctx, req)
	case protocol.OpMutationAuthorize:
		return h.authorize(ctx, req)
	default:
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "operation denied by v5a1 policy"))
	}
}

func (h *V5A1Handler) ping(req *protocol.Request) *protocol.Response {
	resp, err := protocol.OKResponse(req, map[string]any{"alive": true, "authorization": "v5a1"})
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, "internal server error"))
	}
	return resp
}

type reviewPayload struct {
	Plan judge.Plan `json:"plan"`
}

type authorizePayload struct {
	PlanHash           string `json:"plan_hash"`
	SessionID          string `json:"session_id"`
	TaskID             string `json:"task_id"`
	TurnID             string `json:"turn_id"`
	RepositoryRealpath string `json:"repository_realpath"`
	WorkingDirectory   string `json:"working_directory"`
	Scope              string `json:"scope"`
	TargetPath         string `json:"target_path"`
	Operation          string `json:"operation"`
	RiskCeiling        string `json:"risk_ceiling"`
	CapabilityToken    string `json:"capability_token"`
	LeaseNonce         string `json:"lease_nonce"`
	Content            string `json:"content"`
}

type grantResponse struct {
	Authorized         bool   `json:"authorized"`
	PlanHash           string `json:"plan_hash"`
	ContentHash        string `json:"content_hash"`
	SessionID          string `json:"session_id"`
	TaskID             string `json:"task_id"`
	TurnID             string `json:"turn_id"`
	RepositoryRealpath string `json:"repository_realpath"`
	WorkingDirectory   string `json:"working_directory"`
	Scope              string `json:"scope"`
	TargetPath         string `json:"target_path"`
	Operation          string `json:"operation"`
	RiskCeiling        string `json:"risk_ceiling"`
	CapabilityToken    string `json:"capability_token"`
	LeaseNonce         string `json:"lease_nonce"`
	ExpiresAt          int64  `json:"expires_at"`
	JudgeID            string `json:"judge_id"`
	Verdict            string `json:"verdict"`
}

func (h *V5A1Handler) review(ctx context.Context, req *protocol.Request) *protocol.Response {
	var payload reviewPayload
	if err := decodeStrict(req.Payload, &payload); err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInvalidRequest, "malformed review payload"))
	}
	if payload.Plan.SessionID != req.SessionID || payload.Plan.TaskID != req.TaskID || payload.Plan.TurnID != req.TurnID {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "envelope binding mismatch"))
	}
	grant, err := h.service.Review(ctx, payload.Plan)
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "plan review denied"))
	}
	return h.grantOK(req, grant)
}

func (h *V5A1Handler) authorize(ctx context.Context, req *protocol.Request) *protocol.Response {
	var payload authorizePayload
	if err := decodeStrict(req.Payload, &payload); err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInvalidRequest, "malformed authorization payload"))
	}
	if payload.SessionID != req.SessionID || payload.TaskID != req.TaskID || payload.TurnID != req.TurnID {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "envelope binding mismatch"))
	}
	grant, err := h.service.Authorize(ctx, state.V5GrantMatch{
		PlanHash: payload.PlanHash, SessionID: payload.SessionID, TaskID: payload.TaskID,
		TurnID: payload.TurnID, RepositoryRealpath: payload.RepositoryRealpath,
		WorkingDirectory: payload.WorkingDirectory, Scope: payload.Scope,
		TargetPath: payload.TargetPath, Operation: payload.Operation,
		RiskCeiling: payload.RiskCeiling, CapabilityToken: payload.CapabilityToken,
		LeaseNonce: payload.LeaseNonce, Content: payload.Content,
	})
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeUnauthorized, "mutation authorization denied"))
	}
	return h.grantOK(req, grant)
}

func (h *V5A1Handler) grantOK(req *protocol.Request, grant state.V5Grant) *protocol.Response {
	resp, err := protocol.OKResponse(req, grantResponse{
		Authorized: true, PlanHash: grant.PlanHash, ContentHash: grant.ContentHash, SessionID: grant.SessionID,
		TaskID: grant.TaskID, TurnID: grant.TurnID,
		RepositoryRealpath: grant.RepositoryRealpath, WorkingDirectory: grant.WorkingDirectory,
		Scope: grant.Scope, TargetPath: grant.TargetPath, Operation: grant.Operation,
		RiskCeiling: grant.RiskCeiling, CapabilityToken: grant.CapabilityToken,
		LeaseNonce: grant.LeaseNonce, ExpiresAt: grant.ExpiresAt,
		JudgeID: grant.JudgeID, Verdict: grant.Verdict,
	})
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, "internal server error"))
	}
	return resp
}
