package shim

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

const daemonProtocolVersion = "1.0"

// SocketClient is the real Unix-socket client for the daemon authority. It
// never interprets liveness as authorization and fails closed on every wire
// mismatch or malformed response.
type SocketClient struct {
	SocketPath string
	Timeout    time.Duration
}

func NewSocketClient(socketPath string) *SocketClient {
	return &SocketClient{SocketPath: socketPath, Timeout: 5 * time.Second}
}

type wireRequest struct {
	Version   string          `json:"version"`
	RequestID string          `json:"request_id"`
	SessionID string          `json:"session_id"`
	TaskID    string          `json:"task_id"`
	TurnID    string          `json:"turn_id"`
	Op        string          `json:"op"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

type wireResponse struct {
	Version   string          `json:"version"`
	RequestID string          `json:"request_id"`
	Op        string          `json:"op"`
	OK        bool            `json:"ok"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Error     *wireError      `json:"error,omitempty"`
}

type wireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type wireGrant struct {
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

// ReviewPlan is the daemon-side review request. The caller supplies plan
// facts only; there is intentionally no verdict or authorization field.
type ReviewPlan struct {
	ID                 string   `json:"id"`
	SessionID          string   `json:"session_id"`
	TaskID             string   `json:"task_id"`
	TurnID             string   `json:"turn_id"`
	RepositoryRealpath string   `json:"repository_realpath"`
	WorkingDirectory   string   `json:"working_directory"`
	Scope              string   `json:"scope"`
	TargetPath         string   `json:"target_path"`
	Operation          string   `json:"operation"`
	RiskCeiling        string   `json:"risk_ceiling"`
	Content            string   `json:"content"`
	ApprovedPaths      []string `json:"approved_paths"`
}

func (c *SocketClient) Authorize(ctx context.Context, req *MutationRequest, canonicalScope, canonicalPath string) (*Grant, error) {
	if req == nil || req.Operation != OpWriteFile {
		return nil, fmt.Errorf("socket authority accepts only WRITE_FILE")
	}
	for name, value := range map[string]string{
		"plan_hash": req.PlanHash, "lease_nonce": req.LeaseNonce, "risk": req.Risk,
		"repository_realpath": req.RepositoryRealpath, "working_directory": req.WorkingDirectory,
		"content_hash": req.ContentHash,
	} {
		if value == "" {
			return nil, fmt.Errorf("missing %s binding", name)
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"plan_hash": req.PlanHash, "session_id": req.SessionID, "task_id": req.TaskID,
		"turn_id": req.TurnID, "repository_realpath": req.RepositoryRealpath,
		"working_directory": req.WorkingDirectory, "scope": canonicalScope,
		"target_path": canonicalPath, "operation": string(req.Operation),
		"risk_ceiling": req.Risk, "capability_token": req.Capability,
		"lease_nonce":  req.LeaseNonce,
		"content_hash": req.ContentHash,
	})
	return c.callGrant(ctx, wireRequest{
		Version: daemonProtocolVersion, RequestID: req.RequestID, SessionID: req.SessionID,
		TaskID: req.TaskID, TurnID: req.TurnID, Op: "mutation.authorize", Payload: payload,
	})
}

// Review requests daemon-side Judge review and returns the daemon-created
// grant. No decision field is accepted in this request.
func (c *SocketClient) Review(ctx context.Context, plan ReviewPlan) (*Grant, error) {
	payload, _ := json.Marshal(map[string]any{"plan": plan})
	return c.callGrant(ctx, wireRequest{
		Version: daemonProtocolVersion, RequestID: plan.ID, SessionID: plan.SessionID,
		TaskID: plan.TaskID, TurnID: plan.TurnID, Op: "plan.review", Payload: payload,
	})
}

func (c *SocketClient) callGrant(ctx context.Context, req wireRequest) (*Grant, error) {
	if c == nil || c.SocketPath == "" {
		return nil, fmt.Errorf("daemon socket is unavailable")
	}
	data, err := json.Marshal(req)
	if err != nil || len(data) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("invalid daemon request")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("daemon unavailable: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(data); err != nil {
		return nil, fmt.Errorf("daemon request failed: %w", err)
	}
	if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closeWriter.CloseWrite()
	}
	responseBytes, err := io.ReadAll(io.LimitReader(conn, MaxEnvelopeBytes+1))
	if err != nil || len(responseBytes) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("invalid daemon response")
	}
	var resp wireResponse
	if err := json.Unmarshal(responseBytes, &resp); err != nil {
		return nil, fmt.Errorf("malformed daemon response")
	}
	if resp.Version != daemonProtocolVersion || resp.RequestID != req.RequestID || resp.Op != req.Op {
		return nil, fmt.Errorf("daemon response binding mismatch")
	}
	if !resp.OK {
		if resp.Error != nil {
			return nil, fmt.Errorf("daemon denied request: %s", resp.Error.Code)
		}
		return nil, fmt.Errorf("daemon denied request")
	}
	var wg wireGrant
	if err := json.Unmarshal(resp.Payload, &wg); err != nil || !wg.Authorized {
		return nil, fmt.Errorf("malformed daemon grant")
	}
	for name, value := range map[string]string{
		"plan_hash": wg.PlanHash, "content_hash": wg.ContentHash, "session_id": wg.SessionID,
		"task_id": wg.TaskID, "turn_id": wg.TurnID, "repository_realpath": wg.RepositoryRealpath,
		"working_directory": wg.WorkingDirectory, "scope": wg.Scope, "target_path": wg.TargetPath,
		"operation": wg.Operation, "risk_ceiling": wg.RiskCeiling, "capability_token": wg.CapabilityToken,
		"lease_nonce": wg.LeaseNonce, "judge_id": wg.JudgeID, "verdict": wg.Verdict,
	} {
		if value == "" {
			return nil, fmt.Errorf("malformed daemon grant: missing %s", name)
		}
	}
	if wg.ExpiresAt <= time.Now().UnixMilli() {
		return nil, fmt.Errorf("malformed daemon grant: invalid expiry")
	}
	return &Grant{
		Authorized: wg.Authorized, Version: ShimVersion, RequestID: req.RequestID,
		SessionID: wg.SessionID, TaskID: wg.TaskID, TurnID: wg.TurnID,
		Operation: Operation(wg.Operation), Capability: wg.CapabilityToken,
		PlanHash: wg.PlanHash, LeaseNonce: wg.LeaseNonce, Risk: wg.RiskCeiling, ContentHash: wg.ContentHash,
		RepositoryRealpath: wg.RepositoryRealpath, WorkingDirectory: wg.WorkingDirectory,
		Scope: wg.Scope, Path: wg.TargetPath, ExpiresAt: wg.ExpiresAt,
	}, nil
}
