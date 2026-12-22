// Package protocol defines the wire format spoken by the Engineering Gate
// daemon.
//
// Threat model: the plugin process (and the agent it hosts) is treated as
// potentially adversarial. The daemon is the trusted authorization authority.
// To keep the attack surface small, the protocol:
//
//   - pins an explicit protocol version and rejects mismatches,
//   - enforces a hard byte bound on every request and response envelope,
//   - requires a unique request ID and session/task/turn binding fields on
//     every request,
//   - permits only an explicit set of enumerated operations (there is
//     deliberately no generic "execute"/"run"/"shell"/"eval" operation), and
//   - returns structured, machine-readable errors rather than bare strings.
package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// ProtocolVersion is the version of the wire protocol implemented by this
// package. It is deliberately independent of the product version (see the
// repository-root VERSION file) so that the two can evolve separately: a
// peer must check both.
const ProtocolVersion = "1.0"

// MaxEnvelopeBytes is the hard upper bound on the size of any serialized
// request or response envelope. Peers MUST reject anything larger before
// attempting to decode it.
const MaxEnvelopeBytes = 1 << 20 // 1 MiB

// MaxIDLen bounds the length of request/session/task/turn identifiers and
// free-text labels carried in the envelope. Long identifiers are a common
// vector for log injection and unbounded allocation.
const MaxIDLen = 256

// Operation names an explicit, enumerated operation the daemon will perform.
// The set is closed: there is intentionally no generic "execute", "run",
// "shell", or "eval" operation that would let the plugin hand arbitrary
// commands to the daemon. Every side effect goes through a narrowly named
// operation with its own payload contract.
type Operation string

const (
	// Liveness.
	OpPing Operation = "ping"

	// Session lifecycle.
	OpSessionCreate Operation = "session.create"
	OpSessionGet    Operation = "session.get"
	OpSessionClose  Operation = "session.close"

	// Task lifecycle (a task belongs to a session).
	OpTaskCreate Operation = "task.create"
	OpTaskGet    Operation = "task.get"
	OpTaskUpdate Operation = "task.update"

	// Turn lifecycle (a turn belongs to a task).
	OpTurnOpen  Operation = "turn.open"
	OpTurnClose Operation = "turn.close"
	OpTurnGet   Operation = "turn.get"

	// Planning.
	OpPlanPut Operation = "plan.put"
	OpPlanGet Operation = "plan.get"
	// V5-A1 trusted plan review and mutation authorization.
	OpPlanReview        Operation = "plan.review"
	OpMutationAuthorize Operation = "mutation.authorize"

	// Adversarial judge decisions.
	OpJudgeDecisionRecord Operation = "judge.decision.record"
	OpJudgeDecisionGet    Operation = "judge.decision.get"

	// Approval leases (time-boxed authorization grants).
	OpLeaseAcquire Operation = "lease.acquire"
	OpLeaseRelease Operation = "lease.release"
	OpLeaseGet     Operation = "lease.get"

	// Capability declaration (what a session is allowed to do).
	OpCapabilityDeclare Operation = "capability.declare"
	OpCapabilityGet     Operation = "capability.get"

	// Mutation requests and their results (record-only; the daemon never
	// performs the mutation itself).
	OpMutationRecord Operation = "mutation.record"
	OpMutationResult Operation = "mutation.result"

	// Evidence (pre/post-mutation observations).
	OpEvidenceAdd Operation = "evidence.add"
	OpEvidenceGet Operation = "evidence.get"

	// Verification runs (post-build judge loops).
	OpVerificationRecord Operation = "verification.record"
	OpVerificationGet    Operation = "verification.get"

	// Blocks (permanent or temporary denials).
	OpBlockSet   Operation = "block.set"
	OpBlockGet   Operation = "block.get"
	OpBlockClear Operation = "block.clear"

	// Locks / conflicts (concurrent mutation prevention).
	OpLockAcquire Operation = "lock.acquire"
	OpLockRelease Operation = "lock.release"
	OpLockGet     Operation = "lock.get"

	// Audit trail (append-only).
	OpAuditRecord Operation = "audit.record"
	OpAuditQuery  Operation = "audit.query"
)

// validOps is the closed set of operations the daemon accepts. Adding an
// operation requires a schema and payload contract decision, never a one-off
// escape hatch.
var validOps = map[Operation]struct{}{
	OpPing: {},

	OpSessionCreate: {}, OpSessionGet: {}, OpSessionClose: {},

	OpTaskCreate: {}, OpTaskGet: {}, OpTaskUpdate: {},

	OpTurnOpen: {}, OpTurnClose: {}, OpTurnGet: {},

	OpPlanPut: {}, OpPlanGet: {}, OpPlanReview: {},

	OpJudgeDecisionRecord: {}, OpJudgeDecisionGet: {},

	OpLeaseAcquire: {}, OpLeaseRelease: {}, OpLeaseGet: {},

	OpCapabilityDeclare: {}, OpCapabilityGet: {},

	OpMutationRecord: {}, OpMutationResult: {}, OpMutationAuthorize: {},

	OpEvidenceAdd: {}, OpEvidenceGet: {},

	OpVerificationRecord: {}, OpVerificationGet: {},

	OpBlockSet: {}, OpBlockGet: {}, OpBlockClear: {},

	OpLockAcquire: {}, OpLockRelease: {}, OpLockGet: {},

	OpAuditRecord: {}, OpAuditQuery: {},
}

// Valid reports whether op is one of the enumerated operations.
func (o Operation) Valid() bool {
	_, ok := validOps[o]
	return ok
}

// taskScoped lists operations that MUST be bound to an existing task.
var taskScoped = map[Operation]struct{}{
	OpTaskGet: {}, OpTaskUpdate: {},
	OpTurnOpen: {}, OpTurnClose: {}, OpTurnGet: {},
	OpPlanPut: {}, OpPlanGet: {}, OpPlanReview: {},
	OpJudgeDecisionRecord: {}, OpJudgeDecisionGet: {},
	OpLeaseAcquire: {}, OpLeaseRelease: {}, OpLeaseGet: {},
	OpMutationRecord: {}, OpMutationResult: {},
	OpEvidenceAdd: {}, OpEvidenceGet: {},
	OpVerificationRecord: {}, OpVerificationGet: {},
	OpBlockSet: {}, OpBlockGet: {}, OpBlockClear: {},
	OpLockAcquire: {}, OpLockRelease: {}, OpLockGet: {},
	OpAuditRecord: {}, OpAuditQuery: {},
}

// turnScoped lists operations that MUST be bound to an open turn.
var turnScoped = map[Operation]struct{}{
	OpTurnClose: {}, OpTurnGet: {},
	OpJudgeDecisionRecord: {},
	OpLeaseAcquire:        {}, OpLeaseRelease: {},
	OpMutationRecord: {}, OpMutationResult: {}, OpMutationAuthorize: {},
	OpVerificationRecord: {},
	OpAuditRecord:        {},
}

// RequiresTask reports whether op must carry a TaskID.
func (o Operation) RequiresTask() bool {
	_, ok := taskScoped[o]
	return ok
}

// RequiresTurn reports whether op must carry a TurnID.
func (o Operation) RequiresTurn() bool {
	_, ok := turnScoped[o]
	return ok
}

// RequiresSession reports whether op must carry a SessionID. Every operation
// except the bootstrap (session.create) and liveness ping is session-bound.
func (o Operation) RequiresSession() bool {
	return o != OpPing && o != OpSessionCreate
}

// Request is the inbound envelope from a peer. Payload is kept as raw JSON so
// the operation-specific decoder can be chosen after the operation enum has
// been validated, and so a peer can never smuggle non-JSON through.
type Request struct {
	Version   string          `json:"version"`
	RequestID string          `json:"request_id"`
	SessionID string          `json:"session_id"`
	TaskID    string          `json:"task_id"`
	TurnID    string          `json:"turn_id"`
	Op        Operation       `json:"op"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// Validate checks envelope invariants. It returns a structured *Error that is
// safe to echo back to the (potentially adversarial) peer.
func (r *Request) Validate() error {
	if r.Version == "" {
		return NewError(ErrCodeInvalidRequest, "missing field: version")
	}
	if r.Version != ProtocolVersion {
		return NewErrorf(ErrCodeProtocol, "unsupported protocol version %q (daemon speaks %q)", r.Version, ProtocolVersion)
	}
	if r.RequestID == "" {
		return NewError(ErrCodeInvalidRequest, "missing field: request_id")
	}
	if len(r.RequestID) > MaxIDLen {
		return NewErrorf(ErrCodeInvalidRequest, "request_id exceeds %d bytes", MaxIDLen)
	}
	if r.Op == "" {
		return NewError(ErrCodeInvalidRequest, "missing field: op")
	}
	if !r.Op.Valid() {
		return NewErrorf(ErrCodeUnknownOp, "unknown operation %q", string(r.Op))
	}
	if r.Op.RequiresSession() && r.SessionID == "" {
		return NewErrorf(ErrCodeInvalidRequest, "operation %q requires session_id", string(r.Op))
	}
	if len(r.SessionID) > MaxIDLen || len(r.TaskID) > MaxIDLen || len(r.TurnID) > MaxIDLen {
		return NewErrorf(ErrCodeInvalidRequest, "identifier exceeds %d bytes", MaxIDLen)
	}
	if r.Op.RequiresTask() && r.TaskID == "" {
		return NewErrorf(ErrCodeInvalidRequest, "operation %q requires task_id", string(r.Op))
	}
	if r.Op.RequiresTurn() && r.TurnID == "" {
		return NewErrorf(ErrCodeInvalidRequest, "operation %q requires turn_id", string(r.Op))
	}
	return nil
}

// Response is the outbound envelope. Exactly one of Payload or Error is
// populated, matching OK.
type Response struct {
	Version   string          `json:"version"`
	RequestID string          `json:"request_id"`
	Op        Operation       `json:"op"`
	OK        bool            `json:"ok"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Error     *Error          `json:"error,omitempty"`
}

// OKResponse builds a successful response bound to req, marshalling payload.
func OKResponse(req *Request, payload any) (*Response, error) {
	resp := &Response{
		Version:   ProtocolVersion,
		RequestID: req.RequestID,
		Op:        req.Op,
		OK:        true,
	}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, NewErrorf(ErrCodeInternal, "failed to marshal payload: %v", err)
		}
		resp.Payload = b
	}
	return resp, nil
}

// ErrorResponse builds a failed response bound to req.
func ErrorResponse(req *Request, e *Error) *Response {
	return &Response{
		Version:   ProtocolVersion,
		RequestID: req.RequestID,
		Op:        req.Op,
		OK:        false,
		Error:     e,
	}
}

// DecodeRequest reads, size-checks, and validates a request envelope from r.
// The byte bound is enforced before any decoding happens so a hostile peer
// cannot force unbounded allocation.
func DecodeRequest(r io.Reader) (*Request, error) {
	return DecodeRequestBounded(r, MaxEnvelopeBytes)
}

// DecodeRequestBounded is DecodeRequest with an explicit size limit, exposed
// for tests that want to exercise the bound without allocating megabytes.
func DecodeRequestBounded(r io.Reader, max int64) (*Request, error) {
	limited := io.LimitReader(r, max+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, NewErrorf(ErrCodeProtocol, "failed to read request: %v", err)
	}
	if int64(len(data)) > max {
		return nil, NewErrorf(ErrCodeTooLarge, "request exceeds %d bytes", max)
	}
	var req Request
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return nil, NewErrorf(ErrCodeInvalidRequest, "malformed JSON: %v", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(data, &envelope); err == nil {
		for _, field := range []string{"version", "request_id", "session_id", "task_id", "turn_id", "op", "payload"} {
			if value, ok := envelope[field]; ok && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, NewErrorf(ErrCodeInvalidRequest, "field must not be null: %s", field)
			}
		}
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, NewError(ErrCodeInvalidRequest, "request must contain exactly one JSON object")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	return &req, nil
}

// EncodeResponse marshals and size-checks a response before writing it.
func EncodeResponse(w io.Writer, resp *Response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return NewErrorf(ErrCodeInternal, "failed to marshal response: %v", err)
	}
	if len(b) > MaxEnvelopeBytes {
		return NewErrorf(ErrCodeInternal, "response exceeds %d bytes", MaxEnvelopeBytes)
	}
	_, err = w.Write(b)
	return err
}

// ErrorCode enumerates machine-readable error classes so the plugin can react
// programmatically (retry, fail closed, surface to the user) without parsing
// human-readable messages.
type ErrorCode string

const (
	// ErrCodeProtocol is a violation of the protocol contract itself.
	ErrCodeProtocol ErrorCode = "protocol"
	// ErrCodeInvalidRequest is a structurally invalid but well-formed request.
	ErrCodeInvalidRequest ErrorCode = "invalid_request"
	// ErrCodeUnknownOp is an operation outside the enumerated set.
	ErrCodeUnknownOp ErrorCode = "unknown_operation"
	// ErrCodeTooLarge is a request or response exceeding the size bound.
	ErrCodeTooLarge ErrorCode = "request_too_large"
	// ErrCodeUnauthorized is a request that is not authorized under current state.
	ErrCodeUnauthorized ErrorCode = "unauthorized"
	// ErrCodeNotFound is a reference to a session/task/turn that does not exist.
	ErrCodeNotFound ErrorCode = "not_found"
	// ErrCodeConflict is a lock/lease/state conflict.
	ErrCodeConflict ErrorCode = "conflict"
	// ErrCodeUnavailable is a dependency (e.g. the database) being unavailable.
	ErrCodeUnavailable ErrorCode = "unavailable"
	// ErrCodeInternal is an unexpected daemon-side failure.
	ErrCodeInternal ErrorCode = "internal"
)

// Error is a structured error. Message is human-readable; Code is the stable
// machine-readable class; Details carries optional structured context.
type Error struct {
	Code    ErrorCode       `json:"code"`
	Message string          `json:"message"`
	Details json.RawMessage `json:"details,omitempty"`
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// NewErrorf builds an Error with a printf-formatted message.
func NewErrorf(code ErrorCode, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// NewError builds an Error with a literal message.
func NewError(code ErrorCode, msg string) *Error {
	return &Error{Code: code, Message: msg}
}
