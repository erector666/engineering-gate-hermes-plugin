package shim

import (
	"context"
	"errors"
	"time"
)

// Authorizer is the injected daemon authorization client. It is the *only*
// source of authority for a mutation: the shim never trusts any
// caller-supplied approval field (MutationRequest has none), and it never
// consults filesystem state, environment variables, or process identity to
// decide authorization. The Authorizer receives the request plus the
// shim-computed canonical scope and path (both empty for non-path-scoped
// operations) and must return a Grant that echoes exactly that binding.
//
// A nil grant, a returned error, or any deviation from the binding is treated
// as "daemon unavailable" / "malformed" and fails closed.
type Authorizer interface {
	Authorize(ctx context.Context, req *MutationRequest, canonicalScope, canonicalPath string) (*Grant, error)
}

// Executor performs an authorized mutation. It is the typed execution
// boundary: there is deliberately no generic execute/shell/eval entry point,
// and the shim calls it only after authorization has succeeded. Implementations
// dispatch on the (already validated) Operation and must never interpolate a
// request field into a shell command.
type Executor interface {
	Execute(ctx context.Context, req *MutationRequest, canonicalPath string) (*Result, error)
}

// Grant is the daemon's authorization response. It must echo the request
// binding exactly — every field the shim checks must equal the request the
// shim presented — otherwise the grant is treated as malformed and the
// mutation fails closed. Expiry and revocation are represented here and
// enforced by the shim; single-use nonce consumption remains the daemon's
// responsibility (the shim only requires the capability nonce to be present,
// bounded, and echoed exactly).
type Grant struct {
	// Authorized is the daemon's decision. False is a denial (CodeDenied),
	// regardless of Reason.
	Authorized bool `json:"authorized"`

	// Echo fields. Each must equal the corresponding request/binding field.
	Version            string    `json:"version"`
	RequestID          string    `json:"request_id"`
	SessionID          string    `json:"session_id"`
	TaskID             string    `json:"task_id"`
	TurnID             string    `json:"turn_id"`
	Operation          Operation `json:"operation"`
	Capability         string    `json:"capability"`
	PlanHash           string    `json:"plan_hash,omitempty"`
	ContentHash        string    `json:"content_hash"`
	LeaseNonce         string    `json:"lease_nonce,omitempty"`
	Risk               string    `json:"risk,omitempty"`
	RepositoryRealpath string    `json:"repository_realpath,omitempty"`
	WorkingDirectory   string    `json:"working_directory,omitempty"`

	// Scope and Path are the canonical, shim-resolved values (empty for
	// non-path-scoped operations).
	Scope string `json:"scope,omitempty"`
	Path  string `json:"path,omitempty"`

	// ExpiresAt is the mandatory grant expiry in unix epoch milliseconds.
	ExpiresAt int64 `json:"expires_at"`

	// Revoked marks a grant the daemon explicitly revoked. It fails closed
	// even if Authorized is true.
	Revoked bool `json:"revoked,omitempty"`

	// Reason is an optional human-readable denial/revocation explanation.
	Reason string `json:"reason,omitempty"`
}

// Result is the bounded result of an authorized, executed mutation. It echoes
// the request identity and carries an opaque, executor-supplied detail string.
type Result struct {
	RequestID string    `json:"request_id"`
	Operation Operation `json:"operation"`
	Path      string    `json:"path,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Shim is the fail-closed mutation gate. It validates, canonicalizes,
// authorizes, and (only then) executes a mutation. Authorizer and Executor are
// injected so the gate is fully testable without a live daemon or filesystem.
type Shim struct {
	Authorizer Authorizer
	Executor   Executor

	// Now is an injectable clock used for grant expiry checks. Nil means
	// time.Now.
	Now func() time.Time
}

// NewShim builds a Shim with the given injected authorizer and executor.
func NewShim(a Authorizer, e Executor) *Shim {
	return &Shim{Authorizer: a, Executor: e}
}

func (s *Shim) now() time.Time {
	if s == nil || s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// Mutate validates, canonicalizes, authorizes, and (only after authorization
// succeeds) executes a mutation request. It returns a structured *Error for
// every rejection path and never calls the Executor unless the grant was
// verified.
func (s *Shim) Mutate(ctx context.Context, req *MutationRequest) (*Result, error) {
	if s == nil {
		return nil, newError(CodeInternal, "nil shim")
	}

	// 1. Strict structural validation — no filesystem, no daemon.
	if err := req.Validate(); err != nil {
		return nil, err
	}

	// 1b. Enforce the aggregate envelope size bound. Per-field bounds in
	// Validate are necessary but not sufficient: many individually-bounded
	// fields (a patch with many hunks, a git_add with many files, an
	// external_mutation with many params) can still sum past
	// MaxEnvelopeBytes. Fail closed before any canonicalization or daemon
	// contact.
	if n := req.envelopeSize(); n < 0 || n > MaxEnvelopeBytes {
		return nil, newErrorf(CodeInvalidRequest, "request envelope exceeds %d bytes", MaxEnvelopeBytes)
	}

	// 2. Canonicalize scope and path and enforce component-boundary
	//    containment. This resolves symlinks so a caller cannot smuggle a
	//    target outside the scope by way of a link.
	var canonicalScope, canonicalPath string
	if req.Operation.PathScoped() {
		cs, err := CanonicalPath(req.Scope)
		if err != nil {
			return nil, newErrorf(CodeInvalidRequest, "invalid scope %q: %v", req.Scope, err)
		}
		cp, err := CanonicalPath(req.Path)
		if err != nil {
			return nil, newErrorf(CodeInvalidRequest, "invalid path %q: %v", req.Path, err)
		}
		if !InScope(cs, cp) {
			return nil, newErrorf(CodeUnauthorized, "path %q escapes scope %q", cp, cs)
		}
		canonicalScope = cs
		canonicalPath = cp
	}

	// 3. Ask the injected Authorizer for authority.
	if s.Authorizer == nil {
		return nil, newError(CodeUnavailable, "no authorizer configured")
	}
	grant, err := s.Authorizer.Authorize(ctx, req, canonicalScope, canonicalPath)
	if err != nil {
		return nil, newErrorf(CodeUnavailable, "authorization failed: %v", err)
	}

	// 4. Verify the grant echoes the request binding exactly and is not
	//    denied/expired/revoked.
	if err := verifyGrant(s.now, req, grant, canonicalScope, canonicalPath); err != nil {
		return nil, err
	}

	// 5. Execute — only after authorization has succeeded.
	if s.Executor == nil {
		return nil, newError(CodeInternal, "no executor configured")
	}
	res, err := s.Executor.Execute(ctx, req, canonicalPath)
	if err != nil {
		return nil, wrapExecutorError(err)
	}
	if res == nil {
		return nil, newError(CodeInternal, "executor returned a nil result")
	}
	return res, nil
}

// verifyGrant enforces the grant echo contract and the fail-closed
// denial/expiry/revocation rules.
func verifyGrant(now func() time.Time, req *MutationRequest, grant *Grant, canonicalScope, canonicalPath string) error {
	if grant == nil {
		return newError(CodeMalformed, "authorizer returned a nil grant")
	}
	if grant.Revoked {
		return newError(CodeDenied, "grant is revoked")
	}
	if grant.ExpiresAt <= now().UnixMilli() {
		return newError(CodeDenied, "grant has expired")
	}
	if !grant.Authorized {
		reason := grant.Reason
		if reason == "" {
			reason = "denied by authorizer"
		}
		return newError(CodeDenied, reason)
	}
	mismatch := func(field string) error {
		return newErrorf(CodeMalformed, "grant %s does not echo the request binding", field)
	}
	if grant.Version != req.Version {
		return mismatch("version")
	}
	if grant.RequestID != req.RequestID {
		return mismatch("request_id")
	}
	if grant.SessionID != req.SessionID {
		return mismatch("session_id")
	}
	if grant.TaskID != req.TaskID {
		return mismatch("task_id")
	}
	if grant.TurnID != req.TurnID {
		return mismatch("turn_id")
	}
	if grant.Operation != req.Operation {
		return mismatch("operation")
	}
	if grant.Capability != req.Capability {
		return mismatch("capability")
	}
	if grant.PlanHash != req.PlanHash {
		return mismatch("plan_hash")
	}
	if grant.LeaseNonce != req.LeaseNonce {
		return mismatch("lease_nonce")
	}
	if grant.Risk != req.Risk {
		return mismatch("risk")
	}
	if grant.RepositoryRealpath != req.RepositoryRealpath {
		return mismatch("repository_realpath")
	}
	if grant.WorkingDirectory != req.WorkingDirectory {
		return mismatch("working_directory")
	}
	if grant.Scope != canonicalScope {
		return mismatch("scope")
	}
	if grant.Path != canonicalPath {
		return mismatch("path")
	}
	if grant.ContentHash != req.ContentHash {
		return mismatch("content_hash")
	}
	return nil
}

// wrapExecutorError maps an executor failure to a structured shim error. If
// the executor already returned a *Error it is passed through unchanged;
// otherwise it is wrapped as an internal failure. Executor failures are not
// authorization rejections: authorization already succeeded by this point.
func wrapExecutorError(err error) error {
	var se *Error
	if errors.As(err, &se) {
		return se
	}
	return newErrorf(CodeInternal, "executor failed: %v", err)
}
