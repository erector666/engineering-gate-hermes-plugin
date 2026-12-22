package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// MutationRequest is the versioned, bounded semantic-operation request the
// plugin hands to the shim. It carries only data fields: there is no
// authority field (no approved/judge_passed/verdict/authorize boolean) because
// the caller is never trusted to assert its own authorization. Authority
// comes solely from the daemon's Authorization response to the Authorizer.
type MutationRequest struct {
	Version            string    `json:"version"`
	RequestID          string    `json:"request_id"`
	SessionID          string    `json:"session_id"`
	TaskID             string    `json:"task_id"`
	TurnID             string    `json:"turn_id"`
	Operation          Operation `json:"operation"`
	Capability         string    `json:"capability"`
	PlanHash           string    `json:"plan_hash"`
	LeaseNonce         string    `json:"lease_nonce"`
	Risk               string    `json:"risk"`
	RepositoryRealpath string    `json:"repository_realpath"`
	WorkingDirectory   string    `json:"working_directory"`
	Scope              string    `json:"scope"`
	Path               string    `json:"path"`
	ContentHash        string    `json:"content_hash"`
	Spec               *Spec     `json:"spec"`
}

// Validate performs strict structural validation only: it never touches the
// filesystem and never consults the daemon. Canonicalization of Path/Scope and
// scope containment are applied later in Shim.Mutate, which calls Validate
// first.
func (r *MutationRequest) Validate() error {
	if r == nil {
		return newError(CodeInvalidRequest, "nil request")
	}
	if r.Version == "" {
		return newError(CodeInvalidRequest, "missing version")
	}
	if r.Version != ShimVersion {
		return newErrorf(CodeInvalidRequest, "unsupported shim version %q (want %q)", r.Version, ShimVersion)
	}
	if err := requireID("request_id", r.RequestID); err != nil {
		return err
	}
	if err := requireID("session_id", r.SessionID); err != nil {
		return err
	}
	if err := requireID("task_id", r.TaskID); err != nil {
		return err
	}
	if err := requireID("turn_id", r.TurnID); err != nil {
		return err
	}
	if !r.Operation.Valid() {
		return newErrorf(CodeUnknownOperation, "unknown operation %q", r.Operation)
	}
	if err := requireID("capability", r.Capability); err != nil {
		return err
	}
	for field, value := range map[string]string{
		"plan_hash": r.PlanHash, "lease_nonce": r.LeaseNonce, "risk": r.Risk,
		"repository_realpath": r.RepositoryRealpath, "working_directory": r.WorkingDirectory,
		"content_hash": r.ContentHash,
	} {
		if err := requireID(field, value); err != nil {
			return err
		}
	}
	if r.Spec == nil {
		return newError(CodeInvalidRequest, "spec is required")
	}
	if err := r.Spec.validate(r.Operation); err != nil {
		return err
	}
	if r.Operation.PathScoped() {
		if r.Path == "" {
			return newErrorf(CodeInvalidRequest, "operation %q requires a path", r.Operation)
		}
		if r.Scope == "" {
			return newErrorf(CodeInvalidRequest, "operation %q requires a scope", r.Operation)
		}
	} else {
		return newErrorf(CodeInvalidRequest, "operation %q must be path-scoped", r.Operation)
	}
	if r.Spec.WriteFile == nil {
		return newError(CodeInvalidRequest, "WRITE_FILE spec is required")
	}
	digest := sha256.Sum256(r.Spec.WriteFile.Content)
	if r.ContentHash != hex.EncodeToString(digest[:]) {
		return newError(CodeInvalidRequest, "content_hash does not match content")
	}
	return nil
}

// requireID validates a bounded identifier/opaque-token string: non-empty,
// within MaxIDLen, and free of control bytes that could enable log injection
// or JSON smuggling.
func requireID(field, s string) error {
	if s == "" {
		return newErrorf(CodeInvalidRequest, "missing %s", field)
	}
	if len(s) > MaxIDLen {
		return newErrorf(CodeInvalidRequest, "%s exceeds %d bytes", field, MaxIDLen)
	}
	if strings.ContainsAny(s, "\x00\n\r") {
		return newErrorf(CodeInvalidRequest, "%s contains a control byte", field)
	}
	return nil
}

// envelopeSize returns the size in bytes of the serialized request envelope —
// the quantity the daemon transport bounds with MaxEnvelopeBytes. A return of
// -1 means the request could not be marshaled (impossible for the fixed
// schema, but treated as over-limit so the gate fails closed).
func (r *MutationRequest) envelopeSize() int {
	if r == nil {
		return 0
	}
	b, err := json.Marshal(r)
	if err != nil {
		return -1
	}
	return len(b)
}
