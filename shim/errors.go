// Package shim implements the plugin-side protected mutation gate.
//
// The shim is the narrow, fail-closed bridge between the (potentially
// adversarial) Hermes agent/plugin and the trusted Engineering Gate daemon.
// It exposes explicit semantic operations only — there is deliberately no
// generic "execute"/"run"/"shell"/"eval" escape hatch — and it never trusts a
// caller-supplied approval, judge verdict, or token claim. Every mutation is
// authorized by the daemon through an injectable Authorizer before a narrowly
// typed Executor is invoked, and any ambiguity fails closed without executing
// anything.
//
// Authorization model: the caller presents an opaque, daemon-issued
// capability nonce. Single-use consumption and expiry are the daemon's
// responsibility; the shim only requires the nonce to be present, bounds it,
// and verifies that the daemon's grant echoes exactly the request it was
// given (operation, canonical path, scope, session/task/turn, and capability).
package shim

import "fmt"

// ErrorCode enumerates machine-readable failure classes so callers can react
// programmatically (surface to the user, retry, or fail closed) without
// parsing human-readable strings.
type ErrorCode string

const (
	// CodeInvalidRequest is a structurally invalid request.
	CodeInvalidRequest ErrorCode = "invalid_request"
	// CodeUnknownOperation is an operation outside the enumerated set.
	CodeUnknownOperation ErrorCode = "unknown_operation"
	// CodeUnauthorized is a request rejected before the daemon was consulted
	// (e.g. a path outside the declared scope).
	CodeUnauthorized ErrorCode = "unauthorized"
	// CodeDenied is an explicit or implied denial from the daemon.
	CodeDenied ErrorCode = "denied"
	// CodeUnavailable is a daemon that could not be reached or returned an
	// error (fail closed).
	CodeUnavailable ErrorCode = "unavailable"
	// CodeMalformed is a daemon response that is missing fields or fails to
	// echo the request binding (fail closed).
	CodeMalformed ErrorCode = "malformed"
	// CodeInternal is an unexpected shim-side failure.
	CodeInternal ErrorCode = "internal"
)

// Error is a structured, fail-closed error. Message is human-readable; Code
// is the stable machine-readable class.
type Error struct {
	Code    ErrorCode
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	return string(e.Code) + ": " + e.Message
}

func newError(code ErrorCode, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

func newErrorf(code ErrorCode, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}
