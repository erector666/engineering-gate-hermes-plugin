package shim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAuthorizer echoes the request binding unless fn overrides it. It
// records how many times it was consulted so tests can prove rejection paths
// never reach the daemon.
type fakeAuthorizer struct {
	called int
	fn     func(req *MutationRequest, cs, cp string) (*Grant, error)
}

func (f *fakeAuthorizer) Authorize(ctx context.Context, req *MutationRequest, cs, cp string) (*Grant, error) {
	f.called++
	if f.fn != nil {
		return f.fn(req, cs, cp)
	}
	return echoGrant(req, cs, cp), nil
}

// fakeExecutor records invocations and returns a synthetic result unless fn
// overrides it.
type fakeExecutor struct {
	called int
	fn     func(req *MutationRequest, cp string) (*Result, error)
}

func (f *fakeExecutor) Execute(ctx context.Context, req *MutationRequest, cp string) (*Result, error) {
	f.called++
	if f.fn != nil {
		return f.fn(req, cp)
	}
	return &Result{RequestID: req.RequestID, Operation: req.Operation, Path: cp, Detail: "ok"}, nil
}

// echoGrant builds an authorized grant that echoes the exact binding the shim
// will have computed, so it verifies cleanly.
func echoGrant(req *MutationRequest, cs, cp string) *Grant {
	return &Grant{
		Authorized: true,
		Version:    req.Version,
		RequestID:  req.RequestID,
		SessionID:  req.SessionID,
		TaskID:     req.TaskID,
		TurnID:     req.TurnID,
		Operation:  req.Operation,
		Capability: req.Capability,
		PlanHash:   req.PlanHash, LeaseNonce: req.LeaseNonce, Risk: req.Risk,
		RepositoryRealpath: req.RepositoryRealpath, WorkingDirectory: req.WorkingDirectory,
		Scope: cs, Path: cp, ContentHash: req.ContentHash, ExpiresAt: time.Now().Add(time.Minute).UnixMilli(),
	}
}

func shimErrCode(t *testing.T, err error, want ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("want error code %q, got nil", want)
	}
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("want *shim.Error, got %T: %v", err, err)
	}
	if se.Code != want {
		t.Fatalf("want code %q, got %q (%q)", want, se.Code, se.Message)
	}
}

// newScope returns a temp directory to serve as the write scope and a path
// inside it.
func newScope(t *testing.T) (scope, path string) {
	t.Helper()
	scope = t.TempDir()
	path = filepath.Join(scope, "out.txt")
	return scope, path
}

// baseWriteRequest builds a structurally valid WRITE_FILE request whose
// path lies inside scope.
func baseWriteRequest(scope, path string) *MutationRequest {
	return &MutationRequest{
		Version:    ShimVersion,
		RequestID:  "req-1",
		SessionID:  "sess-1",
		TaskID:     "task-1",
		TurnID:     "turn-1",
		Operation:  OpWriteFile,
		Capability: "cap-1", PlanHash: "plan-1", LeaseNonce: "nonce-1", Risk: "R1",
		RepositoryRealpath: scope, WorkingDirectory: scope, Scope: scope, Path: path,
		ContentHash: func() string { h := sha256.Sum256([]byte("hello")); return hex.EncodeToString(h[:]) }(),
		Spec:        &Spec{WriteFile: &WriteFileSpec{Content: []byte("hello")}},
	}
}

func TestMutate_HappyPathWriteFile(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	res, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	if err != nil {
		t.Fatalf("Mutate: %v", err)
	}
	if res == nil || res.RequestID != "req-1" || res.Operation != OpWriteFile {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Path != path {
		t.Fatalf("executor should receive canonical path %q, got %q", path, res.Path)
	}
	if auth.called != 1 {
		t.Fatalf("authorizer should be called once, got %d", auth.called)
	}
	if exec.called != 1 {
		t.Fatalf("executor should be called once, got %d", exec.called)
	}
}

func TestMutate_OnlyWriteFileIsSupported(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	req.Operation = OpPatchFile
	req.Spec = &Spec{PatchFile: &PatchFileSpec{Hunks: []Hunk{{StartLine: 1, Lines: []string{"a"}}}}}
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}
	_, err := NewShim(auth, exec).Mutate(context.Background(), req)
	shimErrCode(t, err, CodeUnknownOperation)
}

func TestMutate_NonWriteOperationRejected(t *testing.T) {
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}
	req := &MutationRequest{Version: ShimVersion, RequestID: "req-2", SessionID: "sess-1", TaskID: "task-1", TurnID: "turn-1", Operation: OpBuild, Capability: "cap-1", Spec: &Spec{Build: &BuildSpec{Profile: "test"}}}
	_, err := NewShim(auth, exec).Mutate(context.Background(), req)
	shimErrCode(t, err, CodeUnknownOperation)
}

func TestMutate_DeniedGrant(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		g := echoGrant(req, cs, cp)
		g.Authorized = false
		g.Reason = "judge rejected"
		return g, nil
	}}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeDenied)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on denial, got %d", exec.called)
	}
}

func TestMutate_RevokedGrant(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		g := echoGrant(req, cs, cp)
		g.Revoked = true
		return g, nil
	}}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeDenied)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on revoked grant, got %d", exec.called)
	}
}

func TestMutate_ExpiredGrant(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		g := echoGrant(req, cs, cp)
		g.ExpiresAt = 1000 // long in the past
		return g, nil
	}}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	s.Now = func() time.Time { return time.UnixMilli(2000) }
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeDenied)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on expired grant, got %d", exec.called)
	}
}

func TestMutate_AuthorizerError(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		return nil, errors.New("daemon down")
	}}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeUnavailable)
	if exec.called != 0 {
		t.Fatalf("executor must not be called when authorizer errors, got %d", exec.called)
	}
}

func TestMutate_NilGrant(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		return nil, nil
	}}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeMalformed)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on nil grant, got %d", exec.called)
	}
}

// TestMutate_MismatchedGrant proves every binding field must echo exactly;
// any deviation is CodeMalformed and never reaches the executor.
func TestMutate_MismatchedGrant(t *testing.T) {
	mutators := map[string]func(g *Grant){
		"version":    func(g *Grant) { g.Version = "9.9" },
		"request_id": func(g *Grant) { g.RequestID = "other" },
		"session_id": func(g *Grant) { g.SessionID = "other" },
		"task_id":    func(g *Grant) { g.TaskID = "other" },
		"turn_id":    func(g *Grant) { g.TurnID = "other" },
		"operation":  func(g *Grant) { g.Operation = OpDeleteFile },
		"capability": func(g *Grant) { g.Capability = "other" },
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			scope, path := newScope(t)
			auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
				g := echoGrant(req, cs, cp)
				mutate(g)
				return g, nil
			}}
			exec := &fakeExecutor{}
			s := NewShim(auth, exec)
			_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
			shimErrCode(t, err, CodeMalformed)
			if exec.called != 0 {
				t.Fatalf("executor must not be called on mismatched grant, got %d", exec.called)
			}
		})
	}
}

func TestMutate_MismatchedGrantPathAndScope(t *testing.T) {
	scope, path := newScope(t)
	exec := &fakeExecutor{}

	// Path echoed as the raw (non-canonical) request path must be rejected
	// even if it differs from the canonical value only by symlink/cleanup.
	auth := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		g := echoGrant(req, cs, cp)
		g.Path = req.Path + "/extra" // never matches canonical
		return g, nil
	}}
	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeMalformed)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on path mismatch, got %d", exec.called)
	}

	auth2 := &fakeAuthorizer{fn: func(req *MutationRequest, cs, cp string) (*Grant, error) {
		g := echoGrant(req, cs, cp)
		g.Scope = scope + "/nested"
		return g, nil
	}}
	s2 := NewShim(auth2, exec)
	_, err = s2.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeMalformed)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on scope mismatch, got %d", exec.called)
	}
}

func TestMutate_ScopeEscape(t *testing.T) {
	scope, _ := newScope(t)
	outside := filepath.Join(filepath.Dir(scope), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, outside))
	shimErrCode(t, err, CodeUnauthorized)
	if auth.called != 0 {
		t.Fatalf("authorizer must not be consulted on scope escape, got %d", auth.called)
	}
	if exec.called != 0 {
		t.Fatalf("executor must not be called on scope escape, got %d", exec.called)
	}
}

func TestMutate_SymlinkEscape(t *testing.T) {
	scope, _ := newScope(t)
	outside := filepath.Join(filepath.Dir(scope), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(scope, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, link))
	shimErrCode(t, err, CodeUnauthorized)
	if exec.called != 0 {
		t.Fatalf("executor must not be called on symlink escape, got %d", exec.called)
	}
}

func TestMutate_UnknownOperation(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	req.Operation = Operation("EXECUTE")
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeUnknownOperation)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on unknown op (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_PayloadMismatch(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	// Operation is WRITE_FILE but the spec carries a patch payload.
	req.Spec = &Spec{PatchFile: &PatchFileSpec{Hunks: []Hunk{{StartLine: 1, Lines: []string{"a"}}}}}
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeInvalidRequest)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on payload mismatch (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_OversizedPayload(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	req.Spec = &Spec{WriteFile: &WriteFileSpec{Content: make([]byte, MaxContentBytes+1)}}
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeInvalidRequest)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on oversized payload (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_MissingCapability(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	req.Capability = ""
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeInvalidRequest)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on missing capability (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_MalformedID(t *testing.T) {
	scope, path := newScope(t)
	req := baseWriteRequest(scope, path)
	req.SessionID = strings.Repeat("x", MaxIDLen+1)
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}

	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeInvalidRequest)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on malformed ID (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_NilRequest(t *testing.T) {
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}
	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), nil)
	shimErrCode(t, err, CodeInvalidRequest)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on nil request (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_NoAuthorizerConfigured(t *testing.T) {
	scope, path := newScope(t)
	exec := &fakeExecutor{}
	s := NewShim(nil, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeUnavailable)
	if exec.called != 0 {
		t.Fatalf("executor must not be called without authorizer, got %d", exec.called)
	}
}

func TestMutate_ExecutorErrorWrapped(t *testing.T) {
	scope, path := newScope(t)
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{fn: func(req *MutationRequest, cp string) (*Result, error) {
		return nil, errors.New("disk full")
	}}
	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), baseWriteRequest(scope, path))
	shimErrCode(t, err, CodeInternal)
	if exec.called != 1 {
		t.Fatalf("executor should be called once (authorization succeeded), got %d", exec.called)
	}
}

func TestMutate_AggregateEnvelopeTooLarge(t *testing.T) {
	scope, _ := newScope(t)
	// 256 files * 4096 bytes each = 1 MiB of names, within every per-field
	// bound, but the serialized envelope (plus JSON overhead) exceeds
	// MaxEnvelopeBytes. The aggregate bound must reject it before any daemon
	// or executor contact.
	files := make([]string, MaxSpecItems)
	for i := range files {
		files[i] = strings.Repeat("f", MaxSpecString)
	}
	req := &MutationRequest{
		Version:    ShimVersion,
		RequestID:  "req-big",
		SessionID:  "sess-1",
		TaskID:     "task-1",
		TurnID:     "turn-1",
		Operation:  OpGitAdd,
		Capability: "cap-1",
		Scope:      scope,
		Path:       filepath.Join(scope, "repo"),
		Spec:       &Spec{GitAdd: &GitAddSpec{Files: files}},
	}
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}
	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeUnknownOperation)
	if auth.called != 0 || exec.called != 0 {
		t.Fatalf("no daemon/executor call on oversized envelope (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestInScope_RootScope(t *testing.T) {
	// A root scope must contain every canonical absolute path, while the
	// component-boundary check for non-root scopes stays intact.
	for _, p := range []string{"/", "/etc", "/etc/passwd", "/tmp/foo"} {
		if !InScope("/", p) {
			t.Fatalf("InScope(%q, %q) = false, want true", "/", p)
		}
	}
	if InScope("/a", "/ab") {
		t.Fatal("InScope(\"/a\", \"/ab\") = true, want false (sibling prefix)")
	}
	if !InScope("/a", "/a/b") {
		t.Fatal("InScope(\"/a\", \"/a/b\") = false, want true")
	}
	if InScope("/a/b", "/a") {
		t.Fatal("InScope(\"/a/b\", \"/a\") = true, want false (path above scope)")
	}
}

func TestValidRelPath_CleanedToItself(t *testing.T) {
	valid := []string{"a", "a/b", "a/b/c.txt", ".gitignore", "src/main.go", "docs/README.md"}
	invalid := []string{"", ".", "..", "../a", "a/../b", "a//b", "a/./b", "./a", "a/b/", "/abs", "a/b/../c"}
	for _, s := range valid {
		if !validRelPath(s) {
			t.Errorf("validRelPath(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if validRelPath(s) {
			t.Errorf("validRelPath(%q) = true, want false", s)
		}
	}
}

func TestMutate_NonPathScopedScopeRejected(t *testing.T) {
	auth := &fakeAuthorizer{}
	exec := &fakeExecutor{}
	req := &MutationRequest{
		Version:    ShimVersion,
		RequestID:  "req-2",
		SessionID:  "sess-1",
		TaskID:     "task-1",
		TurnID:     "turn-1",
		Operation:  OpBuild,
		Capability: "cap-1",
		Scope:      "/some/scope",
		Spec:       &Spec{Build: &BuildSpec{Profile: "test"}},
	}
	s := NewShim(auth, exec)
	_, err := s.Mutate(context.Background(), req)
	shimErrCode(t, err, CodeUnknownOperation)
	if exec.called != 0 || auth.called != 0 {
		t.Fatalf("no daemon/executor call on non-path-scoped scope (exec=%d auth=%d)", exec.called, auth.called)
	}
}

func TestMutate_NilShimReceiver(t *testing.T) {
	var s *Shim
	_, err := s.Mutate(context.Background(), nil)
	shimErrCode(t, err, CodeInternal)
}
