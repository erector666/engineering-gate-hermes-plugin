package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
)

// waitSocket blocks until the socket file appears, or fails the test.
func waitSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Stat(path); err == nil {
			if fi.Mode()&os.ModeSocket != 0 {
				return
			}
			t.Fatalf("path %q exists but is not a socket (mode %s)", path, fi.Mode())
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %q never appeared", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startServer runs Serve in a goroutine and returns once the socket is live.
// It registers cleanup so the server is always torn down.
func startServer(t *testing.T, cfg Config) (*Server, string, chan error) {
	t.Helper()
	if cfg.SocketPath == "" {
		cfg.SocketPath = filepath.Join(t.TempDir(), "eg.sock")
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = s.Close() })
	errCh := make(chan error, 1)
	go func() { errCh <- s.Serve(ctx) }()
	waitSocket(t, cfg.SocketPath)
	return s, cfg.SocketPath, errCh
}

// dialRequest writes one request envelope, half-closes the write side, reads
// one response envelope, and decodes it.
func dialRequest(t *testing.T, path string, payload []byte) *protocol.Response {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial %q: %v", path, err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		if err := uc.CloseWrite(); err != nil {
			t.Fatalf("close write: %v", err)
		}
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var resp protocol.Response
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", data, err)
	}
	return &resp
}

func dialRequestNoFatal(path string, payload []byte) (*protocol.Response, error) {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		if err := uc.CloseWrite(); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		return nil, err
	}
	var resp protocol.Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func pingPayload(id string) []byte {
	return []byte(`{"version":"1.0","request_id":"` + id + `","op":"ping"}`)
}

// ── Liveness ────────────────────────────────────────────────────────────────

func TestPing_OK(t *testing.T) {
	_, path, _ := startServer(t, Config{})
	resp := dialRequest(t, path, pingPayload("r1"))
	if !resp.OK {
		t.Fatalf("ping should be OK, got %+v", resp)
	}
	if resp.Op != protocol.OpPing || resp.RequestID != "r1" {
		t.Fatalf("response not bound to request: %+v", resp)
	}
	var health healthPayload
	if err := json.Unmarshal(resp.Payload, &health); err != nil {
		t.Fatalf("decode health payload: %v", err)
	}
	if health.Status != "ok" || health.ProtocolVersion != protocol.ProtocolVersion {
		t.Fatalf("unexpected health payload: %+v", health)
	}
	if health.Mode != "fail-closed" {
		t.Fatalf("mode should be fail-closed, got %q", health.Mode)
	}
}

// ── Fail-closed denial ─────────────────────────────────────────────────────

func TestNonPingDenied_Unauthorized(t *testing.T) {
	_, path, _ := startServer(t, Config{})
	for _, op := range []protocol.Operation{
		protocol.OpSessionCreate, protocol.OpSessionGet, protocol.OpSessionClose,
		protocol.OpTaskCreate, protocol.OpTaskGet, protocol.OpTaskUpdate,
		protocol.OpTurnOpen, protocol.OpTurnClose, protocol.OpTurnGet,
		protocol.OpPlanPut, protocol.OpPlanGet,
		protocol.OpJudgeDecisionRecord, protocol.OpJudgeDecisionGet,
		protocol.OpLeaseAcquire, protocol.OpLeaseRelease, protocol.OpLeaseGet,
		protocol.OpCapabilityDeclare, protocol.OpCapabilityGet,
		protocol.OpMutationRecord, protocol.OpMutationResult,
		protocol.OpEvidenceAdd, protocol.OpEvidenceGet,
		protocol.OpVerificationRecord, protocol.OpVerificationGet,
		protocol.OpBlockSet, protocol.OpBlockGet, protocol.OpBlockClear,
		protocol.OpLockAcquire, protocol.OpLockRelease, protocol.OpLockGet,
		protocol.OpAuditRecord, protocol.OpAuditQuery,
	} {
		raw := `{"version":"1.0","request_id":"r","session_id":"s","task_id":"t","turn_id":"u","op":"` + string(op) + `"}`
		resp := dialRequest(t, path, []byte(raw))
		if resp.OK {
			t.Fatalf("%s: should be denied, got OK %+v", op, resp)
		}
		if resp.Error == nil || resp.Error.Code != protocol.ErrCodeUnauthorized {
			t.Fatalf("%s: want ErrCodeUnauthorized, got %+v", op, resp.Error)
		}
	}
}

// ── Malformed / oversized ──────────────────────────────────────────────────

func TestMalformedRequest_InvalidRequest(t *testing.T) {
	_, path, _ := startServer(t, Config{})
	for _, raw := range []string{"", "{", `{"version":`, "not json", `{"version":"1.0","request_id":"r","op":["ping"]}`} {
		resp := dialRequest(t, path, []byte(raw))
		if resp.OK {
			t.Fatalf("malformed %q should not be OK: %+v", raw, resp)
		}
		if resp.Error == nil || resp.Error.Code != protocol.ErrCodeInvalidRequest {
			t.Fatalf("malformed %q: want invalid_request, got %+v", raw, resp.Error)
		}
	}
}

func TestOversizedRequest_TooLarge(t *testing.T) {
	_, path, _ := startServer(t, Config{})
	big := bytes.Repeat([]byte("a"), protocol.MaxEnvelopeBytes+1)
	resp := dialRequest(t, path, big)
	if resp.OK {
		t.Fatalf("oversized request should not be OK: %+v", resp)
	}
	if resp.Error == nil || resp.Error.Code != protocol.ErrCodeTooLarge {
		t.Fatalf("oversized: want request_too_large, got %+v", resp.Error)
	}
}

// ── Concurrency ─────────────────────────────────────────────────────────────

func TestConcurrentPings(t *testing.T) {
	_, path, _ := startServer(t, Config{})
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := dialRequestNoFatal(path, pingPayload("req-"+string(rune('a'+i%26))+string(rune('0'+i/26))))
			if err != nil {
				errs <- err
				return
			}
			if !resp.OK {
				errs <- &protocol.Error{Code: protocol.ErrCodeInternal, Message: "ping not OK"}
				return
			}
			errs <- nil
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ping failed: %v", err)
		}
	}
}

// ── Cleanup ─────────────────────────────────────────────────────────────────

func TestClose_RemovesSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eg.sock")
	s, err := New(Config{SocketPath: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- s.Serve(ctx) }()
	waitSocket(t, path)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Serve after cancel: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket not removed after Close: %v", err)
	}
}

func TestClose_Idempotent(t *testing.T) {
	s, _ := New(Config{SocketPath: filepath.Join(t.TempDir(), "eg.sock")})
	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestServe_AfterClose_Errors(t *testing.T) {
	s, _ := New(Config{SocketPath: filepath.Join(t.TempDir(), "eg.sock")})
	_ = s.Close()
	if err := s.Serve(context.Background()); err == nil {
		t.Fatal("Serve after Close should error")
	}
}

// ── Socket safety ───────────────────────────────────────────────────────────

func TestUnsafeSocketPath_Refused(t *testing.T) {
	dir := t.TempDir()

	// A regular file must never be removed.
	filePath := filepath.Join(dir, "occupied.sock")
	if err := os.WriteFile(filePath, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := New(Config{SocketPath: filePath})
	if err := s.Serve(context.Background()); err == nil {
		t.Fatalf("Serve should refuse a regular-file socket path")
	}
	if _, err := os.Stat(filePath); err != nil {
		t.Fatalf("regular file at socket path must NOT be removed: %v", err)
	}

	// A directory must also be refused and left intact.
	dirPath := filepath.Join(dir, "sock-dir")
	if err := os.Mkdir(dirPath, 0o755); err != nil {
		t.Fatal(err)
	}
	s2, _ := New(Config{SocketPath: dirPath})
	if err := s2.Serve(context.Background()); err == nil {
		t.Fatalf("Serve should refuse a directory socket path")
	}
	if fi, err := os.Stat(dirPath); err != nil || !fi.IsDir() {
		t.Fatalf("directory at socket path must remain: %v", err)
	}
}

func TestStaleSocket_Replaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eg.sock")
	// Leave a genuine stale unix socket behind.
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()

	s, err := New(Config{SocketPath: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- s.Serve(ctx) }()
	waitSocket(t, path)
	// The recreated socket must serve a ping.
	resp := dialRequest(t, path, pingPayload("r"))
	if !resp.OK {
		t.Fatalf("ping on replaced socket: %+v", resp)
	}
	cancel()
	<-errCh
}

func TestSocketMode_Restrictive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eg.sock")
	_, _, _ = startServer(t, Config{SocketPath: path})
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode should be 0600, got %o", perm)
	}
}

// ── Injectable handler ──────────────────────────────────────────────────────

type echoHandler struct{}

func (echoHandler) Handle(_ context.Context, req *protocol.Request) *protocol.Response {
	resp, err := protocol.OKResponse(req, map[string]any{"echo": string(req.Op)})
	if err != nil {
		return protocol.ErrorResponse(req, protocol.NewError(protocol.ErrCodeInternal, "boom"))
	}
	return resp
}

func TestInjectHandler(t *testing.T) {
	_, path, _ := startServer(t, Config{Handler: echoHandler{}})
	resp := dialRequest(t, path, pingPayload("r"))
	if !resp.OK {
		t.Fatalf("echo handler should be OK: %+v", resp)
	}
}

func TestLiveSocket_Refused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eg.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	s, err := New(Config{SocketPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Serve(context.Background()); err == nil {
		t.Fatal("Serve should refuse a live socket")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("live socket was removed: %v", err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("original listener no longer serves: %v", err)
	}
	_ = conn.Close()
}

type panicOnceHandler struct{ calls int32 }

func (h *panicOnceHandler) Handle(ctx context.Context, req *protocol.Request) *protocol.Response {
	if atomic.AddInt32(&h.calls, 1) == 1 {
		panic("handler secret")
	}
	return (FailClosedHandler{}).Handle(ctx, req)
}

func TestHandlerPanic_Recovered(t *testing.T) {
	h := &panicOnceHandler{}
	_, path, _ := startServer(t, Config{Handler: h})
	first := dialRequest(t, path, pingPayload("panic"))
	if first.OK || first.Error == nil || first.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("panic should become internal error: %+v", first)
	}
	if first.Error.Message != internalErrorMsg {
		t.Fatalf("panic leaked detail: %q", first.Error.Message)
	}
	second := dialRequest(t, path, pingPayload("after-panic"))
	if !second.OK {
		t.Fatalf("server did not survive handler panic: %+v", second)
	}
}

type nilHandler struct{}

func (nilHandler) Handle(context.Context, *protocol.Request) *protocol.Response { return nil }

func TestNilHandlerResponse_SafeMessage(t *testing.T) {
	_, path, _ := startServer(t, Config{Handler: nilHandler{}})
	resp := dialRequest(t, path, pingPayload("nil"))
	if resp.OK || resp.Error == nil || resp.Error.Message != internalErrorMsg {
		t.Fatalf("nil handler response leaked detail: %+v", resp)
	}
}

type capHandler struct {
	started chan struct{}
	release chan struct{}
	calls   int32
}

func (h *capHandler) Handle(ctx context.Context, req *protocol.Request) *protocol.Response {
	if atomic.AddInt32(&h.calls, 1) == 1 {
		close(h.started)
		<-h.release
	}
	return (FailClosedHandler{}).Handle(ctx, req)
}

func TestConcurrencyCap(t *testing.T) {
	h := &capHandler{started: make(chan struct{}), release: make(chan struct{})}
	_, path, _ := startServer(t, Config{Handler: h, MaxConns: 1})
	firstDone := make(chan error, 1)
	go func() {
		resp, err := dialRequestNoFatal(path, pingPayload("first"))
		if err == nil && !resp.OK {
			err = errors.New("first request was not OK")
		}
		firstDone <- err
	}()
	<-h.started

	secondDone := make(chan error, 1)
	go func() {
		resp, err := dialRequestNoFatal(path, pingPayload("second"))
		if err == nil && !resp.OK {
			err = errors.New("second request was not OK")
		}
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		t.Fatalf("second request bypassed connection cap: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(h.release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
}
