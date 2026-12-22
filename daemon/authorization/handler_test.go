package authorization

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/erector666/engineering-gate-hermes-plugin/daemon/protocol"
	"github.com/erector666/engineering-gate-hermes-plugin/daemon/server"
)

func startSocketServer(t *testing.T, handler *Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "engineering-gate.sock")
	srv, err := server.New(server.Config{SocketPath: path, Handler: handler})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("unix", path, 50*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("socket did not start: %v", dialErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("server did not stop")
		}
	})
	return path
}

func socketRequest(t *testing.T, path string, req protocol.Request) protocol.Response {
	t.Helper()
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(body); err != nil {
		t.Fatal(err)
	}
	if unix, ok := conn.(*net.UnixConn); ok {
		_ = unix.CloseWrite()
	}
	responseBody, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	var response protocol.Response
	if err := json.Unmarshal(responseBody, &response); err != nil {
		t.Fatalf("decode response %q: %v", responseBody, err)
	}
	return response
}

func socketEnvelope(id string, op protocol.Operation, payload any) protocol.Request {
	body, _ := json.Marshal(payload)
	return protocol.Request{Version: protocol.ProtocolVersion, RequestID: id, SessionID: sessionID, TaskID: taskID, TurnID: turnID, Op: op, Payload: body}
}

func TestSocketDeniesAuthorityMinting(t *testing.T) {
	path := startSocketServer(t, NewHandler(New(nil)))
	for _, op := range []protocol.Operation{protocol.OpJudgeDecisionRecord, protocol.OpLeaseAcquire, protocol.OpCapabilityDeclare} {
		resp := socketRequest(t, path, socketEnvelope("deny-"+string(op), op, map[string]any{"approved": true, "verdict": "APPROVED", "capability_token": "forged", "lease_nonce": "forged"}))
		if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrCodeUnauthorized {
			t.Fatalf("%s was not denied: %+v", op, resp)
		}
	}
}

func TestSocketRejectsUnknownMutationFields(t *testing.T) {
	path := startSocketServer(t, NewHandler(New(nil)))
	resp := socketRequest(t, path, socketEnvelope("invalid", protocol.OpMutationRecord, map[string]any{"capability_token": "x", "extra": true}))
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrCodeInvalidRequest {
		t.Fatalf("unknown mutation field was not rejected: %+v", resp)
	}
}

func TestSocketPingAndBoundMutation(t *testing.T) {
	f := newFixture(t)
	f.grant(t)
	path := startSocketServer(t, NewHandler(f.svc))
	ping := socketRequest(t, path, protocol.Request{Version: protocol.ProtocolVersion, RequestID: "ping", Op: protocol.OpPing})
	if !ping.OK {
		t.Fatalf("ping failed: %+v", ping)
	}
	mutation := socketEnvelope("socket-mutation-1", protocol.OpMutationRecord, map[string]string{
		"capability_token": f.token, "lease_nonce": f.nonce, "scope": "/workspace",
		"target": "/workspace/file.txt", "risk": "R1",
	})
	resp := socketRequest(t, path, mutation)
	if !resp.OK {
		t.Fatalf("bound mutation was denied: %+v", resp)
	}
	var result mutationResponse
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "authorized" || result.LeaseID == "" {
		t.Fatalf("bad mutation response: %+v", result)
	}
	mutation.RequestID = "socket-mutation-2"
	resp = socketRequest(t, path, mutation)
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrCodeUnauthorized {
		t.Fatalf("replayed socket mutation was accepted: %+v", resp)
	}
}

func TestSocketDoesNotLeakAuthorizationErrors(t *testing.T) {
	f := newFixture(t)
	path := startSocketServer(t, NewHandler(f.svc))
	resp := socketRequest(t, path, socketEnvelope("no-authority", protocol.OpMutationRecord, map[string]string{
		"capability_token": "missing", "lease_nonce": "missing", "scope": "/workspace", "target": "x", "risk": "R1",
	}))
	if resp.OK || resp.Error == nil || resp.Error.Code != protocol.ErrCodeUnauthorized {
		t.Fatalf("missing authority response: %+v", resp)
	}
	if resp.Error.Message != "mutation authorization denied" {
		t.Fatalf("authorization details leaked: %q", resp.Error.Message)
	}
	_ = os.ErrNotExist
}
