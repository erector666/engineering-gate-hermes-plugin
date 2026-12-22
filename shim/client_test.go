package shim

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestSocketClientBindsResponseAndGrant(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "gate.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		var req wireRequest
		if err := json.NewDecoder(conn).Decode(&req); err != nil {
			done <- err
			return
		}
		if req.Op != "mutation.authorize" || req.RequestID != "r" {
			done <- &testError{"request binding mismatch"}
			return
		}
		payload, _ := json.Marshal(wireGrant{Authorized: true, ContentHash: "2bb80d537b1da3e38bd30361aa855686bde0ba5f5f0f4f9c8c0b4c2f6e2b7b7d", PlanHash: "hash", SessionID: "s", TaskID: "t", TurnID: "u", RepositoryRealpath: "/repo", WorkingDirectory: "/repo", Scope: "/repo", TargetPath: "/repo/out", Operation: string(OpWriteFile), RiskCeiling: "R1", CapabilityToken: "cap", LeaseNonce: "nonce", ExpiresAt: time.Now().Add(time.Minute).UnixMilli()})
		resp, _ := json.Marshal(wireResponse{Version: daemonProtocolVersion, RequestID: req.RequestID, Op: req.Op, OK: true, Payload: payload})
		_, err = conn.Write(resp)
		done <- err
	}()
	req := &MutationRequest{Version: ShimVersion, RequestID: "r", SessionID: "s", TaskID: "t", TurnID: "u", Operation: OpWriteFile, Capability: "cap", PlanHash: "hash", LeaseNonce: "nonce", Risk: "R1", ContentHash: "2bb80d537b1da3e38bd30361aa855686bde0ba5f5f0f4f9c8c0b4c2f6e2b7b7d", RepositoryRealpath: "/repo", WorkingDirectory: "/repo", Scope: "/repo", Path: "/repo/out", Spec: &Spec{WriteFile: &WriteFileSpec{Content: []byte("x")}}}
	grant, err := NewSocketClient(socketPath).Authorize(context.Background(), req, "/repo", "/repo/out")
	if err != nil {
		t.Fatal(err)
	}
	if grant.Capability != "cap" || grant.LeaseNonce != "nonce" || grant.PlanHash != "hash" {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type testError struct{ message string }

func (e *testError) Error() string { return e.message }
