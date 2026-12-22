package shim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestFileExecutorWritesOnlyAfterTypedRequest(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "out.txt")
	req := &MutationRequest{
		Version: ShimVersion, RequestID: "r", SessionID: "s", TaskID: "t", TurnID: "u",
		Operation: OpWriteFile, Capability: "cap", PlanHash: "plan", LeaseNonce: "nonce", Risk: "R1",
		RepositoryRealpath: dir, WorkingDirectory: dir, Scope: dir, Path: target,
		ContentHash: func() string { h := sha256.Sum256([]byte("hello")); return hex.EncodeToString(h[:]) }(),
		Spec:        &Spec{WriteFile: &WriteFileSpec{Content: []byte("hello"), Mode: 0600}},
	}
	result, err := NewFileExecutor().Execute(context.Background(), req, target)
	if err != nil {
		t.Fatal(err)
	}
	if result.Path != target {
		t.Fatalf("unexpected result: %+v", result)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
	bad := *req
	bad.Operation = OpBuild
	if _, err := NewFileExecutor().Execute(context.Background(), &bad, target); err == nil {
		t.Fatal("non-WRITE_FILE operation was executed")
	}
}
