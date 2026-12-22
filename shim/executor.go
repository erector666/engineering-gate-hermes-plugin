package shim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
)

// FileExecutor is the only production executor in V5-A1. It performs direct
// file I/O after the Shim has verified daemon authorization; it never invokes a
// shell, terminal, generic command, or evaluator.
type FileExecutor struct{}

func NewFileExecutor() *FileExecutor { return &FileExecutor{} }

func (e *FileExecutor) Execute(_ context.Context, req *MutationRequest, canonicalPath string) (*Result, error) {
	if req == nil || req.Operation != OpWriteFile || req.Spec == nil || req.Spec.WriteFile == nil {
		return nil, fmt.Errorf("only WRITE_FILE is supported")
	}
	if canonicalPath == "" {
		return nil, fmt.Errorf("empty canonical path")
	}
	digest := sha256.Sum256(req.Spec.WriteFile.Content)
	if req.ContentHash == "" || req.ContentHash != hex.EncodeToString(digest[:]) {
		return nil, fmt.Errorf("content hash mismatch")
	}
	mode := os.FileMode(req.Spec.WriteFile.Mode)
	if mode == 0 {
		mode = 0600
	}
	file, err := os.OpenFile(canonicalPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return nil, fmt.Errorf("open authorized target: %w", err)
	}
	if _, err := file.Write(req.Spec.WriteFile.Content); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("write authorized target: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("sync authorized target: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close authorized target: %w", err)
	}
	return &Result{RequestID: req.RequestID, Operation: req.Operation, Path: canonicalPath, Detail: "WRITE_FILE completed"}, nil
}
