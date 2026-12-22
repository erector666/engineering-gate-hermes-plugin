// Package judge defines the daemon-owned plan review contract.
//
// The worker can submit a plan, but it cannot supply the authority decision.
// A production runner is deliberately injected by the trusted daemon process;
// this slice supplies only the strict contract and deterministic test runner.
package judge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	OperationWriteFile = "WRITE_FILE"
	VerdictApproved    = "APPROVED"
	VerdictRejected    = "REJECTED"
	VerdictClarify     = "NEEDS_CLARIFICATION"
	MaxPlanBytes       = 1 << 20
	MaxPathBytes       = 4096
)

type Plan struct {
	ID                 string   `json:"id"`
	SessionID          string   `json:"session_id"`
	TaskID             string   `json:"task_id"`
	TurnID             string   `json:"turn_id"`
	RepositoryRealpath string   `json:"repository_realpath"`
	WorkingDirectory   string   `json:"working_directory"`
	Scope              string   `json:"scope"`
	TargetPath         string   `json:"target_path"`
	Operation          string   `json:"operation"`
	RiskCeiling        string   `json:"risk_ceiling"`
	Content            string   `json:"content"`
	ApprovedPaths      []string `json:"approved_paths"`
}

type Decision struct {
	Verdict       string   `json:"verdict"`
	JudgeID       string   `json:"judge_id"`
	Reason        string   `json:"reason"`
	RiskCeiling   string   `json:"risk_ceiling"`
	ApprovedPaths []string `json:"approved_paths"`
}

type Runner interface {
	Review(context.Context, Plan) (Decision, error)
}

// DirectRunner is the daemon-owned Judge adapter. It invokes exactly one
// configured executable with no arguments (the plan is supplied on stdin),
// never through a shell or a generic worker runner. Its stdout is a bounded,
// closed JSON decision schema; every process or parse failure denies.
type DirectRunner struct {
	Command        string
	Timeout        time.Duration
	MaxOutputBytes int
}

const (
	DefaultRunnerTimeout = 10 * time.Second
	DefaultRunnerOutput  = 64 << 10
)

func (r DirectRunner) Review(ctx context.Context, plan Plan) (Decision, error) {
	if r.Command == "" || strings.TrimSpace(r.Command) != r.Command {
		return Decision{}, errors.New("judge: direct runner command is not configured")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultRunnerTimeout
	}
	limit := r.MaxOutputBytes
	if limit <= 0 {
		limit = DefaultRunnerOutput
	}
	input, err := json.Marshal(plan)
	if err != nil {
		return Decision{}, errors.New("judge: encode plan")
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(callCtx, r.Command) // fixed argv; no shell
	cmd.Stdin = bytes.NewReader(input)
	var output limitedBuffer
	output.limit = limit
	cmd.Stdout = &output
	cmd.Stderr = &limitedBuffer{limit: 4096}
	err = cmd.Run()
	if callCtx.Err() != nil {
		return Decision{}, fmt.Errorf("judge: direct runner timeout: %w", callCtx.Err())
	}
	if output.truncated() {
		return Decision{}, errors.New("judge: output exceeds bound")
	}
	if err != nil {
		return Decision{}, fmt.Errorf("judge: direct runner failed: %w", err)
	}
	return parseDirectDecision(output.Bytes())
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		n := b.limit - b.Len()
		if n > 0 {
			_, _ = b.Buffer.Write(p[:n])
		}
		return len(p), io.ErrShortWrite
	}
	return b.Buffer.Write(p)
}
func (b *limitedBuffer) truncated() bool { return b.Len() >= b.limit }

type directDecision struct {
	Verdict       string   `json:"verdict"`
	JudgeID       string   `json:"judge_id"`
	Reason        string   `json:"reason"`
	RiskCeiling   string   `json:"risk_ceiling"`
	ApprovedPaths []string `json:"approved_paths"`
}

func parseDirectDecision(raw []byte) (Decision, error) {
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return Decision{}, errors.New("judge: malformed verdict JSON")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return Decision{}, errors.New("judge: trailing verdict JSON")
	}
	allowed := map[string]bool{"verdict": true, "judge_id": true, "reason": true, "risk_ceiling": true, "approved_paths": true}
	for key := range fields {
		if !allowed[key] {
			return Decision{}, fmt.Errorf("judge: unknown verdict field %q", key)
		}
	}
	for key := range allowed {
		if _, ok := fields[key]; !ok {
			return Decision{}, fmt.Errorf("judge: missing verdict field %q", key)
		}
	}
	encoded, _ := json.Marshal(fields)
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var out directDecision
	if err := decoder.Decode(&out); err != nil {
		return Decision{}, errors.New("judge: invalid verdict schema")
	}
	if out.Verdict != VerdictApproved && out.Verdict != VerdictRejected && out.Verdict != VerdictClarify {
		return Decision{}, errors.New("judge: invalid verdict")
	}
	return Decision{Verdict: out.Verdict, JudgeID: out.JudgeID, Reason: out.Reason, RiskCeiling: out.RiskCeiling, ApprovedPaths: out.ApprovedPaths}, nil
}

// StaticRunner is a deterministic runner for isolated tests. It is not a live
// provider adapter and must not be used as a production authority source.
type StaticRunner struct {
	Decision Decision
	Err      error
}

func (r StaticRunner) Review(_ context.Context, _ Plan) (Decision, error) {
	if r.Err != nil {
		return Decision{}, r.Err
	}
	return r.Decision, nil
}

func ValidatePlan(p Plan) (Plan, string, error) {
	if p.ID == "" || p.SessionID == "" || p.TaskID == "" || p.TurnID == "" {
		return Plan{}, "", errors.New("judge: plan identity is required")
	}
	if len(p.Content) > MaxPlanBytes {
		return Plan{}, "", errors.New("judge: plan content exceeds bound")
	}
	if p.Operation != OperationWriteFile {
		return Plan{}, "", fmt.Errorf("judge: unsupported operation %q", p.Operation)
	}
	if !validRisk(p.RiskCeiling) || p.RiskCeiling == "R4" {
		return Plan{}, "", errors.New("judge: invalid or prohibited risk ceiling")
	}
	for _, value := range []string{p.RepositoryRealpath, p.WorkingDirectory, p.Scope, p.TargetPath} {
		if value == "" || len(value) > MaxPathBytes || strings.TrimSpace(value) != value {
			return Plan{}, "", errors.New("judge: invalid path binding")
		}
	}
	var err error
	if p.RepositoryRealpath, err = canonicalExistingDirectory(p.RepositoryRealpath); err != nil {
		return Plan{}, "", fmt.Errorf("judge: repository path: %w", err)
	}
	if p.WorkingDirectory, err = canonicalExistingDirectory(p.WorkingDirectory); err != nil {
		return Plan{}, "", fmt.Errorf("judge: working directory: %w", err)
	}
	if p.Scope, err = canonicalExistingDirectory(p.Scope); err != nil {
		return Plan{}, "", fmt.Errorf("judge: scope: %w", err)
	}
	if p.TargetPath, err = canonicalPath(p.TargetPath); err != nil {
		return Plan{}, "", fmt.Errorf("judge: target path: %w", err)
	}
	if !inScope(p.RepositoryRealpath, p.WorkingDirectory) || !inScope(p.WorkingDirectory, p.Scope) || !inScope(p.Scope, p.TargetPath) {
		return Plan{}, "", errors.New("judge: target and scope must remain inside repository")
	}
	if len(p.ApprovedPaths) == 0 {
		p.ApprovedPaths = []string{p.TargetPath}
	}
	for i, path := range p.ApprovedPaths {
		p.ApprovedPaths[i], err = canonicalPath(path)
		if err != nil || !inScope(p.Scope, p.ApprovedPaths[i]) {
			return Plan{}, "", errors.New("judge: approved path is outside scope")
		}
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return Plan{}, "", fmt.Errorf("judge: canonical plan: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return p, hex.EncodeToString(sum[:]), nil
}

func ValidateDecision(plan Plan, d Decision) error {
	if d.Verdict != VerdictApproved && d.Verdict != VerdictRejected && d.Verdict != VerdictClarify {
		return fmt.Errorf("judge: invalid verdict %q", d.Verdict)
	}
	if d.JudgeID == "" || len(d.JudgeID) > 256 {
		return errors.New("judge: judge identity is required")
	}
	if d.Verdict != VerdictApproved {
		return nil
	}
	if d.RiskCeiling != plan.RiskCeiling || !validRisk(d.RiskCeiling) || d.RiskCeiling == "R4" {
		return errors.New("judge: approved risk ceiling does not match plan")
	}
	if len(d.ApprovedPaths) == 0 {
		return errors.New("judge: approved paths are required")
	}
	for _, approved := range d.ApprovedPaths {
		canonical, err := canonicalPath(approved)
		if err != nil || !inScope(plan.Scope, canonical) || canonical != plan.TargetPath {
			return errors.New("judge: decision path is not the exact planned target")
		}
	}
	return nil
}

func validRisk(risk string) bool {
	return risk == "R0" || risk == "R1" || risk == "R2" || risk == "R3" || risk == "R4"
}

func inScope(scope, path string) bool {
	if scope == path {
		return true
	}
	return strings.HasPrefix(path, scope+string(filepath.Separator))
}

func canonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	cur := abs
	var tail []string
	for {
		resolved, evalErr := filepath.EvalSymlinks(cur)
		if evalErr == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", evalErr
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
func canonicalExistingDirectory(path string) (string, error) {
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	canonical, err = filepath.Abs(filepath.Clean(canonical))
	if err != nil {
		return "", err
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("path is not a directory")
	}
	return canonical, nil
}
