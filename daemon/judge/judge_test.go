package judge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePlanCanonicalHashAndWriteOnly(t *testing.T) {
	repo := t.TempDir()
	target := filepath.Join(repo, "out.txt")
	plan := Plan{
		ID: "p1", SessionID: "s1", TaskID: "t1", TurnID: "u1",
		RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo,
		TargetPath: target, Operation: OperationWriteFile, RiskCeiling: "R1",
		Content: "payload",
	}
	normalized, hash, err := ValidatePlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	if normalized.TargetPath != target || len(hash) != 64 {
		t.Fatalf("unexpected canonical plan/hash: %+v %q", normalized, hash)
	}
	plan.Operation = "PATCH_FILE"
	if _, _, err := ValidatePlan(plan); err == nil {
		t.Fatal("unsupported operation was accepted")
	}
}

func TestValidateDecisionRejectsPathAndRiskEscapes(t *testing.T) {
	repo := t.TempDir()
	target := filepath.Join(repo, "out.txt")
	plan, _, err := ValidatePlan(Plan{
		ID: "p1", SessionID: "s1", TaskID: "t1", TurnID: "u1",
		RepositoryRealpath: repo, WorkingDirectory: repo, Scope: repo,
		TargetPath: target, Operation: OperationWriteFile, RiskCeiling: "R1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDecision(plan, Decision{Verdict: VerdictApproved, JudgeID: "judge", RiskCeiling: "R2", ApprovedPaths: []string{target}}); err == nil {
		t.Fatal("risk escalation was accepted")
	}
	escape := filepath.Join(filepath.Dir(repo), "outside.txt")
	if err := ValidateDecision(plan, Decision{Verdict: VerdictApproved, JudgeID: "judge", RiskCeiling: "R1", ApprovedPaths: []string{escape}}); err == nil {
		t.Fatal("path escape was accepted")
	}
	_ = os.Remove(escape)
}