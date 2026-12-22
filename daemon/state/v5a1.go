package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
)

// V5Grant is the daemon-created, single-use authority lease for WRITE_FILE.
type V5Grant struct {
	ID                 string
	PlanHash           string
	ContentHash        string
	SessionID          string
	TaskID             string
	TurnID             string
	RepositoryRealpath string
	WorkingDirectory   string
	Scope              string
	TargetPath         string
	Operation          string
	RiskCeiling        string
	CapabilityToken    string
	LeaseNonce         string
	JudgeID            string
	Verdict            string
	Reason             string
	Status             string
	CreatedAt          int64
	ExpiresAt          int64
	UsedAt             sql.NullInt64
}

// V5GrantMatch is the complete binding presented when a mutation is consumed.
type V5GrantMatch struct {
	PlanHash           string
	SessionID          string
	TaskID             string
	TurnID             string
	RepositoryRealpath string
	WorkingDirectory   string
	Scope              string
	TargetPath         string
	Operation          string
	RiskCeiling        string
	CapabilityToken    string
	LeaseNonce         string
	Content            string
}

func (s *Store) CreateV5Grant(ctx context.Context, g V5Grant) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("state: store is closed")
	}
	if g.Status == "" {
		g.Status = "granted"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO v5a1_grants (
 id, plan_hash, session_id, task_id, turn_id, repository_realpath, content_hash,
 working_directory, scope, target_path, operation, risk_ceiling,
 capability_token, lease_nonce, judge_id, verdict, reason, status,
 created_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.ID, g.PlanHash, g.SessionID, g.TaskID, g.TurnID, g.RepositoryRealpath, g.ContentHash,
		g.WorkingDirectory, g.Scope, g.TargetPath, g.Operation, g.RiskCeiling,
		g.CapabilityToken, g.LeaseNonce, g.JudgeID, g.Verdict, g.Reason, g.Status,
		g.CreatedAt, g.ExpiresAt)
	return err
}

// ConsumeV5Grant atomically validates every binding and marks the lease used.
// A missing row intentionally conflates mismatch, expiry, revocation, and
// replay so the peer receives no useful authority oracle.
func (s *Store) ConsumeV5Grant(ctx context.Context, m V5GrantMatch, now int64) (V5Grant, error) {
	if s == nil || s.db == nil {
		return V5Grant{}, fmt.Errorf("state: store is closed")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return V5Grant{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var g V5Grant
	var used sql.NullInt64
	err = tx.QueryRowContext(ctx, `
SELECT id, plan_hash, session_id, task_id, turn_id, repository_realpath, content_hash,
       working_directory, scope, target_path, operation, risk_ceiling,
       capability_token, lease_nonce, judge_id, verdict, reason, status,
       created_at, expires_at, used_at
FROM v5a1_grants
WHERE plan_hash = ? AND session_id = ? AND task_id = ? AND turn_id = ?
  AND repository_realpath = ? AND working_directory = ? AND scope = ?
  AND target_path = ? AND operation = ? AND risk_ceiling = ?
  AND capability_token = ? AND lease_nonce = ? AND content_hash = ?
  AND status = 'granted' AND used_at IS NULL AND expires_at > ?`,
		m.PlanHash, m.SessionID, m.TaskID, m.TurnID, m.RepositoryRealpath,
		m.WorkingDirectory, m.Scope, m.TargetPath, m.Operation, m.RiskCeiling,
		m.CapabilityToken, m.LeaseNonce, contentHash(m.Content), now).Scan(
		&g.ID, &g.PlanHash, &g.SessionID, &g.TaskID, &g.TurnID,
		&g.RepositoryRealpath, &g.ContentHash, &g.WorkingDirectory, &g.Scope, &g.TargetPath,
		&g.Operation, &g.RiskCeiling, &g.CapabilityToken, &g.LeaseNonce,
		&g.JudgeID, &g.Verdict, &g.Reason, &g.Status, &g.CreatedAt,
		&g.ExpiresAt, &used)
	if err == sql.ErrNoRows {
		return V5Grant{}, ErrNotFound
	}
	if err != nil {
		return V5Grant{}, err
	}
	result, err := tx.ExecContext(ctx, `
UPDATE v5a1_grants SET status = 'used', used_at = ?
WHERE id = ? AND status = 'granted' AND used_at IS NULL`, now, g.ID)
	if err != nil {
		return V5Grant{}, err
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return V5Grant{}, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return V5Grant{}, err
	}
	g.Status = "used"
	g.UsedAt = sql.NullInt64{Int64: now, Valid: true}
	return g, nil
}
func contentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}
