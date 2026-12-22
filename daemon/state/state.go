// Package state provides the Engineering Gate daemon's transactional SQLite
// state store.
//
// The store is the single source of truth for authorization state: sessions,
// tasks, turns, plans, judge decisions, approval leases, capabilities,
// mutation requests/results, evidence, verification runs, blocks, audit
// events, and locks/conflicts. The plugin (potentially adversarial) never
// touches the database directly; it reaches the daemon only through the
// protocol package, and the daemon enforces that all writes are scoped to the
// correct session/task/turn.
//
// Dependencies: the store uses the pure-Go modernc.org/sqlite driver (no
// cgo), which is the narrowly justified exception to "standard library only":
// SQLite is not part of the standard library and re-implementing it is out of
// scope and unsafe.
package state

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// driverName is the sql driver registered by modernc.org/sqlite.
const driverName = "sqlite"

// Store wraps a SQLite database and exposes transactional access to the
// Engineering Gate state model.
type Store struct {
	db  *sql.DB
	dsn string
}

// dsn builds the driver connection string for path. An empty path or
// ":memory:" selects a private in-memory database (see Open).
//
// The _pragma query parameters are applied to every connection the driver
// opens, so foreign_keys and busy_timeout are always active:
//   - foreign_keys(1) makes the ON DELETE CASCADE constraints real,
//   - busy_timeout(5000) lets a writer wait for a busy lock instead of
//     failing immediately with "database is locked",
//   - journal_mode(WAL) (file databases only) allows concurrent readers
//     alongside the single writer.
func dsn(path string) string {
	pragmas := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	if path == "" || path == ":memory:" {
		return "file::memory:?" + pragmas
	}
	return "file:" + path + "?" + pragmas + "&_pragma=journal_mode(WAL)"
}

// Open opens (creating if necessary) the state database at path and applies
// all pending migrations. An empty path or ":memory:" opens a private
// in-memory database.
//
// Open fails closed: if the database cannot be reached (e.g. the parent
// directory does not exist) or the schema cannot be applied, it returns an
// error and no partially-initialised store is returned.
func Open(path string) (*Store, error) {
	db, err := sql.Open(driverName, dsn(path))
	if err != nil {
		return nil, fmt.Errorf("state: open %q: %w", path, err)
	}
	s := &Store{db: db, dsn: dsn(path)}

	// In-memory databases are per-connection in SQLite, so a single
	// connection is required for them to behave as one database. File
	// databases use WAL + busy_timeout and may use the default pool.
	if path == "" || path == ":memory:" {
		db.SetMaxOpenConns(1)
	}

	// sql.Open is lazy; migrate forces a real connection so an unusable
	// path is reported here rather than on the first query.
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: migrate %q: %w", path, err)
	}
	return s, nil
}

// Close releases the underlying database handle. It is safe to call more than
// once. After Close, every operation returns an error rather than panicking.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ping verifies the database is reachable. It is useful for health checks and
// for surfacing "database unavailable" conditions early.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("state: store is closed")
	}
	return s.db.PingContext(ctx)
}

// DB exposes the underlying handle for advanced queries and tooling. The
// service layer should prefer the typed methods and WithTx.
func (s *Store) DB() *sql.DB {
	return s.db
}

// NowMillis returns the current unix epoch time in milliseconds, the unit used
// for all state timestamps.
func NowMillis() int64 {
	return time.Now().UnixMilli()
}

// WithTx runs fn inside a transaction. If fn returns an error the transaction
// is rolled back and the error is returned unchanged; otherwise it is
// committed. This is the single choke point for multi-statement atomicity.
func (s *Store) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("state: store is closed")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("state: begin tx: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("state: commit tx: %w", err)
	}
	return nil
}

// ── Migrations ──────────────────────────────────────────────────────────────

// migrate applies all pending migrations in version order. Each migration
// runs in its own transaction.
func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	for _, m := range migrations {
		applied, err := s.migrationApplied(ctx, m.version)
		if err != nil {
			return err
		}
		if applied {
			continue
		}
		if err := s.applyMigration(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrationApplied(ctx context.Context, version int) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM schema_migrations WHERE version = ?`, version,
	).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("state: query migration %d: %w", version, err)
	}
	return true, nil
}

func (s *Store) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("state: begin migration %d: %w", m.version, err)
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("state: migration %d (%s): %w", m.version, m.name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.version, m.name, NowMillis(),
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("state: record migration %d: %w", m.version, err)
	}
	return tx.Commit()
}

// ListTables returns the user table names present in the database, for schema
// verification and tooling.
func (s *Store) ListTables(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`,
	)
	if err != nil {
		return nil, fmt.Errorf("state: list tables: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// ── Typed records ───────────────────────────────────────────────────────────

// Session is a Hermes conversation/session.
type Session struct {
	ID        string
	Status    string
	Metadata  string
	CreatedAt int64
	UpdatedAt int64
}

// Task is a unit of work within a session.
type Task struct {
	ID        string
	SessionID string
	Status    string
	Label     string
	Metadata  string
	CreatedAt int64
	UpdatedAt int64
}

// Turn is a single conversation turn within a task.
type Turn struct {
	ID        string
	SessionID string
	TaskID    string
	Status    string
	OpenedAt  int64
	ClosedAt  int64 // 0 while the turn is open
}

// AuditEvent is an append-only audit record.
type AuditEvent struct {
	ID        string
	SessionID string
	TaskID    string // may be empty (session-level event)
	TurnID    string // may be empty (session/task-level event)
	Event     string
	Actor     string
	Payload   string
	CreatedAt int64
}

// nullIfEmpty returns SQL NULL for empty strings so that optional foreign
// keys and text columns are stored as NULL rather than "".
func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullIfZero returns SQL NULL for zero so optional INTEGER columns (e.g. a
// turn's closed_at) are stored as NULL rather than 0.
func nullIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// CreateSession inserts a new session. It fails if the ID already exists.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	if sess.CreatedAt == 0 {
		sess.CreatedAt = NowMillis()
	}
	if sess.UpdatedAt == 0 {
		sess.UpdatedAt = sess.CreatedAt
	}
	if sess.Status == "" {
		sess.Status = "active"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, status, metadata, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)`,
		sess.ID, sess.Status, sess.Metadata, sess.CreatedAt, sess.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("state: create session %q: %w", sess.ID, err)
	}
	return nil
}

// GetSession returns the session with the given id, or ErrNotFound.
func (s *Store) GetSession(ctx context.Context, id string) (*Session, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, status, metadata, created_at, updated_at FROM sessions WHERE id = ?`, id,
	)
	var sess Session
	if err := row.Scan(&sess.ID, &sess.Status, &sess.Metadata, &sess.CreatedAt, &sess.UpdatedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("state: get session %q: %w", id, err)
	}
	return &sess, nil
}

// CreateTask inserts a new task scoped to an existing session. The session
// must exist (foreign key enforced).
func (s *Store) CreateTask(ctx context.Context, t Task) error {
	if t.CreatedAt == 0 {
		t.CreatedAt = NowMillis()
	}
	if t.UpdatedAt == 0 {
		t.UpdatedAt = t.CreatedAt
	}
	if t.Status == "" {
		t.Status = "open"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tasks (id, session_id, status, label, metadata, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.SessionID, t.Status, t.Label, t.Metadata, t.CreatedAt, t.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("state: create task %q: %w", t.ID, err)
	}
	return nil
}

// GetTask returns the task with the given id, or ErrNotFound.
func (s *Store) GetTask(ctx context.Context, id string) (*Task, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, session_id, status, label, metadata, created_at, updated_at FROM tasks WHERE id = ?`, id,
	)
	var t Task
	if err := row.Scan(&t.ID, &t.SessionID, &t.Status, &t.Label, &t.Metadata, &t.CreatedAt, &t.UpdatedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("state: get task %q: %w", id, err)
	}
	return &t, nil
}

// OpenTurn inserts a new open turn bound to an existing task.
func (s *Store) OpenTurn(ctx context.Context, t Turn) error {
	if t.OpenedAt == 0 {
		t.OpenedAt = NowMillis()
	}
	if t.Status == "" {
		t.Status = "open"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO turns (id, session_id, task_id, status, opened_at, closed_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.SessionID, t.TaskID, t.Status, t.OpenedAt, nullIfZero(t.ClosedAt),
	)
	if err != nil {
		return fmt.Errorf("state: open turn %q: %w", t.ID, err)
	}
	return nil
}

// GetTurn returns the turn with the given id, or ErrNotFound.
func (s *Store) GetTurn(ctx context.Context, id string) (*Turn, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, session_id, task_id, status, opened_at, closed_at FROM turns WHERE id = ?`, id,
	)
	var t Turn
	var closedAt sql.NullInt64
	if err := row.Scan(&t.ID, &t.SessionID, &t.TaskID, &t.Status, &t.OpenedAt, &closedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("state: get turn %q: %w", id, err)
	}
	t.ClosedAt = closedAt.Int64
	return &t, nil
}

// RecordAudit appends an audit event. TaskID/TurnID are optional (stored as
// NULL when empty).
func (s *Store) RecordAudit(ctx context.Context, a AuditEvent) error {
	if a.CreatedAt == 0 {
		a.CreatedAt = NowMillis()
	}
	if a.Actor == "" {
		a.Actor = "plugin"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_events (id, session_id, task_id, turn_id, event, actor, payload, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.SessionID, nullIfEmpty(a.TaskID), nullIfEmpty(a.TurnID), a.Event, a.Actor, a.Payload, a.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("state: record audit %q: %w", a.ID, err)
	}
	return nil
}

// ListAudit returns audit events for a session in chronological order, capped
// at limit (limit <= 0 means no cap).
func (s *Store) ListAudit(ctx context.Context, sessionID string, limit int) ([]AuditEvent, error) {
	q := `SELECT id, session_id, task_id, turn_id, event, actor, payload, created_at
	      FROM audit_events WHERE session_id = ? ORDER BY created_at ASC, rowid ASC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.QueryContext(ctx, q, sessionID)
	if err != nil {
		return nil, fmt.Errorf("state: list audit: %w", err)
	}
	defer rows.Close()

	var out []AuditEvent
	for rows.Next() {
		var a AuditEvent
		var taskID, turnID sql.NullString
		if err := rows.Scan(&a.ID, &a.SessionID, &taskID, &turnID, &a.Event, &a.Actor, &a.Payload, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.TaskID = taskID.String
		a.TurnID = turnID.String
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAudit returns the number of audit events recorded for a session. Used
// by concurrency tests to assert no lost writes.
func (s *Store) CountAudit(ctx context.Context, sessionID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_events WHERE session_id = ?`, sessionID,
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("state: count audit: %w", err)
	}
	return n, nil
}

// ErrNotFound is returned by typed getters when a record does not exist.
var ErrNotFound = fmt.Errorf("state: not found")
