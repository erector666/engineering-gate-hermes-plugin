package state

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func openMemory(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ── Schema ─────────────────────────────────────────────────────────────────

func TestOpen_AppliesFullSchema(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	tables, err := s.ListTables(ctx)
	if err != nil {
		t.Fatalf("ListTables: %v", err)
	}
	have := make(map[string]bool, len(tables))
	for _, name := range tables {
		have[name] = true
	}
	for _, want := range tableNames {
		if !have[want] {
			t.Errorf("missing table %q (have %v)", want, tables)
		}
	}
	if !have["schema_migrations"] {
		t.Errorf("missing schema_migrations table")
	}
	if len(tableNames) != 15 {
		t.Errorf("expected 15 domain tables, got %d", len(tableNames))
	}
}

func TestMigration_AppliesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")

	s1, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s2.Close()

	var count int
	if err := s2.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if count != len(migrations) {
		t.Fatalf("want exactly %d applied migrations, got %d", len(migrations), count)
	}
	var ver int
	var name string
	if err := s2.db.QueryRow(`SELECT version, name FROM schema_migrations WHERE version = 1`).Scan(&ver, &name); err != nil {
		t.Fatalf("read migration row: %v", err)
	}
	if ver != 1 || name != "initial_schema" {
		t.Fatalf("unexpected migration row: version=%d name=%q", ver, name)
	}
}

// ── Transactions ───────────────────────────────────────────────────────────

func TestWithTx_RollbackOnError(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (id, status, metadata, created_at, updated_at) VALUES ('sess-rb','active','{}',1,1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO tasks (id, session_id, status, label, metadata, created_at, updated_at) VALUES ('task-rb','sess-rb','open','','{}',1,1)`); err != nil {
			return err
		}
		return fmt.Errorf("boom")
	})
	if err == nil {
		t.Fatal("expected rollback error from WithTx")
	}
	if _, err := s.GetSession(ctx, "sess-rb"); err != ErrNotFound {
		t.Errorf("session should not exist after rollback, got %v", err)
	}
	if _, err := s.GetTask(ctx, "task-rb"); err != ErrNotFound {
		t.Errorf("task should not exist after rollback, got %v", err)
	}
}

func TestWithTx_Commit(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (id, status, metadata, created_at, updated_at) VALUES ('sess-c','active','{}',1,1)`)
		return err
	})
	if err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	sess, err := s.GetSession(ctx, "sess-c")
	if err != nil {
		t.Fatalf("GetSession after commit: %v", err)
	}
	if sess.ID != "sess-c" {
		t.Fatalf("wrong session: %q", sess.ID)
	}
}

// ── Fail-closed behaviour ──────────────────────────────────────────────────

func TestOpen_UnavailablePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "state.db")
	s, err := Open(path)
	if err == nil {
		t.Fatalf("expected error opening unreachable path %q", path)
	}
	if s != nil {
		t.Fatal("expected nil store on failed Open")
	}
}

func TestClose_FailClosed(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Every mutation/read path must return an error, never panic.
	if err := s.CreateSession(ctx, Session{ID: "x"}); err == nil {
		t.Error("CreateSession after Close should error")
	}
	if _, err := s.GetSession(ctx, "x"); err == nil {
		t.Error("GetSession after Close should error")
	}
	if err := s.WithTx(ctx, func(tx *sql.Tx) error { return nil }); err == nil {
		t.Error("WithTx after Close should error")
	}
	if err := s.RecordAudit(ctx, AuditEvent{ID: "a", SessionID: "x"}); err == nil {
		t.Error("RecordAudit after Close should error")
	}
	if err := s.Ping(ctx); err == nil {
		t.Error("Ping after Close should error")
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close should be safe, got %v", err)
	}
}

// ── Referential integrity ──────────────────────────────────────────────────

func TestForeignKeys_Enforced(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if err := s.CreateTask(ctx, Task{ID: "orphan", SessionID: "no-session"}); err == nil {
		t.Error("task with missing session should fail")
	}
	if err := s.CreateSession(ctx, Session{ID: "s"}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := s.OpenTurn(ctx, Turn{ID: "orphan-turn", SessionID: "s", TaskID: "no-task"}); err == nil {
		t.Error("turn with missing task should fail")
	}
	if err := s.RecordAudit(ctx, AuditEvent{ID: "orphan-audit", SessionID: "no-session"}); err == nil {
		t.Error("audit with missing session should fail")
	}
}

func TestCascadeDelete_SessionTearsDownTree(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if err := s.CreateSession(ctx, Session{ID: "s"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTask(ctx, Task{ID: "t", SessionID: "s"}); err != nil {
		t.Fatal(err)
	}
	if err := s.OpenTurn(ctx, Turn{ID: "u", SessionID: "s", TaskID: "t"}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = 's'`); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := s.GetTask(ctx, "t"); err != ErrNotFound {
		t.Errorf("task should be cascade-deleted, got %v", err)
	}
	if _, err := s.GetTurn(ctx, "u"); err != ErrNotFound {
		t.Errorf("turn should be cascade-deleted, got %v", err)
	}
}

// ── Session isolation ──────────────────────────────────────────────────────

func TestSessionIsolation(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if err := s.CreateSession(ctx, Session{ID: "sA"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, Session{ID: "sB"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTask(ctx, Task{ID: "taskA", SessionID: "sA"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTask(ctx, Task{ID: "taskB", SessionID: "sB"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAudit(ctx, AuditEvent{ID: "audA", SessionID: "sA", Event: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAudit(ctx, AuditEvent{ID: "audB", SessionID: "sB", Event: "x"}); err != nil {
		t.Fatal(err)
	}

	aList, err := s.ListAudit(ctx, "sA", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(aList) != 1 || aList[0].ID != "audA" {
		t.Errorf("session A saw %d events (want 1, audA): %+v", len(aList), aList)
	}

	ta, err := s.GetTask(ctx, "taskA")
	if err != nil {
		t.Fatal(err)
	}
	if ta.SessionID != "sA" {
		t.Errorf("taskA bound to %q, want sA", ta.SessionID)
	}
}

func TestConcurrentSessions_Isolated(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()

	const sessions = 6
	const perSession = 10

	for i := 0; i < sessions; i++ {
		if err := s.CreateSession(ctx, Session{ID: fmt.Sprintf("sess-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, sessions*perSession)
	for i := 0; i < sessions; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sid := fmt.Sprintf("sess-%d", i)
			for j := 0; j < perSession; j++ {
				errs <- s.RecordAudit(ctx, AuditEvent{
					ID:        fmt.Sprintf("%s-evt-%d", sid, j),
					SessionID: sid,
					Event:     "x",
				})
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent audit write failed: %v", err)
		}
	}

	for i := 0; i < sessions; i++ {
		sid := fmt.Sprintf("sess-%d", i)
		n, err := s.CountAudit(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		if n != perSession {
			t.Errorf("%s: want %d audit events, got %d", sid, perSession, n)
		}
	}
}

func TestConcurrentAudit_NoLostWrites(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()

	if err := s.CreateSession(ctx, Session{ID: "sess-conc"}); err != nil {
		t.Fatal(err)
	}

	const n = 30
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.RecordAudit(ctx, AuditEvent{
				ID:        fmt.Sprintf("evt-%d", i),
				SessionID: "sess-conc",
				Event:     "x",
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent audit write failed: %v", err)
		}
	}

	got, err := s.CountAudit(ctx, "sess-conc")
	if err != nil {
		t.Fatal(err)
	}
	if got != n {
		t.Fatalf("lost writes under concurrency: want %d, got %d", n, got)
	}
}

// ── Typed getters ──────────────────────────────────────────────────────────

func TestTypedGetters_NotFound(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if _, err := s.GetSession(ctx, "missing"); err != ErrNotFound {
		t.Errorf("GetSession: want ErrNotFound, got %v", err)
	}
	if _, err := s.GetTask(ctx, "missing"); err != ErrNotFound {
		t.Errorf("GetTask: want ErrNotFound, got %v", err)
	}
	if _, err := s.GetTurn(ctx, "missing"); err != ErrNotFound {
		t.Errorf("GetTurn: want ErrNotFound, got %v", err)
	}
}

func TestListAudit_Limit(t *testing.T) {
	s := openMemory(t)
	ctx := context.Background()

	if err := s.CreateSession(ctx, Session{ID: "s"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := s.RecordAudit(ctx, AuditEvent{ID: fmt.Sprintf("a%d", i), SessionID: "s", Event: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListAudit(ctx, "s", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 (capped), got %d", len(list))
	}
}
