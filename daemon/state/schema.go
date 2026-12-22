package state

// This file holds the ordered schema migrations. Migrations are append-only:
// once a migration ships, it must never be edited in place — add a new one.
// Each migration is applied inside a transaction so a partial application
// cannot leave the database half-migrated.

// migration is a single versioned, named schema step.
type migration struct {
	version int
	name    string
	sql     string
}

// migrations is the ordered list applied on Open. Version numbers are
// strictly increasing.
var migrations = []migration{
	{version: 1, name: "initial_schema", sql: initialSchema},
	{version: 2, name: "v5a1_authority", sql: v5a1Schema},
	{version: 3, name: "v5a1_content_hash", sql: v5a1ContentHashMigration},
}

// Table names in migration order. Used by tests to assert the full schema is
// present and by future tooling.
var tableNames = []string{
	"sessions",
	"tasks",
	"turns",
	"plans",
	"judge_decisions",
	"approval_leases",
	"capabilities",
	"mutation_requests",
	"mutation_results",
	"evidence",
	"verification_runs",
	"blocks",
	"audit_events",
	"locks_or_conflicts",
	"v5a1_grants",
}

// initialSchema creates the full Engineering Gate state model.
//
// Conventions:
//   - Primary keys are TEXT so the plugin controls its own identifiers
//     (session/task/turn IDs are already strings in the Hermes runtime).
//   - Timestamps are INTEGER unix epoch milliseconds (see NowMillis).
//   - JSON-shaped columns are stored as TEXT; they are validated at the
//     operation layer, not here.
//   - Foreign keys use ON DELETE CASCADE so a session's entire tree is torn
//     down atomically; foreign_keys is enabled on every connection in Open.
//
// Authorization boundary: every authority-bearing attribute — a judge
// decision's verdict/approval, a lease's grant status and nonce, a
// capability's token, a block/lock's setter, a verification verdict — is a
// column the *server* derives. The worker-facing record operations write only
// the data columns (request text, evidence, mutation kind/target); the judge
// path alone supplies the authority values. Columns carrying that authority
// carry a `nonce` (server-generated, UNIQUE) so a worker can never fabricate
// or replay a reference to a grant it did not receive.
const initialSchema = `
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,
    status      TEXT NOT NULL DEFAULT 'active',
    metadata    TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE tasks (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    status      TEXT NOT NULL DEFAULT 'open',
    label       TEXT NOT NULL DEFAULT '',
    metadata    TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX idx_tasks_session ON tasks(session_id);

CREATE TABLE turns (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    status      TEXT NOT NULL DEFAULT 'open',
    opened_at   INTEGER NOT NULL,
    closed_at   INTEGER
);
CREATE INDEX idx_turns_task ON turns(task_id);

CREATE TABLE plans (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL DEFAULT 1,
    content     TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_plans_task ON plans(task_id);

CREATE TABLE judge_decisions (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    turn_id     TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'requested',
    verdict     TEXT,
    approved    INTEGER NOT NULL DEFAULT 0,
    judge_id    TEXT,
    reason      TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '[]',
    created_at  INTEGER NOT NULL,
    decided_at  INTEGER
);
CREATE INDEX idx_judge_decisions_task ON judge_decisions(task_id);
CREATE INDEX idx_judge_decisions_turn ON judge_decisions(turn_id);

CREATE TABLE approval_leases (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    turn_id     TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    decision_id TEXT REFERENCES judge_decisions(id) ON DELETE SET NULL,
    nonce       TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'granted',
    scope       TEXT NOT NULL DEFAULT '',
    granted_by  TEXT NOT NULL DEFAULT '',
    granted_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked_at  INTEGER
);
CREATE INDEX idx_approval_leases_turn ON approval_leases(turn_id);

CREATE TABLE capabilities (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    token       TEXT NOT NULL UNIQUE,
    allowed_ops TEXT NOT NULL DEFAULT '[]',
    metadata    TEXT NOT NULL DEFAULT '{}',
    declared_at INTEGER NOT NULL
);
CREATE INDEX idx_capabilities_session ON capabilities(session_id);

CREATE TABLE mutation_requests (
    id           TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    turn_id      TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    nonce        TEXT NOT NULL UNIQUE,
    status       TEXT NOT NULL DEFAULT 'requested',
    lease_id     TEXT REFERENCES approval_leases(id) ON DELETE SET NULL,
    kind         TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL DEFAULT '{}',
    requested_at INTEGER NOT NULL,
    authorized_at INTEGER,
    completed_at INTEGER
);
CREATE INDEX idx_mutation_requests_turn ON mutation_requests(turn_id);

CREATE TABLE mutation_results (
    id                  TEXT PRIMARY KEY,
    mutation_request_id TEXT NOT NULL REFERENCES mutation_requests(id) ON DELETE CASCADE,
    success             INTEGER NOT NULL DEFAULT 0,
    detail              TEXT NOT NULL DEFAULT '',
    completed_at        INTEGER NOT NULL
);
CREATE INDEX idx_mutation_results_request ON mutation_results(mutation_request_id);

CREATE TABLE evidence (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    content     TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_evidence_task ON evidence(task_id);

CREATE TABLE verification_runs (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    turn_id     TEXT NOT NULL REFERENCES turns(id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'requested',
    attempt     INTEGER NOT NULL DEFAULT 1,
    verdict     TEXT,
    findings    TEXT NOT NULL DEFAULT '[]',
    verified_by TEXT,
    created_at  INTEGER NOT NULL,
    verified_at INTEGER
);
CREATE INDEX idx_verification_runs_task ON verification_runs(task_id);

CREATE TABLE blocks (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id     TEXT REFERENCES tasks(id) ON DELETE CASCADE,
    nonce       TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL DEFAULT 'temporary',
    scope       TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    active      INTEGER NOT NULL DEFAULT 1,
    set_by      TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    cleared_at  INTEGER
);
CREATE INDEX idx_blocks_session ON blocks(session_id);

CREATE TABLE audit_events (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id     TEXT,
    turn_id     TEXT,
    event       TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'plugin',
    payload     TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_audit_events_session ON audit_events(session_id);

CREATE TABLE locks_or_conflicts (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    resource    TEXT NOT NULL,
    nonce       TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'held',
    acquired_by TEXT NOT NULL DEFAULT '',
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER
);
CREATE INDEX idx_locks_resource ON locks_or_conflicts(resource);
`

// v5a1Schema stores only daemon-derived approval state for the narrow
// WRITE_FILE vertical slice. Every semantic binding is persisted and checked
// atomically when the single-use lease is consumed.
const v5a1Schema = `
CREATE TABLE v5a1_grants (
    id                  TEXT PRIMARY KEY,
    plan_hash           TEXT NOT NULL UNIQUE,
    session_id          TEXT NOT NULL,
    task_id             TEXT NOT NULL,
    turn_id             TEXT NOT NULL,
    repository_realpath TEXT NOT NULL,
    working_directory   TEXT NOT NULL,
    scope               TEXT NOT NULL,
    target_path         TEXT NOT NULL,
    operation           TEXT NOT NULL,
    risk_ceiling        TEXT NOT NULL,
    capability_token    TEXT NOT NULL UNIQUE,
    lease_nonce         TEXT NOT NULL UNIQUE,
    judge_id            TEXT NOT NULL,
    verdict             TEXT NOT NULL,
    reason              TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'granted',
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL,
    used_at             INTEGER
);
CREATE INDEX idx_v5a1_grants_binding ON v5a1_grants(session_id, task_id, turn_id);
CREATE INDEX idx_v5a1_grants_expiry ON v5a1_grants(expires_at);
`

const v5a1ContentHashMigration = `ALTER TABLE v5a1_grants ADD COLUMN content_hash TEXT NOT NULL DEFAULT "";`
