# Phase 4: local execution boundary

Phase 4 adds a daemon-signed, short-lived Ed25519 permit for one exact local
WRITE operation. The builder IPC role can request `execution.apply`; the daemon
rechecks the current plan, workspace identity, approved lifecycle, and durable
receipt or waiver consumption before reserving a permit in `permits.sqlite3`.
The ledger uses SQLite write transactions, refuses duplicate task/workspace/
target/content bindings, and treats a reservation left by a crash as
`CONSUMED_UNCERTAIN` on reopen.

The daemon sends the signed permit and exact UTF-8 content to a separate worker
Unix socket. The worker verifies the daemon public key and workspace identity,
rejects noncanonical paths and symlink/hardlink targets, then uses
descriptor-relative no-follow traversal, a temporary file, fsync, atomic
replace, and readback hashing. The worker does not invoke project code or shell
commands. Provisioning helpers create the `engineering-gate-worker` system
account in the `engineering-gate` group and can make a workspace worker-owned
and non-writable by the configured builder UID.

Only WRITE is implemented. Remote connectors and other mutation kinds remain
default-deny. Phase 5 verification supervisor/worker, snapshots, and verification
execution are intentionally not implemented here.

## Thin harness and remote boundary

`adapters/thin` is an untrusted request bridge. Its versioned manifest exposes
only `write_file(path, content)` and maps that exact shape to local WRITE. It
does not grant approval, waive or consume approval, supply policy/risk/permit
fields, or widen the daemon's planned target. It validates calls before IPC and
pins the expected daemon key fingerprint from the health response. The daemon
still derives the caller role from the Unix peer UID; JSON cannot claim a role.
Workspace write protection remains an operating-system boundary.

`execution.apply_remote` is a builder-only, bounded IPC request that rechecks
the approved task and durable consumed approval binding. Remote dispatch uses a
typed operation and an explicit connector/resource/action registry; absent,
disabled, or unlisted entries are denied and audited. The registry never reads
ambient credentials. `credential_ref` is an opaque reference, not a secret.
No network, API, MCP, database, or deployment connector is implemented. Real
remote connectors require a later bounded integration. Phase 5 is not
implemented.
