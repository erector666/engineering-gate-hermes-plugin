# Phase 5 verification boundary

Phase 5 adds canonical read-only workspace snapshots, typed manifests bound to the authoritative plan revision and digest, and a supervisor that validates evidence without executing project commands. The separate `engineering-gate-verifier` identity accepts only authenticated Unix socket peers (SO_PEERCRED), executes the manifest's exact argv with shell disabled, constrained environment, resource limits and process-group timeout handling, and requires `unshare -Urn` for network isolation. Missing isolation support fails closed. Snapshot and referenced test-file digests are checked before and after execution.

The daemon path freezes structured acceptance criteria and exact verification commands in `verification.sqlite3` before dispatching a local write. The frozen row includes the task/revision/plan binding and pre-mutation digests for referenced test files. After a successful write, the daemon records a verifier-readable snapshot and enters `IMPLEMENTING`; `verification.run` accepts only the task/revision/plan binding and resolves the snapshot, frozen tests, and manifest from daemon-owned storage. A changed acceptance test, stale binding, invalid observation, or failed test records failure evidence without moving the lifecycle. Accepted observations are persisted through the gate-owned `IMPLEMENTING -> VERIFYING` transition. The verification evidence table is append-only and the database is mode 0600.

Legacy plans without structured `verification_commands` remain executable through the Phase 4 path but cannot enter the daemon verification lifecycle. The generic snapshot helper remains usable by legacy standalone tests; daemon-created snapshots are restricted to service ownership and verifier-group read access.

The report derives criterion results from complete required test observations, exit status, timeout, skip and output-cap checks. Phase 6 automatic review producers, real deployment, and remote skills are explicitly excluded and not claimed by this implementation.

## Hardened acceptance boundary (Phase 5 review corrections)

Verification accepts only protected `python-unittest` commands: an absolute Python interpreter, `-m unittest -v`, and one or more explicit module, class, or test selectors. Marker strings and unknown adapters are never evidence. The worker requires actual unittest verbose result rows for every selector, an `OK` summary, and no failures, errors, or skips.

At freeze time the daemon resolves each selector and hashes a deterministic acceptance bundle: test files, package files, test-tree fixtures/data, and recursively imported local support modules, excluding implementation targets outside the test tree. The canonical bundle list and digest are part of the frozen spec and manifest. The daemon and worker verify bundle contents against the workspace and immutable snapshot before and after execution.

Before untrusted code starts, the sandbox completes its mounts, mounts a fresh restricted procfs inside the chroot, sets `no_new_privs`, drops the capability bounding set, and clears permitted, effective, and inheritable capabilities. Namespace and mount setup errors fail closed.

Accepted journal observations are bound to task, revision, plan, snapshot, and manifest. On startup, the daemon reconciles the journal with lifecycle state: an accepted journal row can finish the idempotent transition from `IMPLEMENTING` to `VERIFYING`; a `VERIFYING` task without matching accepted evidence stops startup. Backups include a validated `verification.sqlite3` companion with a SHA-256 manifest and SQLite integrity/schema/append-only checks. Legacy backups remain restorable when no live verification journal exists.
