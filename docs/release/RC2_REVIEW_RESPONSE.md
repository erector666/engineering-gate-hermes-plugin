# Release candidate rc.2 review response

Baseline: `v1.0.0-rc.1` remains unchanged at
`8c208cd5749cf510a2eb64c845776125e827355d` (tag `v1.0.0-rc.1`).
This work is on branch `release-validation-rc2`.

## Review items addressed

1. **Trusted task ownership assignment.** Builder ownership is no longer
   claimed by the first builder request. Ownership is assigned only through the
   existing daemon IPC surface as approver-role `task.assign_owner`
   (`task_id`, `owner_uid`) authenticated by `SO_PEERCRED`; the target UID must
   be a configured builder. Builder-role task operations require a pre-existing
   trusted assignment. The approval CLI exposes `assign-owner` for the trusted
   approver. Unassigned tasks and builder self-assignment fail closed.
2. **Claude Code native Read scope and credential confidentiality.** The
   Claude Code `PreToolUse` hook now bounds `Read` to an explicit read root
   (`ENGINEERING_GATE_READ_ROOT`, defaulting to cwd), blocks `..`/symlink
   escapes, and denies `.env*`, key files and secret/credential paths. Focused
   tests cover hook decisions and OS-level denial of daemon/reviewer credential
   paths to the builder UID.
3. **Packaged stack with production unit hardening.** The disposable packaged
   stack runs the verifier under `ProtectSystem=strict` and
   `NoNewPrivileges=true` (no hardening override), verifies the packaged
   verifier unit contains those properties, records live systemd unit
   properties, and passes the full daemon/worker/verifier/reviewer lifecycle.
   The sandbox mount helper accepts an already read-only bind mount on a
   hardened host; the verifier no longer receives write access to snapshots.
4. **Supported regression against the exact clean candidate revision.** The
   supported `pytest tests` suite (excluding the separated legacy suite) is run
   against the clean tagged rc.2 revision; raw logs are published under
   `evidence/rc2/`.
5. **Hermes 0.21.4 classification.** Hermes 0.21.4 is formally unsupported.
   Its historical tests were moved from `tests/hermes_v0214/` to
   `legacy/hermes_v0214/` and are excluded from the supported regression gate;
   see `docs/development/hermes-compatibility.md` and `legacy/README.md`.
6. **Intermittent daemon startup timeout.** The phase-2 daemon lifecycle test
   used a 15-second readiness window and could lose a race with filesystem
   journal contention (`jbd2_log_wait_commit`), even though the daemon process
   started normally. Readiness is now bounded at 60 seconds, stops early on
   process exit, and reports the process stderr or a bounded-timeout reason.
7. **Raw evidence and rc.2.** Consolidated raw evidence is published under
   `evidence/rc2/`; `v1.0.0-rc.2` is prepared only if code changes are required
   (they are; this branch is rc.2). No production deployment or master merge
   was performed.

## Retained documented limitations

- External builder harness inference is not observable by the daemon and is
  not claimed metered, budgeted, or terminated.
- External provider invoice/billing API reconciliation is not implemented;
  daemon-side reservation vs signed provider-reported usage reconciliation is
  retained.
- Unsupported remote connectors/operations remain default-deny.
- Same-UID agents are not separated by the daemon; distinct OS identities are
  required for cross-agent isolation.
