# Daemon startup reliability under concurrent load

## Finding

During RC.3 validation, the packaged-stack acceptance harness occasionally failed
before health with:

```text
RuntimeError("daemon health unavailable: IpcUnavailableError('daemon socket is unavailable')")
```

The daemon unit had started and remained alive; the harness stopped waiting after
its fixed 20-second readiness window. This occurred while heavy test/build work
was sharing the host CPU and filesystem.

## Controlled reproduction

A diagnostic run kept the same disposable stack and daemon configuration but
allowed a bounded 120-second readiness window. Concurrent load was generated with
8 CPU spin workers and 3 continuous fsync disk writers in `/tmp` (plus other
development work on the host). Result:

```text
DIAG: health available after 24.96s
DIAG: stack PASS after 0.00s PASS
```

Raw diagnostic output: `evidence/release-alpha/diag-stack-under-load.log`.

This shows the daemon was not hung or crashed: first-run initialization on the
protected state stores, filesystem syncs and socket setup exceeded the 20-second
health check under contention and completed at ~25 seconds. With no concurrent
load, three consecutive stack runs complete and pass well inside the old window.

## Failure-domain assessment

| Candidate origin | Result | Evidence |
| --- | --- | --- |
| Resource contention | **Confirmed contributor** | Same stack becomes healthy at 24.96 s with 8 CPU spin workers + 3 fsync writers; idle stack passes repeatedly inside the old window |
| Initialization sequencing | Confirmed behavior | First-run daemon unit is active while protected state/key stores and socket are still initializing; no application traceback |
| Database locking | Not observed | No SQLite busy/lock failure in daemon or stack logs; daemon responds as soon as initialization completes |
| Readiness signaling | Harness-side issue | Old fixed 20 s health/socket check declared failure while daemon was alive and still starting; socket appeared later |
| IPC availability | Consequence, not separate defect | `daemon socket is unavailable` means the socket had not been created yet; no listener error after startup |
| Service startup behavior | Not a systemd failure | Unit started and stayed active; journal showed no crash; wait was simply too short under contention |
| Test-environment assumptions | Confirmed contributor | Concurrent build/proof workloads on shared host; clean idle runs did not reproduce |

The evidence points to first-run initialization/resource contention exceeding a
fixed harness readiness assumption, not a hung or crashed daemon and not a
database-lock bug. Readiness remains **bounded** (60 seconds) and preserves
process/socket/journal diagnostics; waits are not unbounded and security checks
are unchanged.

## Mitigation

- Increased the bounded startup readiness window from 20s to 60s in:
  - `scripts/phase9_disposable_stack_acceptance.py` (`_wait_health`, `_wait_socket`)
  - `scripts/phase8_disposable_acceptance.py` (`_wait_health`)
  - `engineering-gate/engineering_gate_packaging/installer.py` (`_wait_health`, used by upgrade/rollback)
- This matches the existing 60-second bounded daemon/worker lifecycle readiness
  approach. It does not make the wait unbounded and does not relax any security,
  identity, socket, ACL, or liveness check.
- Operators should treat a daemon that is still initializing below 60s as
  starting, inspect process/journal/state ownership, and fail/report only after
  the bounded window or a clear process exit.

## Validation after mitigation

The same concurrent load pattern was run while invoking the alpha branch's
packaged-stack acceptance harness. Result: **PASS** (exit 0), source commit
recorded in `evidence/release-alpha/stack-under-load.json`; log at
`evidence/release-alpha/stack-under-load.log`.

Targeted packaging tests are recorded in the alpha evidence summary. No release
tag was moved; this work is on `release-alpha-readiness`, separate from frozen
candidate tags.
