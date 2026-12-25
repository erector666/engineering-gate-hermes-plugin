# Worker dispatch timeout root cause

Date: 2026-12-25
Candidate: `d21d3c34514200eac45615bd94580c4e2d97108f`

## Observed failure

`tests/phase9/test_claude_code_live_lifecycle.py::test_claude_code_real_model_complete_daemon_lifecycle`
failed during a complete suite run:

- tool result: `worker outcome uncertain; operation cannot be retried`
- task state: `approved`
- permit not confirmed
- target file content was already written

## Timeline and root cause

Repeated under controlled CPU and fsync contention with a disposable daemon,
worker and instrumented worker copy. Worker timestamps from the reproduced run:

```text
1798211936.276518 recv request
1798211936.276565 start
1798211937.186400 replaced
1798211937.471471 fsynced_parent
1798211937.471613 readback_ok
1798211938.756567 ledger_done returning ok
1798211938.756623 apply result {"ok": true, "digest": "...", "uncertain": false}
```

- The worker replaced the target at +0.91s and synced the parent directory at
  +1.20s.
- `WorkerReplayLedger.finish()` committed the durable replay ledger update at
  +2.48s under fsync contention.
- The daemon used a fixed 2.0 second `dispatch_execution` deadline. It closed
  the connection before the worker sent its success response.
- The worker's `conn.sendall()` then raised an uncaught broken-pipe error and the
  worker process exited with status 1.
- The daemon recorded `CONSUMED_UNCERTAIN` and left the task in `approved`.
  The target file had already been replaced by the worker, so content and task
  state disagreed.

The failure originated during durable worker execution/result delivery, not
before dispatch or during permit reservation. The permit was reserved, the
write committed, and the 2.0 second response deadline expired before the durable
replay-ledger commit completed and the response arrived.

## Correction

- Increased the bounded execution dispatch deadline from 2.0 seconds to 10.0
  seconds in the daemon call and platform dispatch contract defaults. The bound
  remains below the 15 second IPC client deadline, so a slow but healthy worker
  returns a definitive result rather than being abandoned.
- The worker now tolerates a closed response socket after commit and continues
  serving later requests. The daemon still records `CONSUMED_UNCERTAIN` if a
  response is actually lost; no retry or success claim was added.
- Added deterministic regression
  `tests/test_execution_dispatch_timeout.py`: a worker peer waits 2.6 seconds
  before returning a valid response and dispatch must return the successful
  result. This fails with the old 2.0 second deadline and passes with the fix.

## Security invariants preserved

- Uncertain mutations remain `CONSUMED_UNCERTAIN` and are never retried.
- Permit consumption, replay protection and fail-closed behavior are unchanged.
- A lost response is not marked successful without worker evidence.
- No timeout was changed merely to hide an unexplained failure; timing evidence
  identified the durable replay-ledger/fsync phase that exceeded the old bound.
