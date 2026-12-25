# Release blocker d21d3c3: worker dispatch timeout

## Reproduced mechanism

Instrumented worker timeline under CPU and fsync contention:

```text
1798211936.276518 recv request
1798211936.276565 start
1798211937.186400 replaced
1798211937.471471 fsynced_parent
1798211937.471613 readback_ok
1798211938.756567 ledger_done returning ok
1798211938.756623 apply result {"ok": true, "digest": "...", "uncertain": false}
```

The durable write completed in about 2.48 seconds. The daemon's fixed 2.0 second
dispatch deadline expired during the replay-ledger commit. The worker had
already replaced the target file. Its subsequent response send hit a broken
pipe and the worker exited with status 1. The daemon recorded the permit as
`CONSUMED_UNCERTAIN`, left the task in `approved`, and returned
`worker outcome uncertain; operation cannot be retried`.

## Reproduction evidence

- `instrumented-repro-prefix.log`: pre-fix contention reproduction with worker
  timestamps, successful write, worker exit status 1 and daemon uncertainty.
- `load-repro-prefix.log`: pre-fix contention run where a committed write
  returned `worker outcome uncertain; operation cannot be retried`.
- `moderate-repro-after-fix.log`: post-fix 4 CPU + 1 fsync contention run with
  5/5 successful writes.

## Correction and regression

- Execution dispatch deadline changed from 2.0s to 10.0s in the daemon call and
  platform defaults. The value remains below the 15s IPC client deadline.
- Worker response send now tolerates a closed connection after commit instead
  of terminating the worker.
- `tests/test_execution_dispatch_timeout.py` uses a worker peer that delays a
  valid response for 2.6s. It fails against the old 2.0s deadline and passes
  with the correction.
- `targeted-after-fix.txt`: permit, execution worker, live full lifecycle,
  conformance, operations and mutation-authority tests passed.
- `claude-live-after-fix-{1,2,3}.txt`: three consecutive real Claude Code
  lifecycle tests passed.

Security semantics are unchanged: a genuinely lost response remains
`CONSUMED_UNCERTAIN`, is never retried, and is never reported as successful.
